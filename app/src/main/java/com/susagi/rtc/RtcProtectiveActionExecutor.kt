package com.susagi.rtc

import com.guardian.app.voip.CallDiagnostics
import com.guardian.app.voip.LogLevel
import io.agora.rtc2.RtcEngine

/**
 * Shared authorized protective RTC actions executed by Harsh's RTC layer
 * on behalf of Anmol's CallProtectionPolicyEngine.
 */
enum class AuthorizedRtcAction {
    PAUSE_CALL,
    RESUME_CALL,
    TERMINATE_CALL,
    UNSUPPORTED
}

data class RtcProtectiveActionRequest(
    val actionId: String,
    val sessionId: String,
    val incidentId: String,
    val authorizedAction: AuthorizedRtcAction,
    val expiresAt: Long,
    val idempotencyKey: String,
    val strictPolicyAuthorized: Boolean = false,
    val corroboratedCriticalEvidence: Boolean = false,
    val llmNumericalScoreOnly: Boolean = false,
    val peerNumberOrChannel: String? = null,
    val muteRemoteOnPause: Boolean = true
)

data class RtcMediaStateSnapshot(
    val localMicMuted: Boolean,
    val remoteAudioSubscribed: Boolean,
    val speakerphoneEnabled: Boolean,
    val capturedAtMs: Long
)

enum class RtcActionExecutionStatus {
    CONFIRMED_PAUSED,
    CONFIRMED_RESUMED,
    CONFIRMED_TERMINATED,
    REJECTED_EXPIRED,
    REJECTED_INACTIVE_SESSION,
    REJECTED_SESSION_MISMATCH,
    REJECTED_DUPLICATE_IDEMPOTENCY,
    REJECTED_UNSUPPORTED_ACTION,
    REJECTED_POLICY_GUARD,
    EXECUTION_FAILED
}

data class RtcProtectiveActionResult(
    val actionId: String,
    val sessionId: String,
    val incidentId: String,
    val status: RtcActionExecutionStatus,
    val confirmed: Boolean,
    val mediaPausedVerified: Boolean = false,
    val autoReconnectAllowed: Boolean = true,
    val reason: String,
    val sdkErrorCode: Int? = null,
    val snapshotCaptured: RtcMediaStateSnapshot? = null
)

/**
 * Low-level RTC media control backend returning real SDK status codes (0 = success).
 */
interface RtcSdkMediaBackend {
    fun currentLocalMuted(): Boolean
    fun currentRemoteSubscribed(): Boolean
    fun currentSpeakerphone(): Boolean
    fun muteLocalAudio(muted: Boolean): Int
    fun muteAllRemoteAudio(muted: Boolean): Int
    fun setSpeakerphone(enabled: Boolean): Int
    fun leaveChannel(): Int
}

/**
 * Production Agora RtcEngine implementation of [RtcSdkMediaBackend].
 */
class AgoraRtcSdkMediaBackend(
    private val rtcEngineProvider: () -> RtcEngine?,
    private val localMutedReader: () -> Boolean,
    private val remoteSubscribedReader: () -> Boolean,
    private val speakerphoneReader: () -> Boolean,
    private val onLocalMuteApplied: (Boolean) -> Unit = {},
    private val onRemoteSubscribeApplied: (Boolean) -> Unit = {},
    private val onSpeakerphoneApplied: (Boolean) -> Unit = {}
) : RtcSdkMediaBackend {

    override fun currentLocalMuted(): Boolean = localMutedReader()
    override fun currentRemoteSubscribed(): Boolean = remoteSubscribedReader()
    override fun currentSpeakerphone(): Boolean = speakerphoneReader()

    override fun muteLocalAudio(muted: Boolean): Int {
        val engine = rtcEngineProvider() ?: return -7
        val rc = engine.muteLocalAudioStream(muted)
        if (rc == 0) onLocalMuteApplied(muted)
        return rc
    }

    override fun muteAllRemoteAudio(muted: Boolean): Int {
        val engine = rtcEngineProvider() ?: return -7
        val rc = engine.muteAllRemoteAudioStreams(muted)
        if (rc == 0) onRemoteSubscribeApplied(!muted)
        return rc
    }

    override fun setSpeakerphone(enabled: Boolean): Int {
        val engine = rtcEngineProvider() ?: return -7
        val rc = engine.setEnableSpeakerphone(enabled)
        if (rc == 0) onSpeakerphoneApplied(enabled)
        return rc
    }

    override fun leaveChannel(): Int {
        val engine = rtcEngineProvider() ?: return -7
        return engine.leaveChannel()
    }
}

/**
 * Real RTC Protective Action Executor (Directive 002 Sec 21-22).
 *
 * Bridges authorized policy decisions to verified Agora SDK media controls:
 * - Validates expiry, active session, matching sessionId, idempotency, and supported actions.
 * - Snapshots prior local mute, remote subscription, and speakerphone states before pause.
 * - Checks genuine SDK return codes (`0 == success`); never flips UI state as fake pause.
 * - Restores exact prior mute state on resume (never unmuting a manually muted user).
 * - Preserves manual hang-up access at all times including during AI/backend/pause failures.
 */
class RtcProtectiveActionExecutor(
    private val backend: RtcSdkMediaBackend,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val onCancelStaleAiAndAudio: (sessionId: String) -> Unit = {},
    private val onSessionTerminatedCleanup: (sessionId: String, autoReconnect: Boolean) -> Unit = { _, _ -> }
) {
    private val emergencyDigits = setOf("100", "101", "102", "108", "112", "181", "1098", "1930", "911", "999")

    @Volatile
    var activeSessionId: String? = null
        private set

    @Volatile
    var isSessionActive: Boolean = false
        private set

    @Volatile
    var isMediaPaused: Boolean = false
        private set

    @Volatile
    var isTerminated: Boolean = false
        private set

    @Volatile
    var autoReconnectAllowed: Boolean = true
        private set

    @Volatile
    var consentWithdrawn: Boolean = false
        private set

    private var prePauseSnapshot: RtcMediaStateSnapshot? = null
    private val processedIdempotencyKeys = linkedMapOf<String, RtcProtectiveActionResult>()

    @Synchronized
    fun startSession(sessionId: String) {
        require(sessionId.isNotBlank()) { "sessionId must not be blank" }
        activeSessionId = sessionId.trim()
        isSessionActive = true
        isMediaPaused = false
        isTerminated = false
        autoReconnectAllowed = true
        consentWithdrawn = false
        prePauseSnapshot = null
        // Note: idempotency keys are scoped by request/incident; keep bounded recent history
        if (processedIdempotencyKeys.size > 256) {
            val oldest = processedIdempotencyKeys.keys.firstOrNull()
            if (oldest != null) processedIdempotencyKeys.remove(oldest)
        }
        CallDiagnostics.log("RTC-EXEC", "Started protective RTC session '$activeSessionId'")
    }

    @Synchronized
    fun onRemoteParticipantLeft(sessionId: String) {
        if (sessionId != activeSessionId || !isSessionActive) return
        isSessionActive = false
        isMediaPaused = false
        prePauseSnapshot = null
        onCancelStaleAiAndAudio(sessionId)
        CallDiagnostics.log("RTC-EXEC", "Remote participant departed; session '$sessionId' closed")
    }

    @Synchronized
    fun onConsentWithdrawn(sessionId: String) {
        if (sessionId != activeSessionId) return
        consentWithdrawn = true
        isSessionActive = false
        isMediaPaused = false
        prePauseSnapshot = null
        onCancelStaleAiAndAudio(sessionId)
        CallDiagnostics.log("RTC-EXEC", "User consent withdrawn for session '$sessionId'")
    }

    @Synchronized
    fun execute(request: RtcProtectiveActionRequest): RtcProtectiveActionResult {
        if (request.idempotencyKey.isBlank() || request.actionId.isBlank() || request.incidentId.isBlank()) {
            return RtcProtectiveActionResult(
                actionId = request.actionId,
                sessionId = request.sessionId,
                incidentId = request.incidentId,
                status = RtcActionExecutionStatus.REJECTED_POLICY_GUARD,
                confirmed = false,
                reason = "Missing actionId, incidentId, or idempotencyKey."
            )
        }

        // Duplicate idempotency check
        processedIdempotencyKeys[request.idempotencyKey]?.let { prior ->
            return prior.copy(
                status = RtcActionExecutionStatus.REJECTED_DUPLICATE_IDEMPOTENCY,
                reason = "Duplicate idempotencyKey '${request.idempotencyKey}' ignored; prior status=${prior.status}."
            )
        }

        val now = clockMs()
        if (request.expiresAt <= now) {
            return recordAndReturn(
                request.idempotencyKey,
                RtcProtectiveActionResult(
                    actionId = request.actionId,
                    sessionId = request.sessionId,
                    incidentId = request.incidentId,
                    status = RtcActionExecutionStatus.REJECTED_EXPIRED,
                    confirmed = false,
                    reason = "Authorized action expired at ${request.expiresAt} (now=$now)."
                )
            )
        }

        if (request.authorizedAction == AuthorizedRtcAction.UNSUPPORTED) {
            return recordAndReturn(
                request.idempotencyKey,
                RtcProtectiveActionResult(
                    actionId = request.actionId,
                    sessionId = request.sessionId,
                    incidentId = request.incidentId,
                    status = RtcActionExecutionStatus.REJECTED_UNSUPPORTED_ACTION,
                    confirmed = false,
                    reason = "Unsupported protective RTC action."
                )
            )
        }

        if (activeSessionId != request.sessionId) {
            return RtcProtectiveActionResult(
                actionId = request.actionId,
                sessionId = request.sessionId,
                incidentId = request.incidentId,
                status = RtcActionExecutionStatus.REJECTED_SESSION_MISMATCH,
                confirmed = false,
                reason = "Session mismatch: active='$activeSessionId', requested='${request.sessionId}'."
            )
        }

        if (!isSessionActive || isTerminated || consentWithdrawn) {
            return RtcProtectiveActionResult(
                actionId = request.actionId,
                sessionId = request.sessionId,
                incidentId = request.incidentId,
                status = RtcActionExecutionStatus.REJECTED_INACTIVE_SESSION,
                confirmed = false,
                reason = "RTC session '${request.sessionId}' is inactive, terminated, or consent withdrawn."
            )
        }

        val digitsOnly = request.peerNumberOrChannel.orEmpty().filter { it.isDigit() }
        if (digitsOnly in emergencyDigits) {
            return recordAndReturn(
                request.idempotencyKey,
                RtcProtectiveActionResult(
                    actionId = request.actionId,
                    sessionId = request.sessionId,
                    incidentId = request.incidentId,
                    status = RtcActionExecutionStatus.REJECTED_POLICY_GUARD,
                    confirmed = false,
                    reason = "Automated media interruption is forbidden on emergency communication ($digitsOnly)."
                )
            )
        }

        val result = when (request.authorizedAction) {
            AuthorizedRtcAction.PAUSE_CALL -> executePause(request)
            AuthorizedRtcAction.RESUME_CALL -> executeResume(request)
            AuthorizedRtcAction.TERMINATE_CALL -> executeTerminate(request)
            AuthorizedRtcAction.UNSUPPORTED -> unreachable()
        }
        return recordAndReturn(request.idempotencyKey, result)
    }

    private fun executePause(request: RtcProtectiveActionRequest): RtcProtectiveActionResult {
        if (isMediaPaused && prePauseSnapshot != null) {
            return RtcProtectiveActionResult(
                actionId = request.actionId,
                sessionId = request.sessionId,
                incidentId = request.incidentId,
                status = RtcActionExecutionStatus.CONFIRMED_PAUSED,
                confirmed = true,
                mediaPausedVerified = true,
                reason = "Call media already paused and verified.",
                snapshotCaptured = prePauseSnapshot
            )
        }

        val snapshot = RtcMediaStateSnapshot(
            localMicMuted = backend.currentLocalMuted(),
            remoteAudioSubscribed = backend.currentRemoteSubscribed(),
            speakerphoneEnabled = backend.currentSpeakerphone(),
            capturedAtMs = clockMs()
        )

        val localRc = backend.muteLocalAudio(true)
        if (localRc != 0) {
            CallDiagnostics.log("RTC-EXEC", "PAUSE_CALL failed: muteLocalAudio returned $localRc", LogLevel.ERROR)
            return RtcProtectiveActionResult(
                actionId = request.actionId,
                sessionId = request.sessionId,
                incidentId = request.incidentId,
                status = RtcActionExecutionStatus.EXECUTION_FAILED,
                confirmed = false,
                mediaPausedVerified = false,
                reason = "SDK muteLocalAudioStream(true) failed with code $localRc; call NOT paused.",
                sdkErrorCode = localRc,
                snapshotCaptured = snapshot
            )
        }

        if (request.muteRemoteOnPause) {
            val remoteRc = backend.muteAllRemoteAudio(true)
            if (remoteRc != 0) {
                // Roll back local mute if user wasn't previously muted so partial pause doesn't misreport state
                if (!snapshot.localMicMuted) {
                    backend.muteLocalAudio(false)
                }
                CallDiagnostics.log("RTC-EXEC", "PAUSE_CALL failed: muteAllRemoteAudio returned $remoteRc", LogLevel.ERROR)
                return RtcProtectiveActionResult(
                    actionId = request.actionId,
                    sessionId = request.sessionId,
                    incidentId = request.incidentId,
                    status = RtcActionExecutionStatus.EXECUTION_FAILED,
                    confirmed = false,
                    mediaPausedVerified = false,
                    reason = "SDK muteAllRemoteAudioStreams(true) failed with code $remoteRc; pause aborted.",
                    sdkErrorCode = remoteRc,
                    snapshotCaptured = snapshot
                )
            }
        }

        // Verify backend state actually reflects muted publication
        if (!backend.currentLocalMuted()) {
            return RtcProtectiveActionResult(
                actionId = request.actionId,
                sessionId = request.sessionId,
                incidentId = request.incidentId,
                status = RtcActionExecutionStatus.EXECUTION_FAILED,
                confirmed = false,
                mediaPausedVerified = false,
                reason = "Post-pause verification failed: local mic still active.",
                snapshotCaptured = snapshot
            )
        }

        prePauseSnapshot = snapshot
        isMediaPaused = true
        CallDiagnostics.log("RTC-EXEC", "PAUSE_CALL confirmed & verified (priorMicMuted=${snapshot.localMicMuted}, remoteMuted=${request.muteRemoteOnPause})")
        return RtcProtectiveActionResult(
            actionId = request.actionId,
            sessionId = request.sessionId,
            incidentId = request.incidentId,
            status = RtcActionExecutionStatus.CONFIRMED_PAUSED,
            confirmed = true,
            mediaPausedVerified = true,
            reason = "Local audio publication and remote reception paused cleanly via SDK.",
            sdkErrorCode = 0,
            snapshotCaptured = snapshot
        )
    }

    private fun executeResume(request: RtcProtectiveActionRequest): RtcProtectiveActionResult {
        val snap = prePauseSnapshot
            ?: return RtcProtectiveActionResult(
                actionId = request.actionId,
                sessionId = request.sessionId,
                incidentId = request.incidentId,
                status = RtcActionExecutionStatus.REJECTED_POLICY_GUARD,
                confirmed = false,
                reason = "Cannot resume: no active pre-pause snapshot exists."
            )

        // Never unmute a user who had manually muted themselves prior to the safety pause
        val localRc = backend.muteLocalAudio(snap.localMicMuted)
        if (localRc != 0) {
            CallDiagnostics.log("RTC-EXEC", "RESUME_CALL failed restoring local mute=${snap.localMicMuted} rc=$localRc", LogLevel.ERROR)
            return RtcProtectiveActionResult(
                actionId = request.actionId,
                sessionId = request.sessionId,
                incidentId = request.incidentId,
                status = RtcActionExecutionStatus.EXECUTION_FAILED,
                confirmed = false,
                mediaPausedVerified = isMediaPaused,
                reason = "SDK muteLocalAudioStream(${snap.localMicMuted}) failed with code $localRc.",
                sdkErrorCode = localRc,
                snapshotCaptured = snap
            )
        }

        val remoteMuteTarget = !snap.remoteAudioSubscribed
        val remoteRc = backend.muteAllRemoteAudio(remoteMuteTarget)
        if (remoteRc != 0) {
            CallDiagnostics.log("RTC-EXEC", "RESUME_CALL failed restoring remote subscription rc=$remoteRc", LogLevel.ERROR)
            return RtcProtectiveActionResult(
                actionId = request.actionId,
                sessionId = request.sessionId,
                incidentId = request.incidentId,
                status = RtcActionExecutionStatus.EXECUTION_FAILED,
                confirmed = false,
                mediaPausedVerified = isMediaPaused,
                reason = "SDK muteAllRemoteAudioStreams($remoteMuteTarget) failed with code $remoteRc.",
                sdkErrorCode = remoteRc,
                snapshotCaptured = snap
            )
        }

        val spkRc = backend.setSpeakerphone(snap.speakerphoneEnabled)
        if (spkRc != 0) {
            CallDiagnostics.log("RTC-EXEC", "RESUME_CALL speakerphone restore returned $spkRc", LogLevel.WARN)
        }

        isMediaPaused = false
        prePauseSnapshot = null
        CallDiagnostics.log("RTC-EXEC", "RESUME_CALL confirmed (restored localMicMuted=${snap.localMicMuted}, remoteSubscribed=${snap.remoteAudioSubscribed})")
        return RtcProtectiveActionResult(
            actionId = request.actionId,
            sessionId = request.sessionId,
            incidentId = request.incidentId,
            status = RtcActionExecutionStatus.CONFIRMED_RESUMED,
            confirmed = true,
            mediaPausedVerified = false,
            reason = "Restored previous mute (${snap.localMicMuted}) and remote subscription (${snap.remoteAudioSubscribed}).",
            sdkErrorCode = 0,
            snapshotCaptured = snap
        )
    }

    private fun executeTerminate(request: RtcProtectiveActionRequest): RtcProtectiveActionResult {
        if (request.llmNumericalScoreOnly) {
            return RtcProtectiveActionResult(
                actionId = request.actionId,
                sessionId = request.sessionId,
                incidentId = request.incidentId,
                status = RtcActionExecutionStatus.REJECTED_POLICY_GUARD,
                confirmed = false,
                reason = "LLM numerical confidence alone cannot authorize call termination."
            )
        }
        if (!request.strictPolicyAuthorized || !request.corroboratedCriticalEvidence) {
            return RtcProtectiveActionResult(
                actionId = request.actionId,
                sessionId = request.sessionId,
                incidentId = request.incidentId,
                status = RtcActionExecutionStatus.REJECTED_POLICY_GUARD,
                confirmed = false,
                reason = "Automatic termination requires strict policy opt-in and corroborated critical-risk evidence."
            )
        }

        val leaveRc = backend.leaveChannel()
        isSessionActive = false
        isMediaPaused = false
        isTerminated = true
        autoReconnectAllowed = false
        prePauseSnapshot = null
        onCancelStaleAiAndAudio(request.sessionId)
        onSessionTerminatedCleanup(request.sessionId, false)

        if (leaveRc != 0) {
            CallDiagnostics.log("RTC-EXEC", "TERMINATE_CALL leaveChannel returned $leaveRc; cleaned up session state", LogLevel.ERROR)
            return RtcProtectiveActionResult(
                actionId = request.actionId,
                sessionId = request.sessionId,
                incidentId = request.incidentId,
                status = RtcActionExecutionStatus.EXECUTION_FAILED,
                confirmed = false,
                autoReconnectAllowed = false,
                reason = "SDK leaveChannel() failed with code $leaveRc; session marked closed without auto-reconnect.",
                sdkErrorCode = leaveRc
            )
        }

        CallDiagnostics.log("RTC-EXEC", "TERMINATE_CALL confirmed for session '${request.sessionId}'; auto-reconnect disabled")
        return RtcProtectiveActionResult(
            actionId = request.actionId,
            sessionId = request.sessionId,
            incidentId = request.incidentId,
            status = RtcActionExecutionStatus.CONFIRMED_TERMINATED,
            confirmed = true,
            mediaPausedVerified = false,
            autoReconnectAllowed = false,
            reason = "Call terminated via SDK leaveChannel() and AI/audio pipelines cancelled.",
            sdkErrorCode = 0
        )
    }

    /**
     * Always-available user manual hang-up control, functioning even during safety pause,
     * mute/resume SDK failures, or AI/backend disconnection.
     */
    @Synchronized
    fun manualHangUp(sessionId: String? = activeSessionId): RtcProtectiveActionResult {
        val targetSession = sessionId ?: activeSessionId.orEmpty()
        if (isTerminated) {
            return RtcProtectiveActionResult(
                actionId = "manual-hangup",
                sessionId = targetSession,
                incidentId = "user-manual",
                status = RtcActionExecutionStatus.CONFIRMED_TERMINATED,
                confirmed = true,
                autoReconnectAllowed = false,
                reason = "Session already terminated."
            )
        }
        val leaveRc = runCatching { backend.leaveChannel() }.getOrElse { -1 }
        isSessionActive = false
        isMediaPaused = false
        isTerminated = true
        autoReconnectAllowed = false
        prePauseSnapshot = null
        onCancelStaleAiAndAudio(targetSession)
        onSessionTerminatedCleanup(targetSession, false)
        return RtcProtectiveActionResult(
            actionId = "manual-hangup",
            sessionId = targetSession,
            incidentId = "user-manual",
            status = RtcActionExecutionStatus.CONFIRMED_TERMINATED,
            confirmed = (leaveRc == 0),
            autoReconnectAllowed = false,
            reason = if (leaveRc == 0) "Manual user hang-up executed cleanly." else "Manual hang-up forced cleanup (SDK rc=$leaveRc).",
            sdkErrorCode = leaveRc
        )
    }

    private fun recordAndReturn(key: String, result: RtcProtectiveActionResult): RtcProtectiveActionResult {
        processedIdempotencyKeys[key] = result
        return result
    }

    private fun unreachable(): Nothing = error("Unreachable branch")
}
