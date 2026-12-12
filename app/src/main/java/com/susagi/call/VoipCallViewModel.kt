package com.susagi.call

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.guardian.app.BuildConfig
import com.guardian.app.voip.CallDiagnostics
import com.guardian.app.voip.DiagnosticEntry
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import com.guardian.app.voip.LogLevel
import com.susagi.stt.SttEngineMode
import org.json.JSONObject
import java.util.concurrent.TimeUnit

data class TranscriptUiLine(
    val speaker: Speaker,
    val text: String,
    val roleLabel: String
)

data class VoipUiState(
    val transcriptLines: List<TranscriptUiLine> = emptyList(),
    val riskScore: Int = 0,
    val victimRole: String = "Unknown",
    val scammerRole: String = "Unknown",
    val roleConfidence: Float = 0f,
    val topSignals: List<String> = emptyList(),
    val psychologicalPressure: String? = null,
    val isConnected: Boolean = false,
    val isCallActive: Boolean = false,
    val isMuted: Boolean = false,
    val isSpeakerphone: Boolean = true,
    val channelName: String = "",
    val connectionBanner: String? = null,
    val activeSttEngine: String = "Direct Two-Way VoIP",
    val pills: DiagnosticsPillsState = DiagnosticsPillsState(),
    val logs: List<DiagnosticEntry> = emptyList(),
    val callState: CallConnectionState = CallConnectionState.IDLE,
    val diagnosticReason: String? = null,
    val isSimulatedCall: Boolean = false,
    val isTranscriptionActive: Boolean = false
)

class VoipCallViewModel @JvmOverloads constructor(
    application: Application,
    agoraAppId: String = BuildConfig.AGORA_APP_ID,
    geminiApiKey: String = BuildConfig.GEMINI_API_KEY,
    bhashiniEndpointUrl: String = BuildConfig.BHASHINI_STT_ENDPOINT.ifBlank { "https://dhruva-api.bhashini.gov.in/services/inference/pipeline" },
    bhashiniAuthToken: String? = BuildConfig.BHASHINI_INFERENCE_API_KEY,
    private val tokenServerUrl: String = BuildConfig.BACKEND_URL.trimEnd('/') + "/agora/token",
    private val enableAiPipeline: Boolean = true,
    private val authTokenProvider: (suspend () -> String?)? = null,
    private val participantIdProvider: (() -> String)? = null,
    private val onJoinRtcChannel: ((channelName: String, token: String, uid: Int) -> Unit)? = null,
    private val onRenewRtcToken: ((String) -> Int)? = null,
    private val customDispatcher: CoroutineDispatcher? = null
) : AndroidViewModel(application) {

    private val vmScope: CoroutineScope = if (customDispatcher != null) {
        CoroutineScope(SupervisorJob() + customDispatcher)
    } else {
        viewModelScope
    }

    private val manager = VoiceCallManager(
        context = application.applicationContext ?: application,
        agoraAppId = agoraAppId,
        geminiApiKey = geminiApiKey,
        bhashiniEndpointUrl = bhashiniEndpointUrl,
        bhashiniAuthToken = bhashiniAuthToken,
        enableAiPipeline = enableAiPipeline
    )

    private val http = OkHttpClient.Builder()
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(8, TimeUnit.SECONDS)
        .build()
    private val rawTranscriptLines = mutableListOf<TranscriptLine>()
    private var peerNumber: String = ""
    private var activeCallId: String = ""
    private var activeRtcUid: Int = 0
    private var familyAlertSent: Boolean = false
    private var simulationJob: Job? = null
    private var tokenRenewalTimerJob: Job? = null
    @Volatile
    private var isRenewingToken: Boolean = false

    private val _uiState = MutableStateFlow(VoipUiState())
    val uiState: StateFlow<VoipUiState> = _uiState.asStateFlow()

    fun setPeerInfo(number: String) {
        if (number.isNotBlank()) {
            this.peerNumber = number
        }
    }

    fun setCallId(callId: String) {
        if (callId.isNotBlank()) {
            this.activeCallId = callId.trim()
        }
    }

    fun currentRtcUid(): Int = activeRtcUid

    private fun resolveBackendBaseUrl(): String {
        val idx = tokenServerUrl.indexOf("/agora/token")
        return if (idx > 0) tokenServerUrl.substring(0, idx).trimEnd('/') else BuildConfig.BACKEND_URL.trimEnd('/')
    }

    private fun resolveLocalParticipantId(): String {
        participantIdProvider?.invoke()?.trim()?.takeIf { it.isNotEmpty() }?.let { return it }
        return try {
            val prefs = getApplication<Application>().getSharedPreferences("guardian_secure_prefs", android.content.Context.MODE_PRIVATE)
            val existing = prefs.getString("voip_participant_id", null)
            if (!existing.isNullOrBlank()) {
                existing
            } else {
                val created = "sgi_" + java.util.UUID.randomUUID().toString().replace("-", "").take(16)
                prefs.edit().putString("voip_participant_id", created).apply()
                created
            }
        } catch (_: Exception) {
            "sgi_ephemeral_" + (100000..999999).random()
        }
    }

    private fun deriveDeterministicUid(participantId: String): Int {
        val digest = java.security.MessageDigest.getInstance("SHA-256")
            .digest(participantId.toByteArray(Charsets.UTF_8))
        val raw = ((digest[0].toInt() and 0x7F) shl 24) or
            ((digest[1].toInt() and 0xFF) shl 16) or
            ((digest[2].toInt() and 0xFF) shl 8) or
            (digest[3].toInt() and 0xFF)
        return (raw % (Int.MAX_VALUE - 100000)) + 100000
    }

    suspend fun authenticateCallingSession(
        callingAppKey: String,
        participantId: String = resolveLocalParticipantId(),
    ): String? = withContext(Dispatchers.IO) {
        if (callingAppKey.isBlank()) return@withContext null
        val backendBase = resolveBackendBaseUrl()
        if (backendBase.isBlank()) return@withContext null
        return@withContext try {
            val payload = JSONObject().apply {
                put("participantId", participantId)
                put("deviceId", participantId)
            }
            val request = Request.Builder()
                .url("$backendBase/auth/session")
                .header("x-calling-app-key", callingAppKey)
                .post(payload.toString().toRequestBody("application/json".toMediaType()))
                .build()
            http.newCall(request).execute().use { resp ->
                if (!resp.isSuccessful) return@use null
                val body = resp.body?.string().orEmpty()
                val json = runCatching { JSONObject(body) }.getOrNull() ?: return@use null
                val token = json.optString("sessionToken", "")
                    .ifBlank { json.optString("token", "") }
                    .trim()
                val rtcUid = json.optInt("rtcUid", 0)
                if (token.isNotBlank()) {
                    try {
                        val prefs = getApplication<Application>().getSharedPreferences("guardian_secure_prefs", android.content.Context.MODE_PRIVATE)
                        prefs.edit()
                            .putString("voip_session_token", token)
                            .putInt("voip_session_uid", rtcUid)
                            .apply()
                    } catch (_: Exception) {}
                    token
                } else {
                    null
                }
            }
        } catch (_: Exception) {
            null
        }
    }

    private suspend fun resolveBearerAuthToken(): String? {
        authTokenProvider?.invoke()?.trim()?.takeIf { it.isNotEmpty() }?.let { return it }
        try {
            val prefs = getApplication<Application>().getSharedPreferences("guardian_secure_prefs", android.content.Context.MODE_PRIVATE)
            prefs.getString("voip_session_token", null)?.trim()?.takeIf { it.isNotEmpty() }?.let { return it }
            val configuredAppKey = prefs.getString("calling_app_key", null)?.trim().orEmpty()
            if (configuredAppKey.isNotEmpty()) {
                authenticateCallingSession(configuredAppKey)?.let { return it }
            }
        } catch (_: Exception) {}
        return try {
            val authClass = Class.forName("com.google.firebase.auth.FirebaseAuth")
            val getInstance = authClass.getMethod("getInstance")
            val authInstance = getInstance.invoke(null)
            val currentUser = authClass.getMethod("getCurrentUser").invoke(authInstance) ?: return null
            val task = currentUser.javaClass.getMethod("getIdToken", Boolean::class.javaPrimitiveType).invoke(currentUser, false)
            val tasksClass = Class.forName("com.google.android.gms.tasks.Tasks")
            val awaitMethod = tasksClass.getMethod("await", Class.forName("com.google.android.gms.tasks.Task"))
            val result = awaitMethod.invoke(null, task) ?: return null
            result.javaClass.getMethod("getToken").invoke(result) as? String
        } catch (_: Throwable) {
            null
        }
    }

    init {
        if (agoraAppId.isBlank()) {
            _uiState.value = _uiState.value.copy(connectionBanner = "CALLING NOT CONFIGURED: Agora App ID unconfigured")
        }

        manager.onTokenRenewalNeeded = {
            vmScope.launch {
                val currentChannel = _uiState.value.channelName
                if (currentChannel.isNotBlank()) {
                    renewActiveToken(currentChannel)
                }
            }
        }

        manager.onRemoteUserHungUp = { reason ->
            if (reason == io.agora.rtc2.Constants.USER_OFFLINE_QUIT) {
                CallDiagnostics.log("SIG", "Remote peer hung up (USER_OFFLINE_QUIT)")
                _uiState.value = _uiState.value.copy(connectionBanner = "Remote caller hung up.")
            } else {
                CallDiagnostics.log("SIG", "Remote peer connection dropped/reconnecting (reason=$reason)", LogLevel.WARN)
                _uiState.value = _uiState.value.copy(connectionBanner = "Remote caller connection unstable, waiting...")
            }
        }

        manager.onConnectionStateUpdate = { state, reason ->
            val reasonDesc = VoiceCallManager.mapConnectionReason(reason)
            when (state) {
                1 -> {
                    _uiState.value = _uiState.value.copy(
                        callState = CallConnectionState.DISCONNECTED,
                        connectionBanner = "Disconnected ($reasonDesc)"
                    )
                }
                2 -> {
                    _uiState.value = _uiState.value.copy(
                        callState = CallConnectionState.CONNECTING,
                        connectionBanner = "Connecting to Agora RTC room..."
                    )
                }
                3 -> {
                    _uiState.value = _uiState.value.copy(
                        callState = if (_uiState.value.pills.peerPresent == PillStatus.GREEN) CallConnectionState.PEER_CONNECTED else CallConnectionState.JOINED,
                        connectionBanner = null,
                        diagnosticReason = null
                    )
                }
                4 -> {
                    _uiState.value = _uiState.value.copy(
                        callState = CallConnectionState.RECONNECTING,
                        connectionBanner = "Network unstable, reconnecting... ($reasonDesc)"
                    )
                }
                5 -> {
                    val detail = buildString {
                        append("Agora connection failed: $reasonDesc.")
                        val tokenErr = _uiState.value.diagnosticReason
                        if (!tokenErr.isNullOrBlank()) {
                            append(" [$tokenErr]")
                        }
                        if (reason == 9 || reason == 10) {
                            append(" (RTC Token required by project)")
                        }
                    }
                    _uiState.value = _uiState.value.copy(
                        callState = CallConnectionState.FAILED,
                        connectionBanner = "Call connection failed: $reasonDesc",
                        diagnosticReason = detail
                    )
                }
            }
        }

        manager.onErrorOccurred = { err ->
            val message = VoiceCallManager.mapErrorCode(err)
            CallDiagnostics.log("RTC", "Agora Error: $message", LogLevel.ERROR)
            _uiState.value = _uiState.value.copy(
                callState = CallConnectionState.FAILED,
                connectionBanner = message,
                diagnosticReason = message
            )
        }

        vmScope.launch {
            manager.callConnectionState.collect { state ->
                _uiState.update { cur ->
                    if (state == CallConnectionState.IDLE && cur.callState == CallConnectionState.FAILED && !cur.isCallActive) {
                        cur
                    } else {
                        cur.copy(
                            callState = state,
                            isTranscriptionActive = (state == CallConnectionState.AUDIO_ACTIVE)
                        )
                    }
                }
            }
        }

        vmScope.launch {
            manager.transcriptsFlow.collect { line ->
                if (line.isFinal) {
                    rawTranscriptLines.add(line)
                    rebuildTranscriptUi()
                }
            }
        }
        vmScope.launch {
            manager.riskState.collect { risk ->
                _uiState.update {
                    it.copy(
                        riskScore = risk.riskScore,
                        victimRole = risk.victimRole?.let { r -> roleLabelFor(r) } ?: "Unknown",
                        scammerRole = risk.scammerRole?.let { r -> roleLabelFor(r) } ?: "Unknown",
                        roleConfidence = risk.roleConfidence.toFloat(),
                        topSignals = risk.topSignals,
                        psychologicalPressure = risk.psychologicalPressure
                    )
                }
                rebuildTranscriptUi()

                if (risk.riskScore >= 75 && !familyAlertSent) {
                    familyAlertSent = true
                    val summary = rawTranscriptLines.takeLast(6).joinToString(" ") { it.text }
                    val scamTypeDesc = if (risk.scammerRole != null) "Impersonation / High-Risk Fraud" else "Suspicious Call Pattern"
                    sendFamilyAlert(
                        riskScore = risk.riskScore,
                        callerNumber = peerNumber,
                        scamType = scamTypeDesc,
                        transcriptSummary = summary
                    )
                }
            }
        }
        vmScope.launch {
            manager.isConnected.collect { connected ->
                _uiState.update { it.copy(isConnected = connected) }
            }
        }
        vmScope.launch {
            manager.pillsState.collect { pills ->
                _uiState.update { it.copy(pills = pills) }
            }
        }
        vmScope.launch {
            CallDiagnostics.logs.collect { logs ->
                _uiState.update { it.copy(logs = logs) }
            }
        }
        vmScope.launch {
            manager.sttEngineLabel.collect { label ->
                _uiState.update { it.copy(activeSttEngine = label) }
            }
        }
        vmScope.launch {
            manager.isMuted.collect { muted ->
                _uiState.update { it.copy(isMuted = muted) }
            }
        }
        vmScope.launch {
            manager.isSpeakerphone.collect { speaker ->
                _uiState.update { it.copy(isSpeakerphone = speaker) }
            }
        }
    }

    fun toggleMute() = manager.toggleMute()
    fun toggleSpeakerphone() = manager.toggleSpeakerphone()

    val sttEngineMode: StateFlow<SttEngineMode> = manager.sttEngineMode

    fun setSttEngineMode(mode: SttEngineMode) {
        manager.setSttEngineMode(mode)
    }

    private fun roleLabelFor(speaker: Speaker): String = if (speaker == Speaker.LOCAL) "You" else "Caller"

    private fun rebuildTranscriptUi() {
        val risk = manager.riskState.value
        val uiLines = rawTranscriptLines.map { line ->
            val isVictim = risk.victimRole == line.speaker
            val isScammer = risk.scammerRole == line.speaker
            val label = when {
                isScammer -> if (line.speaker == Speaker.LOCAL) "You (flagged)" else "Scammer"
                isVictim -> if (line.speaker == Speaker.LOCAL) "You" else "Victim"
                line.speaker == Speaker.LOCAL -> "You"
                else -> "Caller"
            }
            TranscriptUiLine(line.speaker, line.text, label)
        }
        _uiState.value = _uiState.value.copy(transcriptLines = uiLines)
    }

    fun startCallWithToken(channelName: String, token: String, peerPhone: String = "", uid: Int = 0, expiresAtMs: Long = 0L) {
        if (peerPhone.isNotBlank()) this.peerNumber = peerPhone
        if (token.isBlank()) {
            val err = "Refusing pre-issued call start: empty RTC token."
            CallDiagnostics.log("RTC", err, LogLevel.ERROR)
            _uiState.update {
                it.copy(
                    isCallActive = false,
                    callState = CallConnectionState.FAILED,
                    diagnosticReason = err,
                    connectionBanner = err
                )
            }
            return
        }
        val effectiveUid = if (uid > 0) uid else deriveDeterministicUid(resolveLocalParticipantId())
        activeRtcUid = effectiveUid
        familyAlertSent = false
        vmScope.launch {
            CallDiagnostics.log("RTC", "Starting call using server-issued RTC token for channel '$channelName' uid=$effectiveUid")
            _uiState.value = _uiState.value.copy(
                isCallActive = true,
                channelName = channelName,
                callState = CallConnectionState.CONNECTING,
                connectionBanner = "Connecting with pre-issued token...",
                diagnosticReason = null,
                isSimulatedCall = false
            )
            if (expiresAtMs > System.currentTimeMillis()) {
                scheduleProactiveTokenRenewal(channelName, expiresAtMs)
            }
            if (onJoinRtcChannel != null) {
                onJoinRtcChannel.invoke(channelName, token, effectiveUid)
            } else {
                manager.startCall(channelName, token, effectiveUid)
            }
        }
    }

    fun startCall(channelName: String, peerPhone: String = "") {
        if (peerPhone.isNotBlank()) this.peerNumber = peerPhone
        familyAlertSent = false
        val requestedUid = if (activeRtcUid > 0) activeRtcUid else deriveDeterministicUid(resolveLocalParticipantId())
        vmScope.launch {
            CallDiagnostics.log("RTC", "Initiating Agora VoIP call for channel '$channelName', uid=$requestedUid, requesting token from $tokenServerUrl...")
            _uiState.value = _uiState.value.copy(
                isCallActive = true,
                channelName = channelName,
                callState = CallConnectionState.REQUESTING_TOKEN,
                connectionBanner = "Requesting authenticated token...",
                diagnosticReason = null,
                isSimulatedCall = false
            )
            val tokenResult = fetchAgoraTokenDetailed(channelName, requestedUid)
            if (tokenResult.error != null || (tokenResult.tokenRequired && tokenResult.token.isBlank())) {
                val errMsg = tokenResult.error ?: "Token required by server but empty token returned."
                CallDiagnostics.log("RTC", "Token acquisition failed: $errMsg (aborting join; no silent unauthenticated fallback)", LogLevel.ERROR)
                _uiState.value = _uiState.value.copy(
                    isCallActive = false,
                    callState = CallConnectionState.FAILED,
                    diagnosticReason = errMsg,
                    connectionBanner = "Calling blocked: $errMsg"
                )
                return@launch
            }

            activeRtcUid = if (tokenResult.uid > 0) tokenResult.uid else requestedUid
            CallDiagnostics.log("RTC", "Acquired token from server (${tokenResult.latencyMs}ms, uid=$activeRtcUid, required=${tokenResult.tokenRequired}), joining '$channelName'")
            _uiState.value = _uiState.value.copy(
                callState = CallConnectionState.CONNECTING,
                connectionBanner = if (tokenResult.tokenRequired) "Connecting to authenticated Agora room..." else "Connecting in testing mode (no certificate)..."
            )
            if (tokenResult.tokenRequired && tokenResult.expiresAtMs > System.currentTimeMillis()) {
                scheduleProactiveTokenRenewal(channelName, tokenResult.expiresAtMs)
            }
            if (onJoinRtcChannel != null) {
                onJoinRtcChannel.invoke(channelName, tokenResult.token, activeRtcUid)
            } else {
                manager.startCall(channelName, tokenResult.token, activeRtcUid)
            }
        }
    }

    private fun scheduleProactiveTokenRenewal(channelName: String, expiresAtMs: Long) {
        tokenRenewalTimerJob?.cancel()
        val remainingMs = expiresAtMs - System.currentTimeMillis()
        if (remainingMs <= 10_000L) return
        val delayMs = maxOf(10_000L, (remainingMs * 80L) / 100L)
        tokenRenewalTimerJob = vmScope.launch {
            kotlinx.coroutines.delay(delayMs)
            if (_uiState.value.isCallActive && _uiState.value.channelName == channelName) {
                renewActiveToken(channelName)
            }
        }
    }

    suspend fun renewActiveToken(channelName: String): Boolean {
        if (isRenewingToken || channelName.isBlank()) return false
        isRenewingToken = true
        return try {
            val uid = if (activeRtcUid > 0) activeRtcUid else deriveDeterministicUid(resolveLocalParticipantId())
            CallDiagnostics.log("RTC", "Renewing RTC token for channel '$channelName', uid=$uid")
            val result = fetchAgoraTokenDetailed(channelName, uid, isRenewal = true)
            if (result.error != null || result.token.isBlank()) {
                CallDiagnostics.log("RTC", "Token renewal failed: ${result.error ?: "empty token"}", LogLevel.WARN)
                false
            } else {
                val sdkRes = onRenewRtcToken?.invoke(result.token) ?: manager.renewToken(result.token)
                if (sdkRes == 0) {
                    if (result.expiresAtMs > System.currentTimeMillis()) {
                        scheduleProactiveTokenRenewal(channelName, result.expiresAtMs)
                    }
                    true
                } else {
                    CallDiagnostics.log("RTC", "RTC SDK renewToken failed with code $sdkRes", LogLevel.WARN)
                    false
                }
            }
        } finally {
            isRenewingToken = false
        }
    }

    fun endCall() {
        stopSimulation()
        tokenRenewalTimerJob?.cancel()
        tokenRenewalTimerJob = null
        familyAlertSent = false
        activeRtcUid = 0
        activeCallId = ""
        manager.endCall()
        _uiState.value = _uiState.value.copy(
            isCallActive = false,
            isConnected = false,
            callState = CallConnectionState.ENDED,
            connectionBanner = null,
            diagnosticReason = null,
            isSimulatedCall = false
        )
    }

    fun simulateScamCall() {
        simulationJob?.cancel()
        _uiState.value = _uiState.value.copy(
            callState = CallConnectionState.AUDIO_ACTIVE,
            isConnected = true,
            isCallActive = true,
            isTranscriptionActive = true,
            isSimulatedCall = true,
            diagnosticReason = null,
            connectionBanner = "DEMO — SYNTHETIC INPUT (Offline Extortion Simulation)"
        )
        simulationJob = viewModelScope.launch {
            val script = listOf(
                Pair(Speaker.REMOTE, "This is Officer Rathore from CBI Cyber Crime Cell Mumbai."),
                Pair(Speaker.LOCAL, "Hello? Officer, why are you calling me?"),
                Pair(Speaker.REMOTE, "A parcel shipped in your name to Cambodia containing illegal narcotics was seized at customs."),
                Pair(Speaker.LOCAL, "I never sent any parcel, this must be a mistake!"),
                Pair(Speaker.REMOTE, "Your Aadhaar number is linked. A non-bailable arrest warrant has been issued. You are placed under digital arrest right now."),
                Pair(Speaker.LOCAL, "Sir please help me, I am innocent, what should I do?"),
                Pair(Speaker.REMOTE, "Do not disconnect this line. Transfer Rs 45,000 verification clearance fee to RBI Treasury account or police will arrive at your home in 30 minutes.")
            )

            rawTranscriptLines.clear()
            for ((speaker, text) in script) {
                kotlinx.coroutines.delay(1600)
                rawTranscriptLines.add(TranscriptLine(speaker, text, isFinal = true))
                val currentRisk = when (rawTranscriptLines.size) {
                    1 -> 25
                    2 -> 25
                    3 -> 55
                    4 -> 55
                    5 -> 78
                    6 -> 78
                    7 -> 92
                    else -> _uiState.value.riskScore
                }
                val tactics = mutableListOf<String>()
                if (rawTranscriptLines.size >= 1) tactics.add("Authority Impersonation (CBI / Police)")
                if (rawTranscriptLines.size >= 3) tactics.add("Illegal Parcel Narcotics Pretext")
                if (rawTranscriptLines.size >= 5) tactics.add("Digital Arrest & Isolation")
                if (rawTranscriptLines.size >= 7) tactics.add("Urgent Treasury Verification Fee Extortion")

                _uiState.value = _uiState.value.copy(
                    callState = CallConnectionState.AUDIO_ACTIVE,
                    isTranscriptionActive = true,
                    riskScore = currentRisk,
                    victimRole = "You",
                    scammerRole = "Caller (Flagged)",
                    roleConfidence = 0.94f,
                    topSignals = tactics,
                    psychologicalPressure = if (currentRisk >= 75) "Digital Arrest & Police Seclusion" else null,
                    pills = DiagnosticsPillsState(
                        rtcJoined = PillStatus.GREEN,
                        peerPresent = PillStatus.GREEN,
                        localPcmFlowing = PillStatus.GREEN,
                        remotePcmFlowing = PillStatus.GREEN,
                        sttLocalStatus = PillStatus.GREEN,
                        sttRemoteStatus = PillStatus.GREEN
                    )
                )
                rebuildTranscriptUi()

                if (currentRisk >= 75 && !familyAlertSent) {
                    familyAlertSent = true
                    sendFamilyAlert(
                        riskScore = currentRisk,
                        callerNumber = peerNumber.ifBlank { "+91 98765 43210 (Scam Simulation)" },
                        scamType = "Digital Arrest Extortion",
                        transcriptSummary = text
                    )
                }
            }
        }
    }

    fun stopSimulation() {
        simulationJob?.cancel()
        simulationJob = null
        _uiState.value = _uiState.value.copy(
            isSimulatedCall = false,
            callState = CallConnectionState.IDLE,
            isTranscriptionActive = false,
            connectionBanner = null,
            diagnosticReason = null
        )
    }

    data class TokenFetchResult(
        val token: String,
        val latencyMs: Long,
        val error: String? = null,
        val uid: Int = 0,
        val expiresAtMs: Long = 0L,
        val tokenRequired: Boolean = true
    )

    suspend fun fetchAgoraTokenDetailed(
        channelName: String,
        requestedUid: Int = 0,
        isRenewal: Boolean = false
    ): TokenFetchResult = withContext(Dispatchers.IO) {
        val startTs = System.currentTimeMillis()
        val participantId = resolveLocalParticipantId()
        val uidToUse = if (requestedUid > 0) requestedUid else deriveDeterministicUid(participantId)
        val bearer = resolveBearerAuthToken()
        val backendBase = resolveBackendBaseUrl()

        try {
            val reqBuilder = Request.Builder()
            if (!bearer.isNullOrBlank()) {
                reqBuilder.header("Authorization", "Bearer $bearer")
            }
            reqBuilder.header("x-participant-uid", participantId)

            val request = when {
                activeCallId.isNotBlank() -> {
                    reqBuilder
                        .url("$backendBase/calls/$activeCallId/token?uid=$uidToUse")
                        .get()
                        .build()
                }
                isRenewal -> {
                    val bodyJson = JSONObject().apply {
                        put("channelName", channelName)
                        put("uid", uidToUse)
                    }
                    reqBuilder
                        .url("$backendBase/agora/token/renew")
                        .post(bodyJson.toString().toRequestBody("application/json".toMediaType()))
                        .build()
                }
                else -> {
                    reqBuilder
                        .url("$tokenServerUrl?channelName=$channelName&uid=$uidToUse")
                        .get()
                        .build()
                }
            }

            http.newCall(request).execute().use { resp ->
                val latency = System.currentTimeMillis() - startTs
                val body = resp.body?.string()
                CallDiagnostics.log("RTC", "Token HTTP response code: ${resp.code} (${latency}ms)")
                if (resp.isSuccessful && !body.isNullOrBlank()) {
                    val json = JSONObject(body)
                    val token = json.optString("token", "")
                    val boundUid = json.optInt("uid", uidToUse)
                    val expiresAtMs = json.optLong("expiresAt", 0L)
                    val tokenRequired = json.optBoolean("tokenRequired", true)
                    if (token.isNotBlank()) {
                        CallDiagnostics.log("RTC", "Token received successfully (length=${token.length}, uid=$boundUid)")
                        TokenFetchResult(
                            token = token,
                            latencyMs = latency,
                            error = null,
                            uid = boundUid,
                            expiresAtMs = expiresAtMs,
                            tokenRequired = tokenRequired
                        )
                    } else if (!tokenRequired) {
                        CallDiagnostics.log("RTC", "Server authorized App-ID-only testing mode (tokenRequired=false)", LogLevel.WARN)
                        TokenFetchResult(
                            token = "",
                            latencyMs = latency,
                            error = null,
                            uid = boundUid,
                            expiresAtMs = expiresAtMs,
                            tokenRequired = false
                        )
                    } else {
                        TokenFetchResult(
                            token = "",
                            latencyMs = latency,
                            error = "Backend returned empty token while tokenRequired=true",
                            uid = boundUid,
                            tokenRequired = true
                        )
                    }
                } else {
                    val serverErr = if (!body.isNullOrBlank()) {
                        runCatching { JSONObject(body).optString("message").ifBlank { JSONObject(body).optString("error") } }.getOrNull().orEmpty()
                    } else ""
                    val msg = if (serverErr.isNotBlank()) "HTTP ${resp.code}: $serverErr" else "Backend returned HTTP ${resp.code}"
                    TokenFetchResult("", latency, error = msg, uid = uidToUse, tokenRequired = true)
                }
            }
        } catch (e: java.net.ConnectException) {
            val latency = System.currentTimeMillis() - startTs
            CallDiagnostics.log("RTC", "Token server connection refused at $tokenServerUrl (${latency}ms)", LogLevel.WARN)
            TokenFetchResult("", latency, "Token backend unreachable at $tokenServerUrl (Connection refused)", uid = uidToUse)
        } catch (e: java.net.SocketTimeoutException) {
            val latency = System.currentTimeMillis() - startTs
            CallDiagnostics.log("RTC", "Token server timed out at $tokenServerUrl", LogLevel.WARN)
            TokenFetchResult("", latency, "Token backend timed out at $tokenServerUrl", uid = uidToUse)
        } catch (e: SecurityException) {
            val latency = System.currentTimeMillis() - startTs
            CallDiagnostics.log("RTC", "Cleartext HTTP blocked by network security policy", LogLevel.WARN)
            TokenFetchResult("", latency, "Cleartext HTTP traffic blocked by Android security policy", uid = uidToUse)
        } catch (e: Exception) {
            val latency = System.currentTimeMillis() - startTs
            CallDiagnostics.log("RTC", "Token request exception: ${e.message}", LogLevel.WARN)
            TokenFetchResult("", latency, e.message ?: "Token request failed", uid = uidToUse)
        }
    }

    private suspend fun fetchAgoraToken(channelName: String): String = fetchAgoraTokenDetailed(channelName).token

    private fun sendFamilyAlert(
        riskScore: Int,
        callerNumber: String,
        scamType: String,
        transcriptSummary: String
    ) {
        vmScope.launch(Dispatchers.IO) {
            val app = getApplication<Application>()
            val effectiveCaller = callerNumber.ifBlank { _uiState.value.channelName.ifBlank { "VoIP Caller" } }
            val backendUrl = BuildConfig.BACKEND_URL.trimEnd('/')
            val bearer = resolveBearerAuthToken()

            // 1. Dispatch to configured Saved Emergency Contact (authenticated with same bearer session)
            try {
                val sentToTrusted = com.guardian.app.protect.advanced.TrustedContactAlertSender.sendAlert(
                    context = app.applicationContext,
                    callerNumber = effectiveCaller,
                    riskScore = riskScore,
                    topSignals = listOf(scamType, "Psychological Coercion / Urgency"),
                    backendUrl = backendUrl,
                    bearerToken = bearer
                )
                if (sentToTrusted) {
                    CallDiagnostics.log("SIG", "Trusted contact alert HTTP request accepted by server.")
                } else {
                    CallDiagnostics.log("SIG", "Saved contact alert skipped or failed policy/transport check")
                }
            } catch (e: Exception) {
                CallDiagnostics.log("SIG", "Trusted contact alert error: ${e.message}", LogLevel.WARN)
            }

            // 2. Dispatch to Ably + FCM family mesh
            try {
                val prefs = app.getSharedPreferences("guardian_secure_prefs", android.content.Context.MODE_PRIVATE)
                val userId = prefs.getString("user_id", "protected_user_1") ?: "protected_user_1"

                val payload = JSONObject().apply {
                    put("protectedUserId", userId)
                    put("callerNumber", effectiveCaller)
                    put("riskScore", riskScore)
                    put("scamType", scamType)
                    put("transcriptSummary", transcriptSummary)
                    put("alertType", "scam_detected")
                }

                val body = payload.toString().toRequestBody("application/json".toMediaType())
                val reqBuilder = Request.Builder()
                    .url("$backendUrl/alerts/family")
                    .post(body)
                if (!bearer.isNullOrBlank()) {
                    reqBuilder.header("Authorization", "Bearer $bearer")
                }

                http.newCall(reqBuilder.build()).execute().use { resp ->
                    CallDiagnostics.log("SIG", "Family mesh alert dispatched (status=${resp.code}, risk=$riskScore)")
                }
            } catch (e: Exception) {
                CallDiagnostics.log("SIG", "Failed to dispatch family mesh alert: ${e.message}", LogLevel.WARN)
            }
        }
    }



    override fun onCleared() {
        super.onCleared()
        if (_uiState.value.isCallActive) manager.endCall()
        if (customDispatcher != null) vmScope.cancel()
    }
}
