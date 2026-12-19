package com.susagi.pipeline

import android.content.Context
import com.guardian.app.voip.CallDiagnostics
import com.guardian.app.voip.LogLevel
import com.susagi.audio.AudioFrameBridge
import com.susagi.audio.AudioFramePipeline
import com.susagi.audio.NormalizedAudioChunk
import com.susagi.risk.GeminiRoleClient
import com.susagi.risk.LiveRiskEngine
import com.susagi.risk.RiskResult
import com.susagi.stt.DualSttController
import com.susagi.stt.SttEngineMode
import com.susagi.stt.TranscriptLine
import com.susagi.stt.TranscriptMerger
import io.agora.rtc2.Constants
import io.agora.rtc2.RtcEngine
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

data class ImmediateCallWarning(
    val riskScore: Int,
    val severity: String,
    val threatType: String,
    val reason: String,
    val observedAtMs: Long = System.currentTimeMillis()
)

enum class PipelineState {
    IDLE,
    INITIALIZING,
    READY,
    RUNNING,
    STOPPING,
    ERROR_OBSERVER_FAILED
}

/**
 * GuardianPipelineCoordinator
 *
 * Reconciled with the session-aware [AudioFrameBridge] / [AudioFramePipeline] contract (Work Package D4):
 * - Enforces observer registration verification (non-zero Agora observer result aborts transition to RUNNING).
 * - Requires genuine normalized chunk arrival before claiming audio protection is actively receiving frames.
 * - Drops stale callbacks from invalidated or previous call sessions.
 */
class GuardianPipelineCoordinator(
    private val geminiApiKey: String,
    private val bhashiniEndpoint: String,
    private val bhashiniToken: String? = null,
    private var initialLanguage: String = "hi",
    private val context: Context? = null,
    initialEngineMode: SttEngineMode = SttEngineMode.BHASHINI_ONLINE,
    localSttTransport: com.susagi.stt.SttTransport? = null,
    remoteSttTransport: com.susagi.stt.SttTransport? = null
) {
    private val _pipelineState = MutableStateFlow(PipelineState.IDLE)
    val pipelineState: StateFlow<PipelineState> = _pipelineState.asStateFlow()

    private val _isObserverRegistered = MutableStateFlow(false)
    val isObserverRegistered: StateFlow<Boolean> = _isObserverRegistered.asStateFlow()

    private val _hasLocalFrameArrived = MutableStateFlow(false)
    val hasLocalFrameArrived: StateFlow<Boolean> = _hasLocalFrameArrived.asStateFlow()

    private val _hasRemoteFrameArrived = MutableStateFlow(false)
    val hasRemoteFrameArrived: StateFlow<Boolean> = _hasRemoteFrameArrived.asStateFlow()

    private val _isProtectionActivelyReceivingAudio = MutableStateFlow(false)
    val isProtectionActivelyReceivingAudio: StateFlow<Boolean> = _isProtectionActivelyReceivingAudio.asStateFlow()

    private val _immediateDeterministicWarning = MutableStateFlow<ImmediateCallWarning?>(null)
    val immediateDeterministicWarning: StateFlow<ImmediateCallWarning?> = _immediateDeterministicWarning.asStateFlow()

    private val escalatedSegmentsInSession = java.util.Collections.synchronizedSet(mutableSetOf<String>())

    val merger = TranscriptMerger()
    private val geminiClient = GeminiRoleClient(apiKey = geminiApiKey)
    val threatEngine = com.susagi.intelligence.UnifiedThreatEngine()
    val riskEngine = LiveRiskEngine(geminiClient, merger, threatEngine)

    val dualStt = DualSttController(
        language = initialLanguage,
        endpointUrl = bhashiniEndpoint,
        authToken = bhashiniToken,
        merger = merger,
        localTransport = localSttTransport,
        remoteTransport = remoteSttTransport,
        context = context,
        initialEngineMode = initialEngineMode
    )

    val sttEngineMode: StateFlow<SttEngineMode> = dualStt.engineMode
    val sttEngineLabel: StateFlow<String> = dualStt.activeEngineLabel

    fun setSttEngineMode(mode: SttEngineMode) {
        dualStt.setEngineMode(mode)
    }

    @Volatile
    private var activeSessionId: Long = 0L

    fun currentCallSessionId(): String? = activeSessionId.takeIf { it != 0L }?.let { "call-$it" }

    val localPipeline = AudioFramePipeline(label = "local") { _ -> }.apply {
        onNormalizedChunkReady = { chunk: NormalizedAudioChunk ->
            handleNormalizedChunk(chunk, isLocal = true)
        }
    }

    val remotePipeline = AudioFramePipeline(label = "remote") { _ -> }.apply {
        onNormalizedChunkReady = { chunk: NormalizedAudioChunk ->
            handleNormalizedChunk(chunk, isLocal = false)
        }
    }

    private var audioFrameBridge: AudioFrameBridge? = null
    private var boundRtcEngine: RtcEngine? = null
    private val sgiForwardScope = kotlinx.coroutines.CoroutineScope(
        kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default
    )

    init {
        sgiForwardScope.launch {
            merger.transcriptUpdates.collect { line ->
                val session = activeSessionId
                if (session == 0L || _pipelineState.value != PipelineState.RUNNING) return@collect
                val callSessId = "call-$session"
                val windowText = merger.getRecentTranscriptWindow(windowMs = 60_000L)
                val evalText = windowText.ifBlank { line.text }
                if (!line.isFinal && line.text.trim().length < 28) return@collect

                // Fast Assessment Path (<10ms on streaming partials & finals; never blocks slow LLM or audio)
                val detRes = threatEngine.analyzeCallTranscript(evalText)
                val detRisk = when {
                    detRes.riskScore >= 70 -> com.susagi.safety.Risk.HIGH
                    detRes.riskScore >= 35 -> com.susagi.safety.Risk.REVIEW
                    else -> com.susagi.safety.Risk.LOW
                }
                val fastWarnThreshold = if (line.isFinal) 40 else 55
                if (detRes.riskScore >= fastWarnThreshold) {
                    val reason = detRes.detectedTactics.firstOrNull()
                        ?: detRes.explanation.ifBlank { detRes.threatType }
                    val prev = _immediateDeterministicWarning.value
                    if (prev == null || detRes.riskScore > prev.riskScore || reason != prev.reason) {
                        _immediateDeterministicWarning.value = ImmediateCallWarning(
                            riskScore = detRes.riskScore,
                            severity = detRes.severity,
                            threatType = detRes.threatType,
                            reason = reason
                        )
                    }
                }

                if (line.isFinal) {
                    // Always append final turn to session memory so gradual multi-turn escalation preserves history
                    com.susagi.agent.orchestration.SgiGuardianRuntime.memorySystem.appendSessionTurn(
                        com.susagi.agent.memory.SessionTurnMemory(
                            sessionId = callSessId,
                            speaker = line.source.name,
                            redactedUtterance = line.text,
                            timestampMs = line.timestampMs,
                            observedRiskBand = detRisk.name
                        )
                    )

                    // Deep Investigation Path gated to meaningful final segments
                    val normKey = "${line.source.name}:${line.text.trim().lowercase()}"
                    val wordCount = line.text.trim().split(Regex("""\s+""")).count { it.isNotBlank() }
                    val isMeaningfulSegment = wordCount >= 6 || detRes.riskScore >= 35 || line.text.length >= 32
                    if (isMeaningfulSegment && escalatedSegmentsInSession.add(normKey)) {
                        val windowLines = evalText.lines().filter { it.isNotBlank() }
                        com.susagi.agent.orchestration.SgiGuardianRuntime.submitTranscriptEvent(
                            context = context,
                            sessionId = callSessId,
                            speaker = line.source.name,
                            utterance = line.text,
                            language = initialLanguage,
                            recentWindow = windowLines,
                            observedRisk = detRisk
                        )
                    }
                }
            }
        }
    }

    val transcriptsFlow: SharedFlow<TranscriptLine> = merger.transcriptUpdates
    val riskFlow: StateFlow<RiskResult> = riskEngine.riskResult

    val isLocalSttConnected: StateFlow<Boolean> = dualStt.isLocalConnected
    val isRemoteSttConnected: StateFlow<Boolean> = dualStt.isRemoteConnected

    private fun handleNormalizedChunk(chunk: NormalizedAudioChunk, isLocal: Boolean) {
        val currentSession = activeSessionId
        if (currentSession == 0L || chunk.sessionId != currentSession || _pipelineState.value != PipelineState.RUNNING) {
            return
        }
        if (isLocal) {
            _hasLocalFrameArrived.value = true
            dualStt.pushLocalPcmBytes(chunk.pcmBytes, sampleRate = 16000)
        } else {
            _hasRemoteFrameArrived.value = true
            dualStt.pushRemotePcmBytes(chunk.pcmBytes, sampleRate = 16000)
        }
        updateActiveProtectionFlag()
    }

    private fun updateActiveProtectionFlag() {
        _isProtectionActivelyReceivingAudio.value =
            _pipelineState.value == PipelineState.RUNNING &&
                _isObserverRegistered.value &&
                (_hasLocalFrameArrived.value || _hasRemoteFrameArrived.value)
    }

    /**
     * Initializes and starts the audio and intelligence pipeline.
     * Verifies Agora [RtcEngine.registerAudioFrameObserver] return status before transitioning to RUNNING.
     */
    fun attachToAgora(rtcEngine: RtcEngine): Boolean {
        return attachToAgoraInternal(
            setAudioParams = {
                rtcEngine.setRecordingAudioFrameParameters(
                    16000, 1, Constants.RAW_AUDIO_FRAME_OP_MODE_READ_ONLY, 1600
                )
                rtcEngine.setPlaybackAudioFrameParameters(
                    16000, 1, Constants.RAW_AUDIO_FRAME_OP_MODE_READ_ONLY, 1600
                )
                rtcEngine.setPlaybackAudioFrameBeforeMixingParameters(16000, 1)
            },
            registerObserver = { bridge ->
                rtcEngine.registerAudioFrameObserver(bridge)
            },
            boundEngine = rtcEngine
        )
    }

    internal fun attachWithCustomRegistrar(registerObserver: (AudioFrameBridge) -> Int): Boolean {
        return attachToAgoraInternal(
            setAudioParams = {},
            registerObserver = registerObserver,
            boundEngine = null
        )
    }

    private fun attachToAgoraInternal(
        setAudioParams: () -> Unit,
        registerObserver: (AudioFrameBridge) -> Int,
        boundEngine: RtcEngine?
    ): Boolean {
        if (_pipelineState.value == PipelineState.RUNNING) return true
        _pipelineState.value = PipelineState.INITIALIZING
        _isObserverRegistered.value = false
        _hasLocalFrameArrived.value = false
        _hasRemoteFrameArrived.value = false
        _isProtectionActivelyReceivingAudio.value = false
        CallDiagnostics.log("PIPELINE", "Initializing Guardian Pipeline...")

        this.boundRtcEngine = boundEngine

        try {
            setAudioParams()
        } catch (e: Throwable) {
            CallDiagnostics.log("PIPELINE", "Agora audio frame parameter configuration warning: ${e.message}", LogLevel.WARN)
        }

        val bridge = AudioFrameBridge(
            localPipeline = localPipeline,
            remotePipeline = remotePipeline
        ) { remoteUid ->
            CallDiagnostics.log("PIPELINE", "Remote participant audio UID detected: $remoteUid")
        }
        val newSession = bridge.resetSession()
        this.activeSessionId = newSession
        this.audioFrameBridge = bridge

        val resObserver = try {
            registerObserver(bridge)
        } catch (e: Throwable) {
            CallDiagnostics.log("PIPELINE", "registerAudioFrameObserver exception: ${e.message}", LogLevel.ERROR)
            -1
        }
        CallDiagnostics.log("PIPELINE", "registerAudioFrameObserver result code: $resObserver")

        if (resObserver != 0) {
            bridge.invalidateSession()
            this.audioFrameBridge = null
            this.boundRtcEngine = null
            this.activeSessionId = 0L
            _isObserverRegistered.value = false
            _pipelineState.value = PipelineState.ERROR_OBSERVER_FAILED
            CallDiagnostics.log(
                "PIPELINE",
                "Aborting pipeline start: registerAudioFrameObserver failed with code $resObserver",
                LogLevel.ERROR
            )
            return false
        }

        _isObserverRegistered.value = true
        localPipeline.start()
        remotePipeline.start()
        dualStt.start()
        riskEngine.start()
        com.susagi.agent.orchestration.SgiGuardianRuntime.registerCallSession(
            sessionId = "call-$newSession",
            participantConsentGranted = true // Caller attached pipeline observer inside active VoIP call session
        )

        _pipelineState.value = PipelineState.RUNNING
        CallDiagnostics.log("PIPELINE", "Guardian Pipeline observer registered (session=$newSession); awaiting first PCM frame")
        return true
    }

    /**
     * Starts a controlled virtual-audio pipeline session without requiring live Agora RTC credentials.
     * Routes PCM audio chunks through the exact same [AudioFramePipeline] -> [DualSttController] -> [SgiGuardianRuntime] flow.
     */
    fun startVirtualAudioSession(participantConsentGranted: Boolean = true): String? {
        if (!attachWithCustomRegistrar { 0 }) return null
        val sess = currentCallSessionId() ?: return null
        com.susagi.agent.orchestration.SgiGuardianRuntime.registerCallSession(
            sessionId = sess,
            participantConsentGranted = participantConsentGranted
        )
        return sess
    }

    /**
     * Feeds raw 16kHz PCM audio bytes into the controlled virtual call pipeline ([AudioFramePipeline]).
     */
    fun feedVirtualAudioPcm(isLocal: Boolean, pcmBytes: ByteArray, sampleRate: Int = 16000) {
        if (activeSessionId == 0L || _pipelineState.value != PipelineState.RUNNING || pcmBytes.isEmpty()) return
        if (isLocal) {
            localPipeline.onRawPcm(pcmBytes, 0, pcmBytes.size, sampleRate, 1)
        } else {
            remotePipeline.onRawPcm(pcmBytes, 0, pcmBytes.size, sampleRate, 1)
        }
    }

    fun setLanguage(language: String) {
        this.initialLanguage = language
        dualStt.setLanguage(language)
    }

    /**
     * Gracefully stops and decouples all pipeline components, invalidating the active session first
     * so late audio or STT callbacks cannot leak after call termination.
     */
    fun stop() {
        if (_pipelineState.value == PipelineState.IDLE) return
        _pipelineState.value = PipelineState.STOPPING
        val prevSession = activeSessionId
        CallDiagnostics.log("PIPELINE", "Stopping Guardian Pipeline (session=$prevSession)...")

        activeSessionId = 0L
        if (prevSession != 0L) {
            com.susagi.agent.orchestration.SgiGuardianRuntime.endCallSession("call-$prevSession")
        }
        audioFrameBridge?.invalidateSession()
        _isObserverRegistered.value = false
        _hasLocalFrameArrived.value = false
        _hasRemoteFrameArrived.value = false
        _isProtectionActivelyReceivingAudio.value = false

        boundRtcEngine?.let { rtc ->
            try {
                rtc.registerAudioFrameObserver(null)
            } catch (e: Exception) {
                CallDiagnostics.log("PIPELINE", "Error unregistering audio frame observer: ${e.message}", LogLevel.WARN)
            }
        }
        audioFrameBridge = null
        boundRtcEngine = null

        localPipeline.stop()
        remotePipeline.stop()
        dualStt.close()
        riskEngine.stop()
        merger.clear()
        escalatedSegmentsInSession.clear()
        _immediateDeterministicWarning.value = null

        _pipelineState.value = PipelineState.IDLE
        CallDiagnostics.log("PIPELINE", "Guardian Pipeline stopped cleanly (IDLE)")
    }
}
