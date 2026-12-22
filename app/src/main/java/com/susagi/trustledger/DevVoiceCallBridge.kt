package com.susagi.trustledger

import android.content.Context
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import com.susagi.agent.orchestration.SecurityObservation
import com.susagi.agent.orchestration.SgiGuardianRuntime
import com.susagi.call.DEV_PROVIDER_LABEL
import com.susagi.call.DevRelayAudioClient
import com.susagi.call.VoipCallViewModel
import com.susagi.intelligence.CanonicalInputType
import com.susagi.intelligence.UnifiedThreatEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString.Companion.toByteString
import org.json.JSONObject
import java.util.UUID
import java.util.concurrent.TimeUnit

data class DevVoiceIncomingCall(
    val channelName: String,
    val callerId: String,
    val calleeId: String
)

data class DevVoiceCallUiState(
    val status: String = "IDLE", // IDLE, LISTENING, RINGING, CONNECTING, CONNECTED, PAUSED, ENDED, ERROR
    val roomCode: String = "gx_demo01",
    val callIncidentId: String = "",
    val providerLabel: String = DEV_PROVIDER_LABEL,
    val incomingCall: DevVoiceIncomingCall? = null,
    val whisperStreamingConnected: Boolean = false,
    val isMuted: Boolean = false,
    val isPaused: Boolean = false,
    val rxBytes: Long = 0L,
    val rxChunks: Long = 0L,
    val partialTranscript: String = "",
    val finalTranscripts: List<String> = emptyList(),
    val preliminaryWarning: String? = null,
    val neuralRiskBand: String? = null,
    val neuralCategory: String? = null,
    val neuralExplanation: String? = null,
    val neuralModelIdentity: String? = null,
    val actionReceipt: String? = null,
    val error: String? = null,
    // Measured Phase 7 timestamps (epoch ms)
    val callStartedAtMs: Long = 0L,
    val firstRxAudioAtMs: Long = 0L,
    val firstPartialAtMs: Long = 0L,
    val firstWarningAtMs: Long = 0L,
    val finalNeuralAtMs: Long = 0L,
    val actionAtMs: Long = 0L
)

/**
 * Directive 025 Phases 6 & 7:
 * Real authenticated Development Voice Call bridge (NON-AGORA) connecting:
 *   Browser WAV/Mic -> Node /ws/dev-call-audio -> Android DevRelayAudioClient (16kHz PCM16)
 *   -> Whisper CPU streaming (/ws/stt) -> Immediate deterministic warning
 *   -> Non-blocking async Qwen investigation -> Protective Pause/Resume/End -> TrustLedger.
 * Zero transcript injection: only genuine received PCM16 bytes are sent to Whisper.
 */
object DevVoiceCallBridge {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val _state = MutableStateFlow(DevVoiceCallUiState())
    val state: StateFlow<DevVoiceCallUiState> = _state.asStateFlow()

    private val wsHttp = OkHttpClient.Builder()
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.SECONDS)
        .pingInterval(20, TimeUnit.SECONDS)
        .build()

    @Volatile private var relayClient: DevRelayAudioClient? = null
    @Volatile private var whisperWs: WebSocket? = null
    @Volatile private var audioTrack: AudioTrack? = null
    @Volatile private var pendingPollJob: Job? = null
    @Volatile private var neuralJob: Job? = null
    @Volatile private var appContext: Context? = null
    @Volatile private var activeRoom: String = ""
    @Volatile private var activeIncidentId: String = ""
    @Volatile private var lastPartialSeen: String = ""
    @Volatile private var lastNeuralTranscriptDigest: String = ""
    @Volatile private var totalFinalText = StringBuilder()

    private val threatEngine = UnifiedThreatEngine()

    fun startListeningForCalls(context: Context) {
        val ctx = context.applicationContext ?: context
        appContext = ctx
        pendingPollJob?.cancel()
        _state.update { it.copy(status = if (it.status == "CONNECTED" || it.status == "PAUSED") it.status else "LISTENING", error = null) }
        pendingPollJob = scope.launch {
            while (true) {
                if (_state.value.status !in setOf("CONNECTED", "PAUSED", "CONNECTING")) {
                    runCatching {
                        val base = VoipCallViewModel.resolveBackendUrl(ctx)
                        val pid = VoipCallViewModel.resolveOrCreateParticipantId(ctx)
                        val tok = VoipCallViewModel.resolveAuthBearerForActivity(ctx, pid, false, base)
                        if (!tok.isNullOrBlank()) {
                            val req = Request.Builder()
                                .url("$base/dev/call/pending")
                                .header("Authorization", "Bearer $tok")
                                .get()
                                .build()
                            wsHttp.newCall(req).execute().use { resp ->
                                if (resp.isSuccessful) {
                                    val arr = JSONObject(resp.body?.string().orEmpty()).optJSONArray("calls")
                                    if (arr != null && arr.length() > 0) {
                                        val c = arr.getJSONObject(0)
                                        val inc = DevVoiceIncomingCall(
                                            channelName = c.optString("channelName", "gx_demo01"),
                                            callerId = c.optString("callerId", "browser-caller"),
                                            calleeId = c.optString("calleeId", "*")
                                        )
                                        _state.update { cur ->
                                            cur.copy(
                                                status = "RINGING",
                                                incomingCall = inc,
                                                roomCode = inc.channelName
                                            )
                                        }
                                    } else if (_state.value.status == "RINGING") {
                                        _state.update { it.copy(status = "LISTENING", incomingCall = null) }
                                    }
                                }
                            }
                        }
                    }
                }
                delay(2000L)
            }
        }
    }

    fun stopListeningForCalls() {
        pendingPollJob?.cancel()
        pendingPollJob = null
        if (_state.value.status in setOf("LISTENING", "RINGING")) {
            _state.update { it.copy(status = "IDLE", incomingCall = null) }
        }
    }

    fun declineIncomingCall(context: Context) {
        val ctx = context.applicationContext ?: context
        val inc = _state.value.incomingCall ?: return
        scope.launch {
            val base = VoipCallViewModel.resolveBackendUrl(ctx)
            val pid = VoipCallViewModel.resolveOrCreateParticipantId(ctx)
            val tok = VoipCallViewModel.resolveAuthBearerForActivity(ctx, pid, false, base) ?: return@launch
            DevRelayAudioClient(base, tok, {}, {}, {}).sendAction(inc.channelName, "decline")
            _state.update { it.copy(status = "LISTENING", incomingCall = null) }
        }
    }

    fun acceptOrJoinCall(context: Context, roomCode: String, sendAcceptAction: Boolean = false) {
        val ctx = context.applicationContext ?: context
        appContext = ctx
        val cleanRoom = roomCode.trim().ifBlank { "gx_demo01" }
        closeSocketsOnly()
        activeRoom = cleanRoom
        activeIncidentId = "tl-call-${UUID.randomUUID().toString().replace("-", "").take(8)}"
        lastPartialSeen = ""
        lastNeuralTranscriptDigest = ""
        totalFinalText = StringBuilder()
        val now = System.currentTimeMillis()
        _state.value = DevVoiceCallUiState(
            status = "CONNECTING",
            roomCode = cleanRoom,
            callIncidentId = activeIncidentId,
            callStartedAtMs = now
        )
        scope.launch {
            val base = VoipCallViewModel.resolveBackendUrl(ctx)
            val pid = VoipCallViewModel.resolveOrCreateParticipantId(ctx)
            val tok = VoipCallViewModel.resolveAuthBearerForActivity(ctx, pid, false, base)
            if (tok.isNullOrBlank()) {
                _state.update { it.copy(status = "ERROR", error = "No backend auth session (check Calling App Key)") }
                return@launch
            }
            if (sendAcceptAction) {
                DevRelayAudioClient(base, tok, {}, {}, {}).sendAction(cleanRoom, "accept")
            }
            // Start real audio playback safely (optional — never crashes on headless/muted devices)
            initAudioTrackSafe()
            // Connect genuine streaming Whisper CPU INT8 /ws/stt
            connectWhisperStreaming(ctx)
            // Connect authenticated DevRelayAudioClient /ws/dev-call-audio
            val relay = DevRelayAudioClient(
                backendBaseUrl = base,
                bearerToken = tok,
                onRemotePcmBytes = { bytes -> handleIncomingPcm(bytes) },
                onControlEvent = { ev -> handleControlEvent(ev) },
                onClosedOrFailed = { reason ->
                    if (_state.value.status !in setOf("ENDED", "IDLE")) {
                        _state.update { it.copy(status = "ENDED", error = reason) }
                    }
                }
            )
            relayClient = relay
            relay.connectWebSocket(cleanRoom)
            TrustLedgerRecorder.recordAsync(
                context = ctx,
                incidentId = activeIncidentId,
                sessionId = activeIncidentId,
                eventType = TrustLedgerEventType.CALL_STARTED,
                actor = "DevVoiceCallBridge",
                riskBand = "UNKNOWN",
                summary = "stage=DEV_CALL_CONNECTED room=$cleanRoom provider=$DEV_PROVIDER_LABEL"
            )
            _state.update { it.copy(status = "CONNECTED") }
        }
    }

    private fun initAudioTrackSafe() {
        runCatching {
            val minBuf = AudioTrack.getMinBufferSize(16000, AudioFormat.CHANNEL_OUT_MONO, AudioFormat.ENCODING_PCM_16BIT).coerceAtLeast(6400)
            audioTrack = AudioTrack.Builder()
                .setAudioAttributes(
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                        .build()
                )
                .setAudioFormat(
                    AudioFormat.Builder()
                        .setSampleRate(16000)
                        .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                        .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                        .build()
                )
                .setBufferSizeInBytes(minBuf * 2)
                .setTransferMode(AudioTrack.MODE_STREAM)
                .build()
                .also { it.play() }
        }
    }

    private fun connectWhisperStreaming(ctx: Context) {
        val wCfg = DevCompanionAndVoiceClient.loadWhisperConfig(ctx) ?: run {
            _state.update { it.copy(error = "Whisper STT config missing (run START_SUSAGI_DEMO.ps1)") }
            return
        }
        val (baseUrl, tok) = wCfg
        val wsUrl = baseUrl.replaceFirst("https://", "wss://").replaceFirst("http://", "ws://").trimEnd('/') + "/ws/stt"
        val req = Request.Builder()
            .url(wsUrl)
            .header("Authorization", "Bearer $tok")
            .build()
        whisperWs = wsHttp.newWebSocket(req, object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                webSocket.send(JSONObject().put("event", "start").put("language", "auto").toString())
                _state.update { it.copy(whisperStreamingConnected = true) }
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                runCatching { JSONObject(text) }.getOrNull()?.let { j ->
                    val tx = j.optString("transcript", "").trim()
                    val isFinal = j.optBoolean("isFinal", false)
                    if (tx.isNotBlank()) handleWhisperTranscript(tx, isFinal)
                }
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                _state.update { it.copy(whisperStreamingConnected = false) }
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                _state.update { it.copy(whisperStreamingConnected = false) }
            }
        })
    }

    private fun handleIncomingPcm(bytes: ByteArray) {
        val cur = _state.value
        if (bytes.isEmpty() || cur.isPaused || cur.status == "ENDED") return
        val now = System.currentTimeMillis()
        _state.update {
            it.copy(
                rxBytes = it.rxBytes + bytes.size,
                rxChunks = it.rxChunks + 1L,
                firstRxAudioAtMs = if (it.firstRxAudioAtMs == 0L) now else it.firstRxAudioAtMs
            )
        }
        if (!cur.isMuted) {
            runCatching { audioTrack?.write(bytes, 0, bytes.size) }
        }
        // Forward EXACT received PCM16 bytes straight to Whisper CPU streaming (/ws/stt)
        runCatching { whisperWs?.send(bytes.toByteString(0, bytes.size)) }
    }

    private fun handleControlEvent(ev: JSONObject) {
        when (ev.optString("type", "")) {
            "CALL_PAUSE" -> _state.update { it.copy(isPaused = true, status = "PAUSED") }
            "CALL_RESUME" -> _state.update { it.copy(isPaused = false, status = "CONNECTED") }
            "CALL_END" -> endCall(notifyPeer = false)
        }
    }

    private fun handleWhisperTranscript(text: String, isFinal: Boolean) {
        scope.launch {
            val ctx = appContext ?: return@launch
            val incId = activeIncidentId.ifBlank { return@launch }
            val now = System.currentTimeMillis()
            if (!isFinal) {
                if (text.equals(lastPartialSeen, ignoreCase = true)) return@launch
                lastPartialSeen = text
                _state.update {
                    it.copy(
                        partialTranscript = text,
                        firstPartialAtMs = if (it.firstPartialAtMs == 0L) now else it.firstPartialAtMs
                    )
                }
                val det = threatEngine.analyzeCallTranscript(text)
                if (det.riskScore >= 45) {
                    _state.update { cur ->
                        cur.copy(
                            preliminaryWarning = "${det.severity} (${det.riskScore}/100): ${det.detectedTactics.firstOrNull() ?: det.threatType}",
                            firstWarningAtMs = if (cur.firstWarningAtMs == 0L) now else cur.firstWarningAtMs
                        )
                    }
                }
                return@launch
            }
            // Final transcript turn
            lastPartialSeen = ""
            val existing = totalFinalText.toString()
            if (existing.endsWith(text)) return@launch
            if (totalFinalText.isNotEmpty()) totalFinalText.append(" ")
            totalFinalText.append(text)
            val combined = totalFinalText.toString()
            _state.update {
                it.copy(
                    partialTranscript = "",
                    finalTranscripts = (it.finalTranscripts + text).takeLast(12),
                    firstPartialAtMs = if (it.firstPartialAtMs == 0L) now else it.firstPartialAtMs
                )
            }
            val digest = TrustLedgerCanonicalizer.sha256Prefix(text, 12)
            val words = text.split(Regex("""\s+""")).count { it.isNotBlank() }
            TrustLedgerRecorder.recordAsync(
                context = ctx,
                incidentId = incId,
                sessionId = incId,
                eventType = TrustLedgerEventType.TRANSCRIPT_CAPTURED,
                actor = "WhisperStreamingSTT",
                riskBand = "UNKNOWN",
                summary = "stage=CALL_TRANSCRIPT_FINAL words=$words digest=$digest source=DEV_RELAY_PCM"
            )
            val det = threatEngine.analyzeCallTranscript(combined)
            val detBand = when {
                det.riskScore >= 70 -> "HIGH"
                det.riskScore >= 35 -> "MEDIUM"
                else -> "LOW"
            }
            if (det.riskScore >= 35) {
                _state.update { cur ->
                    cur.copy(
                        preliminaryWarning = "${det.severity} (${det.riskScore}/100): ${det.detectedTactics.firstOrNull() ?: det.threatType}",
                        firstWarningAtMs = if (cur.firstWarningAtMs == 0L) now else cur.firstWarningAtMs
                    )
                }
                TrustLedgerRecorder.recordAsync(
                    context = ctx,
                    incidentId = incId,
                    sessionId = incId,
                    eventType = TrustLedgerEventType.WARNING_PRESENTED,
                    actor = "FastDeterministicScreen",
                    modelIdentity = "OFFLINE_DETERMINISTIC",
                    riskBand = detBand,
                    summary = "stage=CALL_PRELIMINARY_WARNING score=${det.riskScore}/100 category=${TrustLedgerCanonicalizer.sanitizeFreeField(det.threatType, 40)}"
                )
            }
            // Trigger non-blocking async Qwen investigation (never blocks audio or UI!)
            val combinedDigest = TrustLedgerCanonicalizer.sha256Prefix(combined, 12)
            if (words >= 6 && combinedDigest != lastNeuralTranscriptDigest && neuralJob?.isActive != true) {
                lastNeuralTranscriptDigest = combinedDigest
                neuralJob = scope.launch {
                    val orch = SgiGuardianRuntime.getOrchestrator(ctx)
                    val auth = SgiGuardianRuntime.resolveTrustedAuthorization(
                        context = ctx,
                        sessionId = incId,
                        isCallObservation = true,
                        explicitSubmissionByUser = true
                    )
                    val obs = SecurityObservation(
                        sessionId = incId,
                        inputChannel = CanonicalInputType.CALL_TRANSCRIPT,
                        source = "dev_voice_relay_call",
                        language = "en",
                        rawContent = combined.take(4096),
                        authorizationContext = auth
                    )
                    val trace = runCatching { orch.investigate(obs) }.getOrNull() ?: return@launch
                    val modelId = SgiGuardianRuntime.resolveExecutedModelIdentity(trace)
                    val tsNow = System.currentTimeMillis()
                    _state.update { cur ->
                        cur.copy(
                            neuralRiskBand = trace.canonicalAssessment.riskBand.name,
                            neuralCategory = trace.canonicalAssessment.threatCategory,
                            neuralExplanation = trace.finalExplanation,
                            neuralModelIdentity = modelId,
                            finalNeuralAtMs = tsNow,
                            firstWarningAtMs = if (cur.firstWarningAtMs == 0L && trace.canonicalAssessment.riskBand.name in setOf("HIGH", "REVIEW")) tsNow else cur.firstWarningAtMs
                        )
                    }
                }
            }
        }
    }

    fun toggleMute() {
        _state.update { it.copy(isMuted = !it.isMuted) }
    }

    fun togglePauseCall(context: Context) {
        val ctx = context.applicationContext ?: context
        val nextPaused = !_state.value.isPaused
        val action = if (nextPaused) "pause" else "resume"
        scope.launch {
            val receipt = relayClient?.sendAction(activeRoom, action)
            relayClient?.sendControlJson(if (nextPaused) "PAUSE_CALL" else "RESUME_CALL")
            val now = System.currentTimeMillis()
            _state.update {
                it.copy(
                    isPaused = nextPaused,
                    status = if (nextPaused) "PAUSED" else "CONNECTED",
                    actionReceipt = "Action=${action.uppercase()} relay=${receipt?.status ?: "LOCAL_ONLY"} (${receipt?.provider ?: DEV_PROVIDER_LABEL})",
                    actionAtMs = now
                )
            }
            if (activeIncidentId.isNotBlank()) {
                TrustLedgerRecorder.recordAsync(
                    context = ctx,
                    incidentId = activeIncidentId,
                    sessionId = activeIncidentId,
                    eventType = TrustLedgerEventType.ACTION_EXECUTED,
                    actor = "DevVoiceCallBridge",
                    riskBand = _state.value.neuralRiskBand ?: "UNKNOWN",
                    summary = "stage=PROTECTIVE_CALL_${action.uppercase()} relay=${receipt?.status ?: "LOCAL_ONLY"} userConfirmed=true"
                )
            }
        }
    }

    fun endCall(notifyPeer: Boolean = true) {
        val ctx = appContext
        val incId = activeIncidentId
        val room = activeRoom
        val client = relayClient
        if (notifyPeer && client != null && room.isNotBlank()) {
            scope.launch {
                runCatching { client.sendAction(room, "end") }
                runCatching { client.sendControlJson("END_CALL") }
            }
        }
        if (ctx != null && incId.isNotBlank()) {
            TrustLedgerRecorder.recordAsync(
                context = ctx,
                incidentId = incId,
                sessionId = incId,
                eventType = TrustLedgerEventType.CALL_ENDED,
                actor = "DevVoiceCallBridge",
                riskBand = _state.value.neuralRiskBand ?: "UNKNOWN",
                summary = "stage=DEV_CALL_ENDED rxBytes=${_state.value.rxBytes} rxChunks=${_state.value.rxChunks}"
            )
        }
        closeSocketsOnly()
        _state.update { it.copy(status = "ENDED", isPaused = false, whisperStreamingConnected = false) }
    }

    private fun closeSocketsOnly() {
        runCatching { whisperWs?.send(JSONObject().put("event", "stop").toString()) }
        runCatching { whisperWs?.close(1000, "Call ended") }
        whisperWs = null
        runCatching { relayClient?.close() }
        relayClient = null
        runCatching { audioTrack?.stop(); audioTrack?.release() }
        audioTrack = null
    }
}
