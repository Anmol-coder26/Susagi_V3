package com.susagi.call

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.media.AudioManager
import com.guardian.app.voip.CallDiagnostics
import com.guardian.app.voip.LogLevel
import com.susagi.audio.AudioSource
import com.susagi.pipeline.GuardianPipelineCoordinator
import com.susagi.rtc.AgoraEngineManager
import com.susagi.stt.SttEngineMode
import io.agora.rtc2.ChannelMediaOptions
import io.agora.rtc2.Constants
import io.agora.rtc2.IRtcEngineEventHandler
import io.agora.rtc2.IRtcEngineEventHandler.RtcStats
import io.agora.rtc2.RtcEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

enum class Speaker { LOCAL, REMOTE }

enum class PillStatus { GREEN, AMBER, RED }

enum class CallConnectionState {
    IDLE,
    REQUESTING_TOKEN,
    CONNECTING,
    JOINED,
    PEER_CONNECTED,
    AUDIO_ACTIVE,
    RECONNECTING,
    DISCONNECTED,
    FAILED,
    ENDED
}

data class DiagnosticsPillsState(
    val rtcJoined: PillStatus = PillStatus.RED,
    val peerPresent: PillStatus = PillStatus.RED,
    val localPcmFlowing: PillStatus = PillStatus.RED,
    val remotePcmFlowing: PillStatus = PillStatus.RED,
    val sttLocalStatus: PillStatus = PillStatus.RED,
    val sttRemoteStatus: PillStatus = PillStatus.RED,
    val localPcmCount: Long = 0,
    val remotePcmCount: Long = 0,
    val localNoAudioWarning: Boolean = false,
    val remoteNoAudioWarning: Boolean = false
)

data class TranscriptLine(
    val speaker: Speaker,
    val text: String,
    val isFinal: Boolean,
    val timestampMs: Long = System.currentTimeMillis()
)

data class LiveRiskState(
    val riskScore: Int = 0,
    val victimRole: Speaker? = null,
    val scammerRole: Speaker? = null,
    val roleConfidence: Double = 0.0,
    val topSignals: List<String> = emptyList(),
    val psychologicalPressure: String? = null
)

/**
 * VoiceCallManager
 *
 * Manages Agora RTC call signaling, audio routing, headset detection, and network handoff.
 * Integrates directly with [GuardianPipelineCoordinator] for non-blocking PCM extraction,
 * dual-stream Bhashini ASR, and Gemini real-time semantic scam detection.
 */
class VoiceCallManager(
    private val context: Context,
    private val agoraAppId: String,
    geminiApiKey: String = "",
    private val bhashiniEndpointUrl: String = "",
    private val bhashiniAuthToken: String? = null,
    private var sttLanguage: String = "hi",
    val enableAiPipeline: Boolean = false,
    localSttTransport: com.susagi.stt.SttTransport? = null,
    remoteSttTransport: com.susagi.stt.SttTransport? = null
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val pipelineCoordinator by lazy {
        val whisperProvisioned = runCatching {
            com.susagi.stt.whisper.WhisperModelManager(context).isReady()
        }.getOrDefault(false)
        val preferredSttMode = runCatching {
            context.getSharedPreferences("guardian_prefs", Context.MODE_PRIVATE)
                .getString("preferred_stt_mode", null)
                ?.let { runCatching { SttEngineMode.valueOf(it) }.getOrNull() }
        }.getOrNull()
        val resolvedMode = preferredSttMode ?: when {
            whisperProvisioned && bhashiniEndpointUrl.isBlank() && bhashiniAuthToken.isNullOrBlank() ->
                SttEngineMode.WHISPER_OFFLINE
            whisperProvisioned -> SttEngineMode.AUTO_HYBRID
            else -> SttEngineMode.BHASHINI_ONLINE
        }
        GuardianPipelineCoordinator(
            geminiApiKey = geminiApiKey,
            bhashiniEndpoint = bhashiniEndpointUrl,
            bhashiniToken = bhashiniAuthToken,
            initialLanguage = sttLanguage,
            context = context,
            initialEngineMode = resolvedMode,
            localSttTransport = localSttTransport,
            remoteSttTransport = remoteSttTransport
        )
    }

    private val _isMuted = MutableStateFlow(false)
    val isMuted: StateFlow<Boolean> = _isMuted.asStateFlow()

    private val _isSpeakerphone = MutableStateFlow(true)
    val isSpeakerphone: StateFlow<Boolean> = _isSpeakerphone.asStateFlow()

    fun setMuted(muted: Boolean) {
        _isMuted.value = muted
        if (::rtcEngine.isInitialized) {
            try {
                rtcEngine.muteLocalAudioStream(muted)
                CallDiagnostics.log("RTC", "Local microphone mute state changed to: $muted")
            } catch (e: Exception) {
                CallDiagnostics.log("RTC", "Failed to mute audio stream: ${e.message}", LogLevel.WARN)
            }
        }
        updatePills()
    }

    fun toggleMute() = setMuted(!_isMuted.value)

    fun setSpeakerphone(speaker: Boolean) {
        _isSpeakerphone.value = speaker
        if (::rtcEngine.isInitialized) {
            try {
                rtcEngine.setEnableSpeakerphone(speaker)
                CallDiagnostics.log("RTC", "Speakerphone routing set to: $speaker")
            } catch (e: Exception) {
                CallDiagnostics.log("RTC", "Failed to set speakerphone: ${e.message}", LogLevel.WARN)
            }
        }
    }

    fun toggleSpeakerphone() = setSpeakerphone(!_isSpeakerphone.value)

    private val fallbackSttEngineMode: StateFlow<SttEngineMode> = MutableStateFlow(SttEngineMode.WHISPER_OFFLINE)
    val sttEngineMode: StateFlow<SttEngineMode> get() = if (enableAiPipeline) pipelineCoordinator.sttEngineMode else fallbackSttEngineMode

    private val fallbackSttEngineLabel: StateFlow<String> = MutableStateFlow("Direct Two-Way Audio (Pure VoIP)")
    val sttEngineLabel: StateFlow<String> get() = if (enableAiPipeline) pipelineCoordinator.sttEngineLabel else fallbackSttEngineLabel

    fun setSttEngineMode(mode: SttEngineMode) {
        if (enableAiPipeline) {
            pipelineCoordinator.setSttEngineMode(mode)
        }
    }

    private val _currentSttLanguage = MutableStateFlow(sttLanguage)
    val currentSttLanguage: StateFlow<String> = _currentSttLanguage.asStateFlow()

    fun setSttLanguage(newLanguage: String) {
        if (sttLanguage == newLanguage) return
        sttLanguage = newLanguage
        _currentSttLanguage.value = newLanguage
        CallDiagnostics.log("STT", "Call language changed to $newLanguage")
        if (enableAiPipeline) {
            pipelineCoordinator.setLanguage(newLanguage)
        }
    }

    private lateinit var rtcEngine: RtcEngine
    private var pillMonitorJob: Job? = null

    private var audioManager = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
    private var headsetReceiver: BroadcastReceiver? = null
    @Volatile
    private var activeRtcProtectiveExecutor: com.susagi.rtc.RtcProtectiveActionExecutor? = null
    @Volatile
    private var activeProtectiveSessionId: String? = null

    private val _transcripts = MutableSharedFlow<TranscriptLine>(extraBufferCapacity = 64)
    val transcriptsFlow: SharedFlow<TranscriptLine> = _transcripts.asSharedFlow()

    private val _riskState = MutableStateFlow(LiveRiskState())
    val riskState: StateFlow<LiveRiskState> = _riskState.asStateFlow()

    private val _isConnected = MutableStateFlow(false)
    val isConnected: StateFlow<Boolean> = _isConnected.asStateFlow()

    private val _callConnectionState = MutableStateFlow(CallConnectionState.IDLE)
    val callConnectionState: StateFlow<CallConnectionState> = _callConnectionState.asStateFlow()

    private val _pillsState = MutableStateFlow(DiagnosticsPillsState())
    val pillsState: StateFlow<DiagnosticsPillsState> = _pillsState.asStateFlow()

    private var rtcJoinedFlag = false
    private var peerPresentFlag = false
    private var localAudioPublishedFlag = false
    private var remoteAudioReceivingFlag = false
    private var callStartTs = 0L
    @Volatile
    private var activeRtcUid: Int = 0
    @Volatile
    private var activeChannelName: String = ""

    var onTokenRenewalNeeded: (() -> Unit)? = null
    var onRemoteUserHungUp: ((reason: Int) -> Unit)? = null
    var onConnectionStateUpdate: ((state: Int, reason: Int) -> Unit)? = null
    var onErrorOccurred: ((err: Int) -> Unit)? = null

    fun currentLocalUid(): Int = activeRtcUid
    fun currentChannelName(): String = activeChannelName
    fun currentPipelineCoordinator(): GuardianPipelineCoordinator? = if (enableAiPipeline) pipelineCoordinator else null
    fun currentCallSessionId(): String? = if (enableAiPipeline) pipelineCoordinator.currentCallSessionId() else null
    fun isLocalAudioPublished(): Boolean = localAudioPublishedFlag
    fun isRemoteAudioReceiving(): Boolean = remoteAudioReceivingFlag

    private var connectivityManager: android.net.ConnectivityManager? = null
    private var networkCallback: android.net.ConnectivityManager.NetworkCallback? = null

    companion object {
        fun mapConnectionReason(reason: Int): String = when (reason) {
            Constants.CONNECTION_CHANGED_CONNECTING -> "Connecting"
            Constants.CONNECTION_CHANGED_JOIN_SUCCESS -> "Join success"
            Constants.CONNECTION_CHANGED_INTERRUPTED -> "Interrupted network connection"
            Constants.CONNECTION_CHANGED_BANNED_BY_SERVER -> "Banned by Agora server"
            Constants.CONNECTION_CHANGED_JOIN_FAILED -> "Join channel failed"
            Constants.CONNECTION_CHANGED_LEAVE_CHANNEL -> "Left channel"
            Constants.CONNECTION_CHANGED_INVALID_APP_ID -> "Invalid Agora App ID"
            Constants.CONNECTION_CHANGED_INVALID_CHANNEL_NAME -> "Invalid channel name format"
            Constants.CONNECTION_CHANGED_INVALID_TOKEN -> "Agora token invalid or missing (RTC Token required)"
            Constants.CONNECTION_CHANGED_TOKEN_EXPIRED -> "Token expired"
            Constants.CONNECTION_CHANGED_REJECTED_BY_SERVER -> "Rejected by Agora server"
            Constants.CONNECTION_CHANGED_SETTING_PROXY_SERVER -> "Proxy server configured"
            Constants.CONNECTION_CHANGED_RENEW_TOKEN -> "Token renewed"
            Constants.CONNECTION_CHANGED_CLIENT_IP_ADDRESS_CHANGED -> "Client IP changed"
            Constants.CONNECTION_CHANGED_KEEP_ALIVE_TIMEOUT -> "Keep-alive timeout (Agora servers unreachable)"
            Constants.CONNECTION_CHANGED_REJOIN_SUCCESS -> "Rejoin success"
            Constants.CONNECTION_CHANGED_LOST -> "Lost connection to Agora gateway"
            Constants.CONNECTION_CHANGED_ECHO_TEST -> "Echo test active"
            Constants.CONNECTION_CHANGED_CLIENT_IP_ADDRESS_CHANGED_BY_USER -> "Client IP changed by user"
            Constants.CONNECTION_CHANGED_SAME_UID_LOGIN -> "Same UID logged in from another device"
            Constants.CONNECTION_CHANGED_TOO_MANY_BROADCASTERS -> "Too many broadcasters"
            else -> "Code $reason"
        }

        fun mapErrorCode(err: Int): String = when (err) {
            17 -> "Join channel rejected by server (Code 17)"
            101 -> "Agora App ID unconfigured or invalid (Code 101)"
            102 -> "Invalid room / channel name (Code 102)"
            109 -> "Agora token expired (Code 109)"
            110 -> "Agora token invalid or missing (Code 110: Project requires RTC Token)"
            115 -> "Engine not ready (Code 115)"
            -999 -> "Agora/Audio initialization failure (Code -999)"
            else -> "Agora RTC error (Code $err)"
        }
    }

    private val eventHandler = object : IRtcEngineEventHandler() {
        override fun onJoinChannelSuccess(channel: String?, uid: Int, elapsed: Int) {
            CallDiagnostics.log("RTC", "onJoinChannelSuccess: channel=$channel, uid=$uid, elapsed=${elapsed}ms")
            activeRtcUid = uid
            rtcJoinedFlag = true
            _isConnected.value = true
            _callConnectionState.value = if (peerPresentFlag) CallConnectionState.PEER_CONNECTED else CallConnectionState.JOINED
            updatePills()
        }

        override fun onUserJoined(uid: Int, elapsed: Int) {
            CallDiagnostics.log("RTC", "onUserJoined: peer uid=$uid, elapsed=${elapsed}ms")
            peerPresentFlag = true
            _callConnectionState.value = CallConnectionState.PEER_CONNECTED
            try {
                val res = rtcEngine.muteRemoteAudioStream(uid, false)
                if (res != 0) {
                    CallDiagnostics.log("RTC", "muteRemoteAudioStream(false) failed for uid=$uid code=$res", LogLevel.WARN)
                }
            } catch (_: Exception) {}
            updatePills()
        }

        override fun onUserOffline(uid: Int, reason: Int) {
            val reasonDesc = mapConnectionReason(reason)
            CallDiagnostics.log("RTC", "onUserOffline: peer uid=$uid, reason=$reason ($reasonDesc)", LogLevel.WARN)
            peerPresentFlag = false
            remoteAudioReceivingFlag = false
            _callConnectionState.value = if (rtcJoinedFlag) CallConnectionState.JOINED else CallConnectionState.DISCONNECTED
            updatePills()
            onRemoteUserHungUp?.invoke(reason)
        }

        override fun onLocalAudioStateChanged(state: Int, error: Int) {
            localAudioPublishedFlag = (state == Constants.LOCAL_AUDIO_STREAM_STATE_RECORDING || state == Constants.LOCAL_AUDIO_STREAM_STATE_ENCODING)
            CallDiagnostics.log("PCM", "onLocalAudioStateChanged: state=$state, error=$error, published=$localAudioPublishedFlag")
            updatePills()
        }

        override fun onRemoteAudioStateChanged(uid: Int, state: Int, reason: Int, elapsed: Int) {
            remoteAudioReceivingFlag = (state == Constants.REMOTE_AUDIO_STATE_DECODING || state == Constants.REMOTE_AUDIO_STATE_STARTING)
            CallDiagnostics.log("PCM", "onRemoteAudioStateChanged: uid=$uid, state=$state, reason=$reason, receiving=$remoteAudioReceivingFlag")
            if (remoteAudioReceivingFlag && rtcJoinedFlag) {
                peerPresentFlag = true
                if (!enableAiPipeline) {
                    _callConnectionState.value = CallConnectionState.AUDIO_ACTIVE
                }
            }
            updatePills()
        }

        override fun onLeaveChannel(stats: RtcStats?) {
            CallDiagnostics.log("RTC", "onLeaveChannel: duration=${stats?.totalDuration}s")
            rtcJoinedFlag = false
            peerPresentFlag = false
            localAudioPublishedFlag = false
            remoteAudioReceivingFlag = false
            _isConnected.value = false
            _callConnectionState.value = CallConnectionState.DISCONNECTED
            updatePills()
        }

        override fun onTokenPrivilegeWillExpire(token: String?) {
            CallDiagnostics.log("RTC", "onTokenPrivilegeWillExpire: Token expiring soon, requesting renewal...", LogLevel.WARN)
            onTokenRenewalNeeded?.invoke()
        }

        override fun onRequestToken() {
            CallDiagnostics.log("RTC", "onRequestToken: Token expired, requesting renewal...", LogLevel.WARN)
            onTokenRenewalNeeded?.invoke()
        }

        override fun onConnectionStateChanged(state: Int, reason: Int) {
            val stateName = when (state) {
                1 -> "DISCONNECTED"
                2 -> "CONNECTING"
                3 -> "CONNECTED"
                4 -> "RECONNECTING"
                5 -> "FAILED"
                else -> "UNKNOWN($state)"
            }
            val reasonDesc = mapConnectionReason(reason)
            CallDiagnostics.log("RTC", "onConnectionStateChanged: state=$stateName ($state), reason=$reasonDesc ($reason)")
            when (state) {
                1 -> _callConnectionState.value = CallConnectionState.DISCONNECTED
                2 -> _callConnectionState.value = CallConnectionState.CONNECTING
                3 -> _callConnectionState.value = if (peerPresentFlag) CallConnectionState.PEER_CONNECTED else CallConnectionState.JOINED
                4 -> _callConnectionState.value = CallConnectionState.RECONNECTING
                5 -> _callConnectionState.value = CallConnectionState.FAILED
            }
            onConnectionStateUpdate?.invoke(state, reason)
        }

        override fun onError(err: Int) {
            val errorDesc = mapErrorCode(err)
            CallDiagnostics.log("RTC", "Agora RTC error: $errorDesc", LogLevel.ERROR)
            _callConnectionState.value = CallConnectionState.FAILED
            onErrorOccurred?.invoke(err)
        }
    }

    init {
        if (enableAiPipeline) {
            // Forward transcripts from the pipeline merger to the UI flow immediately before any PCM frames arrive
            scope.launch(start = CoroutineStart.UNDISPATCHED) {
                pipelineCoordinator.transcriptsFlow.collect { line ->
                    val speaker = if (line.source == AudioSource.LOCAL) Speaker.LOCAL else Speaker.REMOTE
                    _transcripts.tryEmit(
                        TranscriptLine(
                            speaker = speaker,
                            text = line.text,
                            isFinal = line.isFinal,
                            timestampMs = line.timestampMs
                        )
                    )
                }
            }

            // Forward risk updates from the pipeline risk engine to the UI flow
            scope.launch(start = CoroutineStart.UNDISPATCHED) {
                pipelineCoordinator.riskFlow.collect { risk ->
                    val victim = when (risk.victimRole) {
                        "local" -> Speaker.LOCAL
                        "remote" -> Speaker.REMOTE
                        else -> null
                    }
                    val scammer = when (risk.scammerRole) {
                        "local" -> Speaker.LOCAL
                        "remote" -> Speaker.REMOTE
                        else -> null
                    }
                    val pressure = risk.tactics.firstOrNull { t ->
                        t.contains("pressure", ignoreCase = true) ||
                        t.contains("urgency", ignoreCase = true) ||
                        t.contains("arrest", ignoreCase = true) ||
                        t.contains("coercion", ignoreCase = true)
                    }

                    _riskState.value = LiveRiskState(
                        riskScore = risk.riskScore,
                        victimRole = victim,
                        scammerRole = scammer,
                        roleConfidence = risk.roleConfidence,
                        topSignals = risk.tactics,
                        psychologicalPressure = pressure
                    )
                }
            }

            // React to STT connection status
            scope.launch {
                pipelineCoordinator.isLocalSttConnected.collect { updatePills() }
            }
            scope.launch {
                pipelineCoordinator.isRemoteSttConnected.collect { updatePills() }
            }
        }
    }

    fun renewToken(newToken: String): Int {
        if (!this::rtcEngine.isInitialized || newToken.isBlank()) {
            return -1
        }
        val res = rtcEngine.renewToken(newToken)
        CallDiagnostics.log("RTC", "renewToken result=$res for new token length=${newToken.length}", if (res == 0) LogLevel.INFO else LogLevel.WARN)
        return res
    }

    fun startCall(channelName: String, token: String, uid: Int = 0) {
        callStartTs = System.currentTimeMillis()
        activeChannelName = channelName
        _callConnectionState.value = CallConnectionState.CONNECTING
        try {
            if (agoraAppId.isBlank()) {
                CallDiagnostics.log("RTC", "Agora App ID is unconfigured or blank; cannot start RTC session", LogLevel.ERROR)
                onErrorOccurred?.invoke(101)
                return
            }
            rtcEngine = AgoraEngineManager.get(context, agoraAppId, eventHandler)
            try { rtcEngine.addHandler(eventHandler) } catch (_: Exception) {}

            val myUid = if (uid > 0) uid else (100000..999999).random()
            activeRtcUid = myUid

            // 1. Audio Scenario & Profile Configuration
            rtcEngine.setChannelProfile(Constants.CHANNEL_PROFILE_COMMUNICATION)
            rtcEngine.setClientRole(Constants.CLIENT_ROLE_BROADCASTER)
            rtcEngine.setAudioProfile(Constants.AUDIO_PROFILE_DEFAULT, Constants.AUDIO_SCENARIO_DEFAULT)
            val enableAudioRes = rtcEngine.enableAudio()
            val enableLocalRes = rtcEngine.enableLocalAudio(true)
            val muteLocalRes = rtcEngine.muteLocalAudioStream(_isMuted.value)
            val muteRemoteRes = rtcEngine.muteAllRemoteAudioStreams(false)
            if (enableAudioRes != 0 || enableLocalRes != 0 || muteLocalRes != 0 || muteRemoteRes != 0) {
                CallDiagnostics.log(
                    "RTC",
                    "Audio init return codes: enableAudio=$enableAudioRes, enableLocal=$enableLocalRes, muteLocal=$muteLocalRes, muteRemote=$muteRemoteRes",
                    LogLevel.WARN
                )
            }
            rtcEngine.setDefaultAudioRoutetoSpeakerphone(_isSpeakerphone.value)
            rtcEngine.setEnableSpeakerphone(_isSpeakerphone.value)
            rtcEngine.adjustRecordingSignalVolume(100)
            rtcEngine.adjustPlaybackSignalVolume(100)
            rtcEngine.enableAudioVolumeIndication(200, 3, true)

            setupAudioRouting()

            // 2. Attach Guardian Pipeline Coordinator (registers AudioFrameBridge and starts pipelines)
            if (enableAiPipeline) {
                pipelineCoordinator.attachToAgora(rtcEngine)
                val callSessId = pipelineCoordinator.currentCallSessionId() ?: "call-$channelName"
                val backend = com.susagi.rtc.AgoraRtcSdkMediaBackend(
                    rtcEngineProvider = { if (this::rtcEngine.isInitialized) rtcEngine else null },
                    localMutedReader = { _isMuted.value },
                    remoteSubscribedReader = { remoteAudioReceivingFlag },
                    speakerphoneReader = { _isSpeakerphone.value },
                    onLocalMuteApplied = { muted -> _isMuted.value = muted },
                    onRemoteSubscribeApplied = { subscribed -> remoteAudioReceivingFlag = subscribed },
                    onSpeakerphoneApplied = { spk -> _isSpeakerphone.value = spk }
                )
                val exec = com.susagi.rtc.RtcProtectiveActionExecutor(
                    backend = backend,
                    onCancelStaleAiAndAudio = { sess ->
                        com.susagi.agent.orchestration.SgiGuardianRuntime.endCallSession(sess)
                    }
                ).apply { startSession(callSessId) }
                activeRtcProtectiveExecutor = exec
                activeProtectiveSessionId = callSessId
                com.susagi.agent.orchestration.SgiGuardianRuntime.attachHarshCommunicationExecutors(
                    context = context,
                    rtcExecutor = exec
                )
            } else {
                CallDiagnostics.log("RTC", "Pure minimal VoIP mode active: AI/STT pipeline detached for isolated two-way audio.")
            }

            // 3. Start diagnostic pill monitoring loop
            startPillMonitor()

            // 4. Join channel with exact bound UID
            val tokenToPass = if (token.isBlank()) null else token
            val options = ChannelMediaOptions().apply {
                channelProfile = Constants.CHANNEL_PROFILE_COMMUNICATION
                clientRoleType = Constants.CLIENT_ROLE_BROADCASTER
                publishMicrophoneTrack = true
                autoSubscribeAudio = true
            }

            CallDiagnostics.log("RTC", "joinChannel starting for channel '$channelName', myUid=$myUid, tokenPresent=${tokenToPass != null}")
            var res = rtcEngine.joinChannel(tokenToPass, channelName, myUid, options)
            if (res != 0) {
                CallDiagnostics.log("RTC", "joinChannel with options returned $res, retrying standard joinChannel...", LogLevel.WARN)
                res = rtcEngine.joinChannel(tokenToPass, channelName, "", myUid)
            }
            CallDiagnostics.log("RTC", "joinChannel return code: $res", if (res == 0) LogLevel.INFO else LogLevel.ERROR)
            if (res != 0) {
                CallDiagnostics.log("RTC", "joinChannel invocation failed with code $res", LogLevel.ERROR)
                onErrorOccurred?.invoke(res)
            }
        } catch (t: Throwable) {
            CallDiagnostics.log("RTC", "FATAL: startCall initialization error: ${t.message}", LogLevel.ERROR)
            onErrorOccurred?.invoke(-999)
        }
    }

    private fun setupAudioRouting() {
        headsetReceiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context?, intent: Intent?) {
                if (intent?.action == Intent.ACTION_HEADSET_PLUG) {
                    val state = intent.getIntExtra("state", -1)
                    val isPlugged = (state == 1)
                    CallDiagnostics.log("PCM", "Headset event: plugged=$isPlugged")
                    if (::rtcEngine.isInitialized) {
                        rtcEngine.setEnableSpeakerphone(!isPlugged)
                    }
                }
            }
        }
        try {
            context.registerReceiver(headsetReceiver, IntentFilter(Intent.ACTION_HEADSET_PLUG))
        } catch (_: Exception) {}

        setupNetworkHandoffListener()
    }

    private fun setupNetworkHandoffListener() {
        try {
            connectivityManager = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager
            val request = android.net.NetworkRequest.Builder()
                .addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()

            networkCallback = object : android.net.ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: android.net.Network) {
                    CallDiagnostics.log("RTC", "Network available: $network")
                }

                override fun onLost(network: android.net.Network) {
                    CallDiagnostics.log("RTC", "Network lost: $network, waiting for handoff...", LogLevel.WARN)
                }

                override fun onCapabilitiesChanged(
                    network: android.net.Network,
                    capabilities: android.net.NetworkCapabilities
                ) {
                    val isWifi = capabilities.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI)
                    val isCellular = capabilities.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR)
                    val transportType = when {
                        isWifi -> "Wi-Fi"
                        isCellular -> "Cellular/LTE"
                        else -> "Other"
                    }
                    CallDiagnostics.log("RTC", "Network handoff updated: active transport = $transportType")
                }
            }
            connectivityManager?.registerNetworkCallback(request, networkCallback!!)
        } catch (e: Exception) {
            CallDiagnostics.log("RTC", "Network handoff listener failed: ${e.message}", LogLevel.WARN)
        }
    }

    fun endCall() {
        if (_callConnectionState.value == CallConnectionState.ENDED && !rtcJoinedFlag) {
            return
        }
        CallDiagnostics.log("RTC", "Ending call cleanly for channel='$activeChannelName', uid=$activeRtcUid")
        pillMonitorJob?.cancel()
        pillMonitorJob = null

        // Decouple pipeline if active
        if (enableAiPipeline) {
            activeProtectiveSessionId?.let { sess ->
                runCatching { activeRtcProtectiveExecutor?.onRemoteParticipantLeft(sess) }
            }
            activeRtcProtectiveExecutor = null
            activeProtectiveSessionId = null
            pipelineCoordinator.stop()
        }

        if (this::rtcEngine.isInitialized) {
            try {
                val leaveRes = rtcEngine.leaveChannel()
                CallDiagnostics.log("RTC", "leaveChannel return code=$leaveRes")
                rtcEngine.removeHandler(eventHandler)
            } catch (e: Exception) {
                CallDiagnostics.log("RTC", "Error in endCall: ${e.message}", LogLevel.WARN)
            }
        }

        headsetReceiver?.let {
            try { context.unregisterReceiver(it) } catch (_: Exception) {}
        }
        headsetReceiver = null
        networkCallback?.let {
            try { connectivityManager?.unregisterNetworkCallback(it) } catch (_: Exception) {}
        }
        networkCallback = null

        rtcJoinedFlag = false
        peerPresentFlag = false
        localAudioPublishedFlag = false
        remoteAudioReceivingFlag = false
        activeRtcUid = 0
        activeChannelName = ""
        _isConnected.value = false
        _callConnectionState.value = CallConnectionState.ENDED
        updatePills()
    }

    private fun startPillMonitor() {
        pillMonitorJob?.cancel()
        pillMonitorJob = scope.launch {
            while (isActive) {
                delay(2000)
                updatePills()
            }
        }
    }

    private fun updatePills() {
        if (!enableAiPipeline) {
            _pillsState.value = DiagnosticsPillsState(
                rtcJoined = if (rtcJoinedFlag) PillStatus.GREEN else PillStatus.RED,
                peerPresent = if (peerPresentFlag) PillStatus.GREEN else PillStatus.AMBER,
                localPcmFlowing = when {
                    _isMuted.value -> PillStatus.AMBER
                    rtcJoinedFlag && localAudioPublishedFlag -> PillStatus.GREEN
                    rtcJoinedFlag -> PillStatus.AMBER
                    else -> PillStatus.RED
                },
                remotePcmFlowing = when {
                    peerPresentFlag && remoteAudioReceivingFlag -> PillStatus.GREEN
                    peerPresentFlag -> PillStatus.AMBER
                    else -> PillStatus.RED
                },
                sttLocalStatus = PillStatus.AMBER, // AI/STT intentionally detached in pure VoIP verification mode
                sttRemoteStatus = PillStatus.AMBER,
                localPcmCount = if (rtcJoinedFlag && localAudioPublishedFlag) 1 else 0,
                remotePcmCount = if (peerPresentFlag && remoteAudioReceivingFlag) 1 else 0,
                localNoAudioWarning = rtcJoinedFlag && !_isMuted.value && !localAudioPublishedFlag && (System.currentTimeMillis() - callStartTs > 4000),
                remoteNoAudioWarning = peerPresentFlag && !remoteAudioReceivingFlag && (System.currentTimeMillis() - callStartTs > 4000)
            )
            return
        }

        val locCount = pipelineCoordinator.localPipeline.receivedFramesCount
        val remCount = pipelineCoordinator.remotePipeline.receivedFramesCount
        val locRms = pipelineCoordinator.localPipeline.latestRms
        val remRms = pipelineCoordinator.remotePipeline.latestRms

        val callElapsed = System.currentTimeMillis() - callStartTs
        val locDead = locCount > 0 && locRms < 1.0 && callElapsed > 3000
        val remDead = peerPresentFlag && remCount > 0 && remRms < 1.0 && callElapsed > 3000

        val sttLocConn = pipelineCoordinator.isLocalSttConnected.value
        val sttRemConn = pipelineCoordinator.isRemoteSttConnected.value

        val locStatus = when {
            locDead -> PillStatus.RED
            locCount > 0 && locRms >= 1.0 -> PillStatus.GREEN
            locCount > 0 -> PillStatus.AMBER
            else -> PillStatus.RED
        }

        val remStatus = when {
            !peerPresentFlag -> PillStatus.RED
            remDead -> PillStatus.RED
            remCount > 0 && remRms >= 1.0 -> PillStatus.GREEN
            remCount > 0 -> PillStatus.AMBER
            else -> PillStatus.RED
        }

        _pillsState.value = DiagnosticsPillsState(
            rtcJoined = if (rtcJoinedFlag) PillStatus.GREEN else PillStatus.RED,
            peerPresent = if (peerPresentFlag) PillStatus.GREEN else PillStatus.AMBER,
            localPcmFlowing = locStatus,
            remotePcmFlowing = remStatus,
            sttLocalStatus = if (sttLocConn) PillStatus.GREEN else PillStatus.RED,
            sttRemoteStatus = if (sttRemConn) PillStatus.GREEN else PillStatus.RED,
            localPcmCount = locCount,
            remotePcmCount = remCount,
            localNoAudioWarning = locDead,
            remoteNoAudioWarning = remDead
        )

        if (peerPresentFlag && remCount > 0 && (_callConnectionState.value == CallConnectionState.PEER_CONNECTED || _callConnectionState.value == CallConnectionState.JOINED)) {
            _callConnectionState.value = CallConnectionState.AUDIO_ACTIVE
        }
    }
}
