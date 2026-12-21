package com.susagi.call

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.guardian.app.BuildConfig
import com.guardian.app.voip.CallDiagnostics
import com.guardian.app.voip.DiagnosticEntry
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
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
    val roleLabel: String,
    val isFinal: Boolean = true,
    val timestampLabel: String = ""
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
    val isDevRelayCall: Boolean = false,
    val isTranscriptionActive: Boolean = false,
    val sgiRiskBand: String? = null,
    val sgiModelIdentity: String? = null,
    val sgiToolsExecuted: List<String> = emptyList(),
    val sgiExplanation: String? = null,
    val sgiUncertainty: String? = null,
    val sgiProposedAction: String? = null,
    val sgiWarningDismissed: Boolean = false,
    val immediateDeterministicWarning: String? = null,
    val firstWarningLatencyMs: Long? = null,
    val sgiAssessmentLatencyMs: Long? = null,
    val firstPartialLatencyMs: Long? = null,
    val audioToTranscriptLatencyMs: Long? = null,
    val sgiActionReceipt: String? = null,
    val isMediaPaused: Boolean = false,
    val localPcmFramesTx: Long = 0L,
    val remotePcmFramesRx: Long = 0L,
    val mediaVerified: Boolean = false,
    val sgiInferenceMode: String = "DETERMINISTIC_SHIELD",
    val sttPartialCount: Int = 0,
    val trustedContactName: String? = null,
    val trustedContactStatus: String? = null,
    val trustedContactReceiptId: String? = null,
    val trustedContactDetail: String? = null,
    val isSimulatedAlertDelivery: Boolean = false
)

data class BackendHealthStatus(
    val reachable: Boolean,
    val backendUrl: String,
    val agoraAppIdOnDevice: Boolean,
    val serverAppIdConfigured: Boolean = false,
    val serverCertificateConfigured: Boolean = false,
    val signedSessionConfigured: Boolean = false,
    val sessionAuthenticated: Boolean = false,
    val mode: String = "unknown",
    val devRelayAvailable: Boolean = false,
    val summary: String
)

class VoipCallViewModel @JvmOverloads constructor(
    application: Application,
    agoraAppId: String = BuildConfig.AGORA_APP_ID,
    geminiApiKey: String = BuildConfig.GEMINI_API_KEY,
    bhashiniEndpointUrl: String = resolveSttEndpointUrl(application),
    bhashiniAuthToken: String? = resolveSttAuthToken(application),
    private val tokenServerUrl: String = BuildConfig.BACKEND_URL.trimEnd('/') + "/agora/token",
    private val enableAiPipeline: Boolean = true,
    private val authTokenProvider: (suspend () -> String?)? = null,
    private val participantIdProvider: (() -> String)? = null,
    private val onJoinRtcChannel: ((channelName: String, token: String, uid: Int) -> Unit)? = null,
    private val onRenewRtcToken: ((String) -> Int)? = null,
    private val customDispatcher: CoroutineDispatcher? = null,
    localSttTransport: com.susagi.stt.SttTransport? = null,
    remoteSttTransport: com.susagi.stt.SttTransport? = null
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
        enableAiPipeline = enableAiPipeline,
        localSttTransport = localSttTransport,
        remoteSttTransport = remoteSttTransport
    )

    private val http = OkHttpClient.Builder()
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(8, TimeUnit.SECONDS)
        .build()
    private val rawTranscriptLines = java.util.Collections.synchronizedList(mutableListOf<TranscriptLine>())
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
    @Volatile private var callAudioStartMs: Long = 0L
    @Volatile private var lastRenderedSgiDigest: String = ""
    @Volatile private var devRelayClient: DevRelayAudioClient? = null
    @Volatile private var devRelayChannelName: String = ""
    @Volatile private var devRelayRemoteSubscribed: Boolean = true
    private val partialLinesBySpeaker = java.util.concurrent.ConcurrentHashMap<Speaker, TranscriptLine>()
    private val protectiveActionExecutor: java.util.concurrent.ExecutorService = java.util.concurrent.Executors.newSingleThreadExecutor { r ->
        Thread(r, "susagi-protective-ctrl").apply { priority = Thread.MAX_PRIORITY }
    }
    private val protectiveActionDispatcher: kotlinx.coroutines.ExecutorCoroutineDispatcher =
        protectiveActionExecutor.asCoroutineDispatcher()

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

    companion object {
        private const val PREFS_NAME = "guardian_secure_prefs"
        private const val KEY_PARTICIPANT_ID = "voip_participant_id"
        private const val KEY_SESSION_TOKEN = "voip_session_token"
        private const val KEY_SESSION_UID = "voip_session_uid"
        private const val KEY_CALLING_APP_KEY = "calling_app_key"
        private const val KEY_BACKEND_URL_OVERRIDE = "backend_url_override"
        private const val KEY_STT_ENDPOINT_OVERRIDE = "stt_endpoint_override"
        private const val KEY_STT_AUTH_TOKEN_OVERRIDE = "stt_auth_token_override"

        private val sharedHttp = OkHttpClient.Builder()
            .connectTimeout(5, TimeUnit.SECONDS)
            .readTimeout(8, TimeUnit.SECONDS)
            .build()

        fun isPermittedBackendUrl(url: String): Boolean {
            val trimmed = url.trim()
            if (trimmed.isBlank()) return false
            val parsed = runCatching { java.net.URI(trimmed) }.getOrNull() ?: return false
            val scheme = parsed.scheme?.lowercase().orEmpty()
            val host = parsed.host?.lowercase().orEmpty()
            if (host.isBlank()) return false
            return scheme == "https" || (scheme == "http" && host in setOf("10.0.2.2", "127.0.0.1", "localhost"))
        }

        fun resolveBackendUrl(context: android.content.Context?): String {
            val override = runCatching {
                context?.getSharedPreferences(PREFS_NAME, android.content.Context.MODE_PRIVATE)
                    ?.getString(KEY_BACKEND_URL_OVERRIDE, null)
                    ?.trim()
                    .orEmpty()
            }.getOrDefault("")
            if (override.isNotBlank() && isPermittedBackendUrl(override)) {
                return override.trimEnd('/')
            }
            return BuildConfig.BACKEND_URL.trimEnd('/')
        }

        fun resolveCallingAppKey(context: android.content.Context?): String {
            val prefKey = runCatching {
                context?.getSharedPreferences(PREFS_NAME, android.content.Context.MODE_PRIVATE)
                    ?.getString(KEY_CALLING_APP_KEY, null)
                    ?.trim()
                    .orEmpty()
            }.getOrDefault("")
            if (prefKey.isNotBlank()) return prefKey
            return BuildConfig.CALLING_APP_KEY.trim()
        }

        fun saveBackendConfig(context: android.content.Context, backendUrl: String, callingAppKey: String) {
            runCatching {
                val prefs = context.getSharedPreferences(PREFS_NAME, android.content.Context.MODE_PRIVATE)
                prefs.edit().apply {
                    val cleanUrl = backendUrl.trim().trimEnd('/')
                    if (cleanUrl.isBlank()) remove(KEY_BACKEND_URL_OVERRIDE) else putString(KEY_BACKEND_URL_OVERRIDE, cleanUrl)
                    val cleanKey = callingAppKey.trim()
                    if (cleanKey.isBlank()) remove(KEY_CALLING_APP_KEY) else putString(KEY_CALLING_APP_KEY, cleanKey)
                    remove(KEY_SESSION_TOKEN)
                    remove(KEY_SESSION_UID)
                }.apply()
            }
        }

        fun isPermittedSttEndpointUrl(url: String): Boolean {
            val trimmed = url.trim()
            if (trimmed.isBlank()) return false
            val parsed = runCatching { java.net.URI(trimmed) }.getOrNull() ?: return false
            val scheme = parsed.scheme?.lowercase().orEmpty()
            val host = parsed.host?.lowercase().orEmpty()
            if (host.isBlank()) return false
            return scheme in setOf("https", "wss") ||
                (scheme in setOf("http", "ws") && host in setOf("10.0.2.2", "127.0.0.1", "localhost"))
        }

        fun resolveSttEndpointUrl(context: android.content.Context?): String {
            val override = runCatching {
                context?.getSharedPreferences(PREFS_NAME, android.content.Context.MODE_PRIVATE)
                    ?.getString(KEY_STT_ENDPOINT_OVERRIDE, null)
                    ?.trim()
                    .orEmpty()
            }.getOrDefault("")
            if (override.isNotBlank() && isPermittedSttEndpointUrl(override)) {
                return override
            }
            return BuildConfig.BHASHINI_STT_ENDPOINT.ifBlank { "https://dhruva-api.bhashini.gov.in/services/inference/pipeline" }
        }

        fun resolveSttAuthToken(context: android.content.Context?): String? {
            val override = runCatching {
                context?.getSharedPreferences(PREFS_NAME, android.content.Context.MODE_PRIVATE)
                    ?.getString(KEY_STT_AUTH_TOKEN_OVERRIDE, null)
                    ?.trim()
                    .orEmpty()
            }.getOrDefault("")
            if (override.isNotBlank()) return override
            return BuildConfig.BHASHINI_INFERENCE_API_KEY
        }

        fun saveSttConfig(context: android.content.Context, sttEndpointUrl: String, sttAuthToken: String) {
            runCatching {
                val prefs = context.getSharedPreferences(PREFS_NAME, android.content.Context.MODE_PRIVATE)
                prefs.edit().apply {
                    val cleanUrl = sttEndpointUrl.trim()
                    if (cleanUrl.isBlank()) remove(KEY_STT_ENDPOINT_OVERRIDE) else putString(KEY_STT_ENDPOINT_OVERRIDE, cleanUrl)
                    val cleanTok = sttAuthToken.trim()
                    if (cleanTok.isBlank()) remove(KEY_STT_AUTH_TOKEN_OVERRIDE) else putString(KEY_STT_AUTH_TOKEN_OVERRIDE, cleanTok)
                }.apply()
            }
        }

        fun clearCachedSession(context: android.content.Context?) {
            runCatching {
                context?.getSharedPreferences(PREFS_NAME, android.content.Context.MODE_PRIVATE)
                    ?.edit()
                    ?.remove(KEY_SESSION_TOKEN)
                    ?.remove(KEY_SESSION_UID)
                    ?.apply()
            }
        }

        fun readCachedSessionUid(context: android.content.Context?): Int = runCatching {
            context?.getSharedPreferences(PREFS_NAME, android.content.Context.MODE_PRIVATE)
                ?.getInt(KEY_SESSION_UID, 0) ?: 0
        }.getOrDefault(0)

        fun resolveOrCreateParticipantId(context: android.content.Context?): String = runCatching {
            val prefs = context?.getSharedPreferences(PREFS_NAME, android.content.Context.MODE_PRIVATE)
            val existing = prefs?.getString(KEY_PARTICIPANT_ID, null)?.trim()
            if (!existing.isNullOrBlank()) {
                existing
            } else {
                val created = "sgi_" + java.util.UUID.randomUUID().toString().replace("-", "").take(16)
                prefs?.edit()?.putString(KEY_PARTICIPANT_ID, created)?.apply()
                created
            }
        }.getOrElse {
            "sgi_ephemeral_" + (100000..999999).random()
        }

        suspend fun authenticateCallingSessionAt(
            context: android.content.Context?,
            backendBase: String,
            callingAppKey: String,
            participantId: String
        ): String? = withContext(Dispatchers.IO) {
            if (callingAppKey.isBlank() || backendBase.isBlank()) return@withContext null
            try {
                val payload = JSONObject().apply {
                    put("participantId", participantId)
                    put("deviceId", participantId)
                }
                val request = Request.Builder()
                    .url("${backendBase.trimEnd('/')}/auth/session")
                    .header("x-calling-app-key", callingAppKey)
                    .post(payload.toString().toRequestBody("application/json".toMediaType()))
                    .build()
                sharedHttp.newCall(request).execute().use { resp ->
                    if (!resp.isSuccessful) {
                        CallDiagnostics.log("SIG", "POST /auth/session returned HTTP ${resp.code}", LogLevel.WARN)
                        return@use null
                    }
                    val body = resp.body?.string().orEmpty()
                    val json = runCatching { JSONObject(body) }.getOrNull() ?: return@use null
                    val token = json.optString("sessionToken", "")
                        .ifBlank { json.optString("token", "") }
                        .trim()
                    val rtcUid = json.optInt("rtcUid", 0)
                    if (token.isNotBlank()) {
                        runCatching {
                            val prefs = context?.getSharedPreferences(PREFS_NAME, android.content.Context.MODE_PRIVATE)
                            prefs?.edit()
                                ?.putString(KEY_SESSION_TOKEN, token)
                                ?.putInt(KEY_SESSION_UID, rtcUid)
                                ?.apply()
                        }
                        token
                    } else {
                        null
                    }
                }
            } catch (e: Exception) {
                CallDiagnostics.log("SIG", "POST /auth/session error: ${e.message}", LogLevel.WARN)
                null
            }
        }

        suspend fun resolveAuthBearerForActivity(
            context: android.content.Context?,
            participantId: String,
            forceRefresh: Boolean = false,
            backendBaseOverride: String? = null
        ): String? {
            if (forceRefresh) {
                clearCachedSession(context)
            } else {
                val cached = runCatching {
                    context?.getSharedPreferences(PREFS_NAME, android.content.Context.MODE_PRIVATE)
                        ?.getString(KEY_SESSION_TOKEN, null)?.trim()
                }.getOrNull()
                if (!cached.isNullOrBlank()) return cached
            }
            val appKey = resolveCallingAppKey(context)
            val backendBase = backendBaseOverride?.trim()?.takeIf { it.isNotBlank() }?.trimEnd('/')
                ?: resolveBackendUrl(context)
            if (appKey.isNotBlank() && backendBase.isNotBlank()) {
                authenticateCallingSessionAt(context, backendBase, appKey, participantId)?.let { return it }
            }
            return try {
                val authClass = Class.forName("com.google.firebase.auth.FirebaseAuth")
                val authInstance = authClass.getMethod("getInstance").invoke(null)
                val currentUser = authClass.getMethod("getCurrentUser").invoke(authInstance) ?: return null
                val task = currentUser.javaClass.getMethod("getIdToken", Boolean::class.javaPrimitiveType).invoke(currentUser, forceRefresh)
                val tasksClass = Class.forName("com.google.android.gms.tasks.Tasks")
                val result = tasksClass.getMethod("await", Class.forName("com.google.android.gms.tasks.Task")).invoke(null, task) ?: return null
                result.javaClass.getMethod("getToken").invoke(result) as? String
            } catch (_: Throwable) {
                null
            }
        }

        suspend fun checkCallingBackendHealth(
            context: android.content.Context?,
            backendUrlOverride: String? = null,
            callingAppKeyOverride: String? = null
        ): BackendHealthStatus = withContext(Dispatchers.IO) {
            val deviceAppIdOk = BuildConfig.AGORA_APP_ID.isNotBlank()
            val effectiveUrl = backendUrlOverride?.trim()?.takeIf { it.isNotBlank() }?.trimEnd('/')
                ?: resolveBackendUrl(context)
            val effectiveKey = callingAppKeyOverride?.trim()?.takeIf { it.isNotBlank() }
                ?: resolveCallingAppKey(context)

            if (!isPermittedBackendUrl(effectiveUrl)) {
                return@withContext BackendHealthStatus(
                    reachable = false,
                    backendUrl = effectiveUrl,
                    agoraAppIdOnDevice = deviceAppIdOk,
                    summary = "Invalid or insecure Backend URL (use http://10.0.2.2:3001 or HTTPS)"
                )
            }
            try {
                val req = Request.Builder().url("$effectiveUrl/health").get().build()
                sharedHttp.newCall(req).execute().use { resp ->
                    val body = resp.body?.string().orEmpty()
                    if (!resp.isSuccessful || body.isBlank()) {
                        return@withContext BackendHealthStatus(
                            reachable = false,
                            backendUrl = effectiveUrl,
                            agoraAppIdOnDevice = deviceAppIdOk,
                            summary = "Backend HTTP ${resp.code} at $effectiveUrl"
                        )
                    }
                    val json = runCatching { JSONObject(body) }.getOrNull() ?: JSONObject()
                    val agoraObj = json.optJSONObject("agora")
                    val authObj = json.optJSONObject("auth")
                    val srvAppId = agoraObj?.optBoolean("appIdConfigured", false) ?: false
                    val srvCert = agoraObj?.optBoolean("certificateConfigured", false) ?: false
                    val mode = agoraObj?.optString("mode", "unknown").orEmpty()
                    val devRelay = agoraObj?.optBoolean("devRelayAvailable", false) ?: false
                    val signedSession = authObj?.optBoolean("signedSessionConfigured", false) ?: false
                    var sessionAuthed = false
                    if (signedSession && effectiveKey.isNotBlank()) {
                        val pid = resolveOrCreateParticipantId(context)
                        sessionAuthed = authenticateCallingSessionAt(context, effectiveUrl, effectiveKey, pid) != null
                    }
                    val summary = when {
                        !deviceAppIdOk -> "APK missing AGORA_APP_ID (local.properties)"
                        !srvAppId -> "Backend reachable, missing APP_ID in server/.env"
                        !srvCert && mode != "app_id_only_testing" -> "Backend reachable, missing APP_CERTIFICATE in server/.env"
                        !signedSession && !effectiveKey.isBlank() -> "Backend reachable, SESSION_TOKEN_SECRET/CALLING_APP_KEY not set in server/.env"
                        effectiveKey.isBlank() -> "Backend ready ($mode); set Calling App Key or sign in"
                        !sessionAuthed -> "Calling App Key rejected (HTTP 401 on /auth/session)"
                        else -> "READY ($mode, session verified)"
                    }
                    BackendHealthStatus(
                        reachable = true,
                        backendUrl = effectiveUrl,
                        agoraAppIdOnDevice = deviceAppIdOk,
                        serverAppIdConfigured = srvAppId,
                        serverCertificateConfigured = srvCert,
                        signedSessionConfigured = signedSession,
                        sessionAuthenticated = sessionAuthed,
                        mode = mode,
                        devRelayAvailable = devRelay,
                        summary = summary
                    )
                }
            } catch (e: Exception) {
                BackendHealthStatus(
                    reachable = false,
                    backendUrl = effectiveUrl,
                    agoraAppIdOnDevice = deviceAppIdOk,
                    summary = "Backend unreachable at $effectiveUrl (${e.javaClass.simpleName})"
                )
            }
        }
    }

    fun currentRtcUid(): Int = activeRtcUid

    private fun isCustomTokenServerInjected(): Boolean =
        tokenServerUrl != BuildConfig.BACKEND_URL.trimEnd('/') + "/agora/token"

    private fun resolveBackendBaseUrl(): String {
        val idx = tokenServerUrl.indexOf("/agora/token")
        if (isCustomTokenServerInjected()) {
            return if (idx > 0) tokenServerUrl.substring(0, idx).trimEnd('/') else tokenServerUrl.trimEnd('/')
        }
        return resolveBackendUrl(getApplication())
    }

    private fun resolveTokenEndpointUrl(): String =
        if (isCustomTokenServerInjected()) tokenServerUrl else "${resolveBackendBaseUrl()}/agora/token"

    private fun resolveLocalParticipantId(): String {
        participantIdProvider?.invoke()?.trim()?.takeIf { it.isNotEmpty() }?.let { return it }
        return resolveOrCreateParticipantId(getApplication())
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
    ): String? {
        if (callingAppKey.isBlank()) return null
        val backendBase = resolveBackendBaseUrl()
        return authenticateCallingSessionAt(getApplication(), backendBase, callingAppKey, participantId)
    }

    private suspend fun resolveBearerAuthToken(forceRefresh: Boolean = false): String? {
        if (authTokenProvider != null) {
            return authTokenProvider.invoke()?.trim()?.takeIf { it.isNotEmpty() }
        }
        val app = getApplication<Application>()
        return resolveAuthBearerForActivity(app, resolveLocalParticipantId(), forceRefresh, resolveBackendBaseUrl())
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

        vmScope.launch(start = CoroutineStart.UNDISPATCHED) {
            manager.transcriptsFlow.collect { line ->
                if (line.isFinal) {
                    partialLinesBySpeaker.remove(line.speaker)
                    if (_uiState.value.audioToTranscriptLatencyMs == null && callAudioStartMs > 0L) {
                        val elapsed = (line.timestampMs - callAudioStartMs).coerceAtLeast(0L)
                        _uiState.update { it.copy(audioToTranscriptLatencyMs = elapsed) }
                    }
                    rawTranscriptLines.add(line)
                    rebuildTranscriptUi()
                    val tlSess = manager.currentCallSessionId() ?: _uiState.value.channelName.ifBlank { "active-call" }
                    val wordCnt = line.text.trim().split(Regex("""\s+""")).count { it.isNotBlank() }
                    val txDigest = com.susagi.trustledger.TrustLedgerCanonicalizer.sha256Prefix(line.text)
                    com.susagi.trustledger.TrustLedgerRecorder.recordAsync(
                        context = getApplication(),
                        incidentId = tlSess,
                        sessionId = tlSess,
                        eventType = com.susagi.trustledger.TrustLedgerEventType.TRANSCRIPT_CAPTURED,
                        actor = roleLabelFor(line.speaker),
                        riskBand = _uiState.value.sgiRiskBand ?: "UNKNOWN",
                        summary = "Transcript segment finalized (speaker=${roleLabelFor(line.speaker)}, words=$wordCnt, sha=$txDigest)",
                        evidenceRefs = listOf("stt-${line.timestampMs}", "sha-$txDigest")
                    )
                } else if (line.text.isNotBlank()) {
                    partialLinesBySpeaker[line.speaker] = line
                    val partialElapsed = if (_uiState.value.firstPartialLatencyMs == null && callAudioStartMs > 0L) {
                        (line.timestampMs - callAudioStartMs).coerceAtLeast(0L)
                    } else {
                        null
                    }
                    _uiState.update { cur ->
                        cur.copy(
                            sttPartialCount = cur.sttPartialCount + 1,
                            firstPartialLatencyMs = cur.firstPartialLatencyMs ?: partialElapsed
                        )
                    }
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

                val fullTxSoFar = rawTranscriptLines.joinToString(" ") { it.text }
                val isEducationalWindow = "educational_advisory" in risk.topSignals ||
                    com.susagi.intelligence.EducationalContentDetector.isEducationalOrAnalysis(fullTxSoFar)
                if (risk.riskScore >= 75 && !familyAlertSent && !isEducationalWindow) {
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
                _uiState.update {
                    it.copy(
                        pills = pills,
                        localPcmFramesTx = pills.localPcmCount,
                        remotePcmFramesRx = pills.remotePcmCount,
                        mediaVerified = pills.localPcmCount > 0L || pills.remotePcmCount > 0L
                    )
                }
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
        vmScope.launch(start = CoroutineStart.UNDISPATCHED) {
            manager.currentPipelineCoordinator()?.immediateDeterministicWarning?.collect { warn ->
                if (warn != null && _uiState.value.isCallActive) {
                    val latency = if (callAudioStartMs > 0L) (warn.observedAtMs - callAudioStartMs).coerceAtLeast(0L) else 0L
                    _uiState.update { cur ->
                        cur.copy(
                            immediateDeterministicWarning = "${warn.severity} (${warn.riskScore}/100): ${warn.reason}",
                            firstWarningLatencyMs = cur.firstWarningLatencyMs ?: latency,
                            sgiWarningDismissed = false
                        )
                    }
                    val tlSess = manager.currentCallSessionId() ?: _uiState.value.channelName.ifBlank { "active-call" }
                    com.susagi.trustledger.TrustLedgerRecorder.recordAsync(
                        context = getApplication(),
                        incidentId = tlSess,
                        sessionId = tlSess,
                        eventType = com.susagi.trustledger.TrustLedgerEventType.WARNING_PRESENTED,
                        actor = "DeterministicShield",
                        riskBand = warn.severity,
                        summary = "Shield warning displayed (severity=${warn.severity}, score=${warn.riskScore}/100)",
                        evidenceRefs = listOf("warn-${warn.observedAtMs}")
                    )
                }
            }
        }
        vmScope.launch(start = CoroutineStart.UNDISPATCHED) {
            com.susagi.agent.orchestration.SgiGuardianRuntime.recentTraces.collect { traces ->
                val activeSess = manager.currentCallSessionId() ?: return@collect
                if (!_uiState.value.isCallActive || _uiState.value.isSimulatedCall) return@collect
                val latest = traces.firstOrNull { it.observation.sessionId == activeSess } ?: return@collect
                val tools = latest.toolCallsExecuted.map { it.toolId }
                val sigKey = "${latest.canonicalAssessment.riskBand.name}|${tools.joinToString(",")}|${latest.finalExplanation}"
                if (sigKey == lastRenderedSgiDigest) return@collect
                lastRenderedSgiDigest = sigKey

                val nowMs = System.currentTimeMillis()
                val latency = if (callAudioStartMs > 0L) (nowMs - callAudioStartMs).coerceAtLeast(0L)
                    else (latest.inferenceTelemetry?.timingBreakdown?.orchestrationTotalMs ?: 0L)
                val modelId = latest.inferenceTelemetry?.modelArtifactId ?: latest.aiModelUsed
                val uncert = latest.canonicalAssessment.uncertainty.takeIf { it.isNotBlank() }
                    ?: latest.canonicalAssessment.inspectionLimitations.firstOrNull()?.takeIf { it.isNotBlank() }
                    ?: "Offline evidence inspection only; verify caller independently."
                val prop = latest.canonicalAssessment.recommendedProtectiveAction.name
                val riskBandName = latest.canonicalAssessment.riskBand.name
                val sgiScoreFloor = when (latest.canonicalAssessment.riskBand) {
                    com.susagi.safety.Risk.HIGH -> maxOf(_uiState.value.riskScore, 85)
                    com.susagi.safety.Risk.REVIEW -> maxOf(_uiState.value.riskScore, 55)
                    com.susagi.safety.Risk.UNKNOWN -> maxOf(_uiState.value.riskScore, 30)
                    com.susagi.safety.Risk.LOW -> _uiState.value.riskScore
                }
                val remoteCap = com.susagi.agent.orchestration.SgiGuardianRuntime.activeRemoteReferenceClientSnapshot()?.capability
                val inferenceModeLabel = when {
                    latest.inferenceTelemetry?.realNativeJniExecuted == true -> "NATIVE_ON_DEVICE"
                    latest.inferenceTelemetry?.isGenuineModelExecution == true && remoteCap?.isSpecializedModel == true -> "HOSTED_V33"
                    latest.inferenceTelemetry?.isGenuineModelExecution == true -> "HOSTED_PRETRAINED_REFERENCE"
                    else -> "DETERMINISTIC_SHIELD"
                }
                _uiState.update { cur ->
                    cur.copy(
                        riskScore = sgiScoreFloor,
                        sgiRiskBand = riskBandName,
                        sgiModelIdentity = modelId,
                        sgiInferenceMode = inferenceModeLabel,
                        sgiToolsExecuted = tools,
                        sgiExplanation = latest.finalExplanation,
                        sgiUncertainty = uncert,
                        sgiProposedAction = prop,
                        sgiAssessmentLatencyMs = cur.sgiAssessmentLatencyMs ?: latency,
                        firstWarningLatencyMs = cur.firstWarningLatencyMs ?: if (latest.canonicalAssessment.riskBand in setOf(com.susagi.safety.Risk.HIGH, com.susagi.safety.Risk.REVIEW)) latency else null,
                        sgiWarningDismissed = false
                    )
                }
                if (latest.canonicalAssessment.riskBand == com.susagi.safety.Risk.HIGH && !familyAlertSent) {
                    familyAlertSent = true
                    sendFamilyAlert(
                        riskScore = sgiScoreFloor,
                        callerNumber = peerNumber,
                        scamType = latest.canonicalAssessment.threatCategory,
                        transcriptSummary = latest.finalExplanation
                    )
                }
            }
        }
    }

    private inner class DevRelayRtcMediaBackend : com.susagi.rtc.RtcSdkMediaBackend {
        override fun currentLocalMuted(): Boolean = _uiState.value.isMuted
        override fun currentRemoteSubscribed(): Boolean = devRelayRemoteSubscribed
        override fun currentSpeakerphone(): Boolean = _uiState.value.isSpeakerphone
        override fun muteLocalAudio(muted: Boolean): Int {
            manager.setMuted(muted)
            return 0
        }
        override fun muteAllRemoteAudio(muted: Boolean): Int {
            devRelayRemoteSubscribed = !muted
            _uiState.update { it.copy(isMediaPaused = muted) }
            return 0
        }
        override fun setSpeakerphone(enabled: Boolean): Int {
            manager.setSpeakerphone(enabled)
            return 0
        }
        override fun leaveChannel(): Int {
            devRelayClient?.close()
            devRelayRemoteSubscribed = false
            return 0
        }
    }

    fun startDevRelayCall(
        channelName: String,
        bearerToken: String,
        backendBaseOverride: String? = null,
        participantConsentGranted: Boolean = true
    ): String? {
        val backendBase = backendBaseOverride?.trim()?.takeIf { it.isNotBlank() }?.trimEnd('/')
            ?: resolveBackendBaseUrl()
        val sess = startControlledAudioSession(channelName = channelName, participantConsentGranted = participantConsentGranted)
            ?: return null
        devRelayChannelName = channelName
        devRelayRemoteSubscribed = true
        devRelayClient?.close()

        val rtcExec = com.susagi.rtc.RtcProtectiveActionExecutor(
            backend = DevRelayRtcMediaBackend(),
            onCancelStaleAiAndAudio = { s ->
                com.susagi.agent.orchestration.SgiGuardianRuntime.endCallSession(s)
            }
        ).apply { startSession(sess) }
        com.susagi.agent.orchestration.SgiGuardianRuntime.attachHarshCommunicationExecutors(
            context = getApplication(),
            rtcExecutor = rtcExec,
            backendUrl = backendBase,
            authTokenProvider = { bearerToken },
            smsTransportOverride = com.guardian.app.protect.advanced.HttpTrustedContactSmsTransport(backendBase)
        )

        val relay = DevRelayAudioClient(
            backendBaseUrl = backendBase,
            bearerToken = bearerToken,
            onRemotePcmBytes = { bytes ->
                if (devRelayRemoteSubscribed && !_uiState.value.isMediaPaused && !_uiState.value.isMuted && _uiState.value.callState != CallConnectionState.ENDED) {
                    feedControlledAudioPcm(isLocal = false, pcmBytes = bytes, sampleRate = 16000)
                }
            },
            onControlEvent = { ev ->
                val t = ev.optString("type", "")
                CallDiagnostics.log("DEV-RELAY", "Event $t (${ev.optString("provider", DEV_PROVIDER_LABEL)})")
                if (t == "PEER_JOINED" || t == "PEER_PRESENT") {
                    _uiState.update { cur ->
                        cur.copy(
                            isConnected = true,
                            isDevRelayCall = true,
                            callState = CallConnectionState.AUDIO_ACTIVE,
                            connectionBanner = "DEV AUDIO RELAY ACTIVE (Non-Agora Development Fallback)"
                        )
                    }
                } else if (t == "CALL_PAUSE") {
                    devRelayRemoteSubscribed = false
                    _uiState.update { it.copy(isMediaPaused = true, connectionBanner = "DEV AUDIO RELAY PAUSED (${ev.optString("actorId")})") }
                } else if (t == "CALL_RESUME") {
                    devRelayRemoteSubscribed = true
                    _uiState.update { it.copy(isMediaPaused = false, connectionBanner = "DEV AUDIO RELAY ACTIVE (${ev.optString("actorId")} resumed)") }
                } else if (t == "CALL_END") {
                    _uiState.update { it.copy(connectionBanner = "DEV AUDIO RELAY ENDED BY PEER") }
                }
            },
            onClosedOrFailed = { reason ->
                _uiState.update { it.copy(connectionBanner = reason) }
            }
        )
        devRelayClient = relay
        relay.connectWebSocket(channelName)
        _uiState.update {
            it.copy(
                isConnected = true,
                isDevRelayCall = true,
                isMediaPaused = false,
                connectionBanner = "DEV AUDIO RELAY (Non-Agora Development Fallback)"
            )
        }
        return sess
    }

    fun sendDevRelayLocalPcm(pcmBytes: ByteArray): Boolean {
        if (_uiState.value.isMediaPaused || _uiState.value.isMuted) return false
        if (callAudioStartMs == 0L) callAudioStartMs = System.currentTimeMillis()
        feedControlledAudioPcm(isLocal = true, pcmBytes = pcmBytes, sampleRate = 16000)
        return devRelayClient?.sendLocalPcmBytes(pcmBytes) ?: false
    }

    fun notifyDevRelayEndBestEffort() {
        val client = devRelayClient ?: return
        val ch = devRelayChannelName.ifBlank { return }
        vmScope.launch(protectiveActionDispatcher) {
            runCatching { client.sendAction(ch, "end") }
        }
    }

    fun currentDevRelayClient(): DevRelayAudioClient? = devRelayClient

    fun isRemoteSttConnected(): Boolean =
        manager.currentPipelineCoordinator()?.isRemoteSttConnected?.value == true

    fun startControlledAudioSession(channelName: String = "virtual_audio_room", participantConsentGranted: Boolean = true): String? {
        callAudioStartMs = System.currentTimeMillis()
        lastRenderedSgiDigest = ""
        val sess = manager.currentPipelineCoordinator()?.startVirtualAudioSession(participantConsentGranted) ?: return null
        com.susagi.trustledger.TrustLedgerRecorder.recordAsync(
            context = getApplication(),
            incidentId = sess,
            sessionId = sess,
            eventType = com.susagi.trustledger.TrustLedgerEventType.CALL_STARTED,
            actor = "VoipCallViewModel",
            riskBand = "LOW",
            summary = "Controlled call session started on channel $channelName"
        )
        _uiState.update {
            it.copy(
                isCallActive = true,
                channelName = channelName,
                callState = CallConnectionState.AUDIO_ACTIVE,
                isTranscriptionActive = true,
                isSimulatedCall = false,
                sgiWarningDismissed = false,
                immediateDeterministicWarning = null,
                sgiRiskBand = null,
                sgiExplanation = null,
                sgiActionReceipt = null
            )
        }
        return sess
    }

    fun feedControlledAudioPcm(isLocal: Boolean, pcmBytes: ByteArray, sampleRate: Int = 16000) {
        if (callAudioStartMs == 0L) callAudioStartMs = System.currentTimeMillis()
        manager.currentPipelineCoordinator()?.feedVirtualAudioPcm(isLocal, pcmBytes, sampleRate)
        if (pcmBytes.isNotEmpty()) {
            _uiState.update { cur ->
                if (isLocal) cur.copy(localPcmFramesTx = cur.localPcmFramesTx + 1L, mediaVerified = true)
                else cur.copy(remotePcmFramesRx = cur.remotePcmFramesRx + 1L, mediaVerified = true)
            }
        }
    }

    fun dismissSgiWarning() {
        _uiState.update { it.copy(sgiWarningDismissed = true) }
    }

    fun openNativeSmsAlertFallback(): com.guardian.app.protect.advanced.NativeSmsLaunchResult {
        val appCtx = getApplication<Application>().applicationContext
        val incId = manager.currentCallSessionId() ?: _uiState.value.channelName.ifBlank { "active-call" }
        val risk = _uiState.value.sgiRiskBand ?: if (_uiState.value.riskScore >= 75) "HIGH" else "MEDIUM"
        val cat = _uiState.value.topSignals.firstOrNull() ?: "Suspicious Call"
        val prepared = com.guardian.app.protect.advanced.TrustedContactAlertSender.prepareNativeSmsAlert(
            context = appCtx,
            incidentId = incId,
            riskBand = risk,
            threatCategory = cat
        )
        val launched = com.guardian.app.protect.advanced.TrustedContactAlertSender.launchNativeSmsComposer(appCtx, prepared)
        _uiState.update { cur ->
            cur.copy(
                trustedContactName = prepared.contactName.ifBlank { cur.trustedContactName },
                trustedContactStatus = if (launched.composerOpened) "SMS_COMPOSER_OPENED · DELIVERY_UNVERIFIED" else "SMS_FALLBACK: ${launched.reason}",
                trustedContactDetail = launched.reason
            )
        }
        return launched
    }

    fun authorizeSgiProtectiveAction(actionType: com.susagi.policy.CommunicationActionType) {
        val sess = manager.currentCallSessionId() ?: "active-call"
        if (actionType == com.susagi.policy.CommunicationActionType.SEND_TRUSTED_ALERT) {
            val summary = rawTranscriptLines.takeLast(6).joinToString(" ") { it.text }.ifBlank {
                _uiState.value.sgiExplanation.orEmpty()
            }
            sendFamilyAlert(
                riskScore = _uiState.value.riskScore.coerceAtLeast(80),
                callerNumber = peerNumber,
                scamType = "User-Triggered Scam Escalation",
                transcriptSummary = summary
            )
            return
        }
        vmScope.launch(protectiveActionDispatcher) {
            val nowMs = System.currentTimeMillis()
            val expMs = nowMs + 60_000L
            val idempKey = "$sess:${actionType.name}:$nowMs"
            val baseAuth = com.susagi.agent.orchestration.SgiGuardianRuntime.resolveTrustedAuthorization(
                context = getApplication(),
                sessionId = sess,
                isCallObservation = true,
                explicitSubmissionByUser = true
            ).copy(
                explicitOwnerConsent = true,
                userConfirmedAction = true,
                sessionActive = true,
                protectionSettingEnabled = true,
                pauseInAppCallAllowed = actionType in setOf(
                    com.susagi.policy.CommunicationActionType.PAUSE_CALL,
                    com.susagi.policy.CommunicationActionType.RESUME_CALL
                ),
                strictTerminationOptIn = actionType == com.susagi.policy.CommunicationActionType.END_CALL
            )
            val centralAuth = com.susagi.agent.policy.CentralProtectiveActionPolicy().authorize(
                com.susagi.agent.policy.CentralActionRequest(
                    requestId = "req-$nowMs",
                    incidentId = sess,
                    sessionId = sess,
                    actionType = when (actionType) {
                        com.susagi.policy.CommunicationActionType.PAUSE_CALL -> com.susagi.agent.policy.CentralActionType.PAUSE_CALL
                        com.susagi.policy.CommunicationActionType.RESUME_CALL -> com.susagi.agent.policy.CentralActionType.RESUME_CALL
                        com.susagi.policy.CommunicationActionType.END_CALL -> com.susagi.agent.policy.CentralActionType.END_CALL
                        else -> com.susagi.agent.policy.CentralActionType.SEND_TRUSTED_ALERT
                    },
                    evidenceIds = listOf("user-confirmed-call-action"),
                    destinationOrRecipientRef = sess,
                    riskBand = com.susagi.safety.Risk.HIGH,
                    authorizationContext = baseAuth,
                    expiresAtMs = expMs,
                    idempotencyKey = idempKey
                )
            )
            com.susagi.trustledger.TrustLedgerRecorder.recordAsync(
                context = getApplication(),
                incidentId = sess,
                sessionId = sess,
                eventType = com.susagi.trustledger.TrustLedgerEventType.ACTION_AUTHORIZED,
                actor = "CentralProtectiveActionPolicy",
                riskBand = _uiState.value.sgiRiskBand ?: "HIGH",
                summary = "Policy authorization=${if (centralAuth.authorized) "CONFIRMED" else "DENIED"} action=${actionType.name}",
                evidenceRefs = listOf(idempKey)
            )
            val outcome = com.susagi.agent.orchestration.SgiGuardianRuntime.getCommunicationGateway().executeAuthorizedAction(
                com.susagi.policy.CommunicationExecutionRequest(
                    actionId = "act-$nowMs",
                    incidentId = sess,
                    sessionId = sess,
                    actionType = actionType,
                    authorizationBinding = centralAuth,
                    evidenceReferences = listOf("user-confirmed-call-action"),
                    expiryMs = expMs,
                    idempotencyKey = idempKey,
                    redactedSummary = _uiState.value.sgiExplanation?.take(160).orEmpty(),
                    recipientOrRoomRef = _uiState.value.channelName.ifBlank { sess }
                )
            )
            var relayReceiptNote = ""
            val activeRelay = devRelayClient
            if (activeRelay != null && devRelayChannelName.isNotBlank() &&
                actionType in setOf(
                    com.susagi.policy.CommunicationActionType.PAUSE_CALL,
                    com.susagi.policy.CommunicationActionType.RESUME_CALL,
                    com.susagi.policy.CommunicationActionType.END_CALL
                )
            ) {
                val actName = when (actionType) {
                    com.susagi.policy.CommunicationActionType.PAUSE_CALL -> "pause"
                    com.susagi.policy.CommunicationActionType.RESUME_CALL -> "resume"
                    else -> "end"
                }
                val r = activeRelay.sendAction(devRelayChannelName, actName)
                if (r != null) {
                    relayReceiptNote = " | relay=${r.status} (${r.provider})"
                }
            }
            val nowPauseState = when (actionType) {
                com.susagi.policy.CommunicationActionType.PAUSE_CALL -> {
                    devRelayRemoteSubscribed = false
                    true
                }
                com.susagi.policy.CommunicationActionType.RESUME_CALL -> {
                    devRelayRemoteSubscribed = true
                    false
                }
                else -> _uiState.value.isMediaPaused
            }
            val receiptStr = "${outcome.actionType.name} -> rtc=${outcome.rtcMediaStatus.name}, sms=${outcome.smsDeliveryState.name} | " +
                "Incident=$sess | Call=${_uiState.value.channelName.ifBlank { sess }} | " +
                "Auth=${if (centralAuth.authorized) "CONFIRMED" else "DENIED"} | ts=$nowMs" +
                (outcome.failureReason?.let { " | err=$it" } ?: "") + relayReceiptNote
            _uiState.update { cur ->
                cur.copy(
                    isMediaPaused = nowPauseState,
                    sgiActionReceipt = receiptStr
                )
            }
            com.susagi.trustledger.TrustLedgerRecorder.recordAsync(
                context = getApplication(),
                incidentId = sess,
                sessionId = sess,
                eventType = com.susagi.trustledger.TrustLedgerEventType.ACTION_EXECUTED,
                actor = "RtcProtectiveActionExecutor",
                riskBand = _uiState.value.sgiRiskBand ?: "HIGH",
                summary = "${outcome.actionType.name} rtc=${outcome.rtcMediaStatus.name} auth=${if (centralAuth.authorized) "CONFIRMED" else "DENIED"}",
                evidenceRefs = listOf(idempKey)
            )
            if (actionType == com.susagi.policy.CommunicationActionType.END_CALL) {
                com.susagi.trustledger.TrustLedgerRecorder.recordAsync(
                    context = getApplication(),
                    incidentId = sess,
                    sessionId = sess,
                    eventType = com.susagi.trustledger.TrustLedgerEventType.CALL_ENDED,
                    actor = "VoipCallViewModel",
                    riskBand = _uiState.value.sgiRiskBand ?: "UNKNOWN",
                    summary = "Call ended by user protective control"
                )
                endCall()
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
        val snapshot = synchronized(rawTranscriptLines) {
            rawTranscriptLines.toList() + partialLinesBySpeaker.values.toList()
        }
        val sdf = java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US)
        val uiLines = snapshot.map { line ->
            val isVictim = risk.victimRole == line.speaker
            val isScammer = risk.scammerRole == line.speaker
            val suffix = if (line.isFinal) "" else " (streaming...)"
            val label = when {
                isScammer -> (if (line.speaker == Speaker.LOCAL) "You (flagged)" else "Scammer") + suffix
                isVictim -> (if (line.speaker == Speaker.LOCAL) "You" else "Victim") + suffix
                line.speaker == Speaker.LOCAL -> "You$suffix"
                else -> "Caller$suffix"
            }
            TranscriptUiLine(
                speaker = line.speaker,
                text = line.text,
                roleLabel = label,
                isFinal = line.isFinal,
                timestampLabel = sdf.format(java.util.Date(line.timestampMs))
            )
        }
        _uiState.update { cur -> cur.copy(transcriptLines = uiLines) }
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
        devRelayClient?.close()
        devRelayClient = null
        devRelayChannelName = ""
        devRelayRemoteSubscribed = true
        partialLinesBySpeaker.clear()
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
        val cachedSessionUid = if (!isCustomTokenServerInjected()) readCachedSessionUid(getApplication()) else 0
        var uidToUse = when {
            requestedUid > 0 -> requestedUid
            cachedSessionUid > 0 -> cachedSessionUid
            else -> deriveDeterministicUid(participantId)
        }
        val backendBase = resolveBackendBaseUrl()
        val roomTokenEndpoint = resolveTokenEndpointUrl()
        var bearer = resolveBearerAuthToken(forceRefresh = false)
        var didReauthOn401 = false
        var lastResult = TokenFetchResult("", 0L, "Token request not executed", uidToUse)

        for (attempt in 0..2) {
            val freshUidFromCache = if (!isCustomTokenServerInjected()) readCachedSessionUid(getApplication()) else 0
            if (requestedUid <= 0 && freshUidFromCache > 0) {
                uidToUse = freshUidFromCache
            }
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
                            .url("$roomTokenEndpoint?channelName=$channelName&uid=$uidToUse")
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
                        return@withContext if (token.isNotBlank()) {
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
                    }

                    if (resp.code == 401 && !didReauthOn401 && authTokenProvider == null) {
                        didReauthOn401 = true
                        CallDiagnostics.log("SIG", "Token request got HTTP 401; clearing stale session and refreshing auth...", LogLevel.WARN)
                        val refreshed = resolveBearerAuthToken(forceRefresh = true)
                        if (!refreshed.isNullOrBlank()) {
                            bearer = refreshed
                            return@use
                        }
                    }

                    val serverErr = if (!body.isNullOrBlank()) {
                        runCatching { JSONObject(body).optString("message").ifBlank { JSONObject(body).optString("error") } }.getOrNull().orEmpty()
                    } else ""
                    val msg = if (serverErr.isNotBlank()) "HTTP ${resp.code}: $serverErr" else "Backend returned HTTP ${resp.code}"
                    return@withContext TokenFetchResult("", latency, error = msg, uid = uidToUse, tokenRequired = true)
                }
            } catch (e: java.net.ConnectException) {
                val latency = System.currentTimeMillis() - startTs
                CallDiagnostics.log("RTC", "Token server connection refused at $roomTokenEndpoint (${latency}ms)", LogLevel.WARN)
                lastResult = TokenFetchResult("", latency, "Token backend unreachable at $roomTokenEndpoint (Connection refused)", uid = uidToUse)
                if (attempt == 0) {
                    kotlinx.coroutines.delay(300)
                    continue
                }
                return@withContext lastResult
            } catch (e: java.net.SocketTimeoutException) {
                val latency = System.currentTimeMillis() - startTs
                CallDiagnostics.log("RTC", "Token server timed out at $roomTokenEndpoint", LogLevel.WARN)
                lastResult = TokenFetchResult("", latency, "Token backend timed out at $roomTokenEndpoint", uid = uidToUse)
                if (attempt == 0) {
                    kotlinx.coroutines.delay(300)
                    continue
                }
                return@withContext lastResult
            } catch (e: SecurityException) {
                val latency = System.currentTimeMillis() - startTs
                CallDiagnostics.log("RTC", "Cleartext HTTP blocked by network security policy", LogLevel.WARN)
                return@withContext TokenFetchResult("", latency, "Cleartext HTTP traffic blocked by Android security policy", uid = uidToUse)
            } catch (e: Exception) {
                val latency = System.currentTimeMillis() - startTs
                CallDiagnostics.log("RTC", "Token request exception: ${e.message}", LogLevel.WARN)
                return@withContext TokenFetchResult("", latency, e.message ?: "Token request failed", uid = uidToUse)
            }
        }
        lastResult
    }

    private suspend fun fetchAgoraToken(channelName: String): String = fetchAgoraTokenDetailed(channelName).token

    private fun sendFamilyAlert(
        riskScore: Int,
        callerNumber: String,
        scamType: String,
        transcriptSummary: String
    ) {
        vmScope.launch(protectiveActionDispatcher) {
            val app = getApplication<Application>()
            val effectiveCaller = callerNumber.ifBlank { _uiState.value.channelName.ifBlank { "VoIP Caller" } }
            val backendUrl = resolveBackendBaseUrl()
            val bearer = resolveBearerAuthToken()
            val tcContact = runCatching { com.guardian.app.protect.advanced.TrustedContactManager.load(app.applicationContext) }.getOrNull()
            _uiState.update { cur ->
                cur.copy(
                    trustedContactName = tcContact?.name?.ifBlank { "Trusted Contact" },
                    trustedContactStatus = "PREPARED",
                    trustedContactDetail = "Evaluating consent and dispatching alert..."
                )
            }

            // 1. Dispatch to configured Saved Emergency Contact (authenticated with same bearer session)
            try {
                val dispatchRes = com.guardian.app.protect.advanced.TrustedContactAlertSender.sendAlertDetailed(
                    context = app.applicationContext,
                    callerNumber = effectiveCaller,
                    riskScore = riskScore,
                    topSignals = listOf(scamType, "Psychological Coercion / Urgency"),
                    backendUrl = backendUrl,
                    incidentId = manager.currentCallSessionId() ?: "inc-${effectiveCaller.hashCode().toUInt()}-$riskScore",
                    threatCategory = scamType,
                    bearerToken = bearer
                )
                _uiState.update { cur ->
                    cur.copy(
                        trustedContactStatus = if (dispatchRes.isSimulated && dispatchRes.acceptedByTransport) "SIMULATED_${dispatchRes.status.name}" else dispatchRes.status.name,
                        trustedContactReceiptId = dispatchRes.providerMessageId,
                        trustedContactDetail = "${dispatchRes.provider.ifBlank { "sms" }}: ${dispatchRes.reason}",
                        isSimulatedAlertDelivery = dispatchRes.isSimulated
                    )
                }
                val tlSess = manager.currentCallSessionId() ?: _uiState.value.channelName.ifBlank { "active-call" }
                com.susagi.trustledger.TrustLedgerRecorder.recordAsync(
                    context = app,
                    incidentId = tlSess,
                    sessionId = tlSess,
                    eventType = com.susagi.trustledger.TrustLedgerEventType.NOTIFICATION_DISPATCHED,
                    actor = "TrustedContactAlertSender",
                    riskBand = "HIGH",
                    summary = "Trusted contact alert status=${dispatchRes.status.name} simulated=${dispatchRes.isSimulated} provider=${dispatchRes.provider}",
                    evidenceRefs = listOfNotNull(dispatchRes.providerMessageId)
                )
                if (dispatchRes.acceptedByTransport) {
                    CallDiagnostics.log("SIG", "Trusted contact alert accepted (${dispatchRes.status.name}, receipt=${dispatchRes.providerMessageId}).")
                    for (waitMs in listOf(350L, 900L)) {
                        kotlinx.coroutines.delay(waitMs)
                        val polled = com.guardian.app.protect.advanced.TrustedContactAlertSender.fetchDeliveryStatus(
                            backendUrl = backendUrl,
                            idempotencyKey = dispatchRes.idempotencyKey,
                            bearerToken = bearer
                        ) ?: continue
                        _uiState.update { cur ->
                            cur.copy(
                                trustedContactStatus = if (polled.isSimulated && polled.acceptedByTransport) "SIMULATED_${polled.status.name}" else polled.status.name,
                                trustedContactReceiptId = polled.providerMessageId ?: cur.trustedContactReceiptId,
                                trustedContactDetail = "${polled.provider.ifBlank { "sms" }}: ${polled.reason}",
                                isSimulatedAlertDelivery = polled.isSimulated
                            )
                        }
                        if (polled.status == com.guardian.app.protect.advanced.DeliveryStatus.DELIVERED && !polled.isSimulated && !polled.providerMessageId.isNullOrBlank()) {
                            com.guardian.app.protect.advanced.TrustedContactAlertSender.recordConfirmedDeliveryEvidence(
                                context = app.applicationContext,
                                incidentId = tlSess,
                                receiptId = polled.providerMessageId,
                                provider = polled.provider,
                                riskBand = "HIGH"
                            )
                        }
                        if (polled.status == com.guardian.app.protect.advanced.DeliveryStatus.DELIVERED ||
                            polled.status == com.guardian.app.protect.advanced.DeliveryStatus.FAILED
                        ) break
                    }
                } else {
                    CallDiagnostics.log("SIG", "Saved contact alert status=${dispatchRes.status.name} reason=${dispatchRes.reason}")
                }
            } catch (e: Exception) {
                CallDiagnostics.log("SIG", "Trusted contact alert error: ${e.message}", LogLevel.WARN)
                _uiState.update { cur ->
                    cur.copy(
                        trustedContactStatus = "FAILED",
                        trustedContactDetail = e.message ?: "Alert dispatch exception"
                    )
                }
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
        runCatching { protectiveActionDispatcher.close() }
        if (customDispatcher != null) vmScope.cancel()
    }
}
