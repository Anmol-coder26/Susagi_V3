package com.susagi.call

import com.guardian.app.voip.CallDiagnostics
import com.guardian.app.voip.LogLevel
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.ByteString.Companion.toByteString
import org.json.JSONObject
import java.util.concurrent.TimeUnit

data class DevRelayActionReceipt(
    val accepted: Boolean,
    val action: String,
    val channelName: String,
    val status: String,
    val paused: Boolean,
    val timestampMs: Long,
    val provider: String = DEV_PROVIDER_LABEL
)

const val DEV_PROVIDER_LABEL = "DEV_ONLY_AUDIO_RELAY_NOT_PRODUCTION_AGORA"

/**
 * Authenticated Development-Only Bidirectional Audio Relay Transport (Directive 014 Phase 3).
 *
 * Used strictly when production Agora credentials are unavailable.
 * Never mints fake Agora tokens and never silently replaces production Agora.
 */
class DevRelayAudioClient(
    private val backendBaseUrl: String,
    private val bearerToken: String,
    private val onRemotePcmBytes: (ByteArray) -> Unit,
    private val onControlEvent: (JSONObject) -> Unit,
    private val onClosedOrFailed: (String) -> Unit
) {
    private val http = OkHttpClient.Builder()
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.SECONDS)
        .build()

    private val actionHttp = OkHttpClient.Builder()
        .connectTimeout(3, TimeUnit.SECONDS)
        .readTimeout(5, TimeUnit.SECONDS)
        .writeTimeout(5, TimeUnit.SECONDS)
        .build()

    @Volatile
    private var webSocket: WebSocket? = null

    @Volatile
    var isConnected: Boolean = false
        private set

    fun sendInvite(channelName: String, calleeId: String): JSONObject? {
        val bodyJson = JSONObject().apply {
            put("channelName", channelName)
            put("calleeId", calleeId)
        }.toString()
        val req = Request.Builder()
            .url("${backendBaseUrl.trimEnd('/')}/dev/call/invite")
            .header("Authorization", "Bearer $bearerToken")
            .post(bodyJson.toRequestBody("application/json".toMediaType()))
            .build()
        return executeJson(req)
    }

    fun sendAction(channelName: String, action: String): DevRelayActionReceipt? {
        val bodyJson = JSONObject().apply {
            put("channelName", channelName)
        }.toString()
        val req = Request.Builder()
            .url("${backendBaseUrl.trimEnd('/')}/dev/call/${action.lowercase()}")
            .header("Authorization", "Bearer $bearerToken")
            .post(bodyJson.toRequestBody("application/json".toMediaType()))
            .build()
        val json = executeJson(req) ?: return null
        return DevRelayActionReceipt(
            accepted = json.optBoolean("accepted", json.has("status")),
            action = json.optString("action", action.uppercase()),
            channelName = json.optString("channelName", channelName),
            status = json.optString("status", "UNKNOWN"),
            paused = json.optBoolean("paused", false),
            timestampMs = json.optLong("timestampMs", System.currentTimeMillis()),
            provider = json.optString("provider", DEV_PROVIDER_LABEL)
        )
    }

    fun connectWebSocket(channelName: String) {
        val wsUrl = backendBaseUrl.trimEnd('/')
            .replaceFirst("https://", "wss://")
            .replaceFirst("http://", "ws://") +
            "/ws/dev-call-audio?channel=$channelName"
        val req = Request.Builder()
            .url(wsUrl)
            .header("Authorization", "Bearer $bearerToken")
            .build()
        webSocket = http.newWebSocket(req, object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                this@DevRelayAudioClient.webSocket = webSocket
                isConnected = true
                CallDiagnostics.log("DEV-RELAY", "Connected WebSocket audio relay ($DEV_PROVIDER_LABEL) room=$channelName")
            }

            override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
                val arr = bytes.toByteArray()
                if (arr.isNotEmpty()) {
                    onRemotePcmBytes(arr)
                }
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                runCatching { JSONObject(text) }.getOrNull()?.let { onControlEvent(it) }
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                isConnected = false
                val msg = "Dev audio relay failed (${response?.code ?: 0}): ${t.message ?: t.javaClass.simpleName}"
                CallDiagnostics.log("DEV-RELAY", msg, LogLevel.WARN)
                onClosedOrFailed(msg)
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                isConnected = false
                onClosedOrFailed("Dev audio relay closed ($code): $reason")
            }
        })
    }

    fun sendLocalPcmBytes(pcmBytes: ByteArray): Boolean {
        val ws = webSocket ?: return false
        if (!isConnected || pcmBytes.isEmpty()) return false
        return ws.send(pcmBytes.toByteString(0, pcmBytes.size))
    }

    fun sendControlJson(type: String): Boolean {
        val ws = webSocket ?: return false
        if (!isConnected) return false
        return ws.send(JSONObject().put("type", type).toString())
    }

    fun close() {
        isConnected = false
        runCatching { webSocket?.close(1000, "Call ended") }
        webSocket = null
    }

    private fun executeJson(req: Request): JSONObject? {
        return try {
            actionHttp.newCall(req).execute().use { resp ->
                val raw = resp.body?.string().orEmpty()
                if (resp.isSuccessful && raw.isNotBlank()) JSONObject(raw) else null
            }
        } catch (e: Exception) {
            CallDiagnostics.log("DEV-RELAY", "HTTP request failed: ${e.message}", LogLevel.WARN)
            null
        }
    }
}
