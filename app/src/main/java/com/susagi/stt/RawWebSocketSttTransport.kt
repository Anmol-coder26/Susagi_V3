package com.susagi.stt

import com.guardian.app.voip.CallDiagnostics
import com.guardian.app.voip.LogLevel
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString.Companion.toByteString
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.TimeUnit

class RawWebSocketSttTransport(
    private val label: String = "ws-transport",
    private val maxReconnectAttempts: Int = 3
) : SttTransport {

    private val client = OkHttpClient.Builder()
        .pingInterval(15, TimeUnit.SECONDS)
        .build()

    @Volatile private var webSocket: WebSocket? = null
    @Volatile private var connected = false
    @Volatile private var intentionallyClosed = false
    @Volatile private var savedUrl: String = ""
    @Volatile private var savedAuthToken: String? = null
    @Volatile private var savedLanguage: String = "en"
    @Volatile private var savedListener: SttTransportListener? = null
    private val reconnectAttempts = java.util.concurrent.atomic.AtomicInteger(0)
    private val reconnectLock = Any()

    override val isConnected: Boolean get() = connected

    fun reconnectAttemptCount(): Int = reconnectAttempts.get()

    override fun connect(url: String, authToken: String?, language: String, listener: SttTransportListener) {
        intentionallyClosed = false
        savedUrl = url
        savedAuthToken = authToken
        savedLanguage = language
        savedListener = listener
        reconnectAttempts.set(0)
        openSocket(url, authToken, language, listener)
    }

    private fun openSocket(url: String, authToken: String?, language: String, listener: SttTransportListener) {
        CallDiagnostics.log("STT-TRANS", "[$label] Connecting to $url")
        val builder = Request.Builder().url(url)
        authToken?.let { builder.header("Authorization", "Bearer $it") }

        val wsListener = object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                this@RawWebSocketSttTransport.webSocket = webSocket
                connected = true
                reconnectAttempts.set(0)
                CallDiagnostics.log("STT-TRANS", "[$label] WebSocket connected (HTTP ${response.code})")
                sendStart(language)
                listener.onOpen()
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                try {
                    val json = JSONObject(text)
                    val transcript = json.optString(
                        "transcript",
                        json.optString("partial_transcript", "")
                    )
                    val isFinal = json.optBoolean("isFinal", json.optBoolean("final", false))
                    if (transcript.isNotBlank()) {
                        listener.onTranscript(transcript, isFinal)
                    }
                } catch (e: Exception) {
                    CallDiagnostics.log("STT-TRANS", "[$label] Error parsing message: ${e.message}", LogLevel.WARN)
                }
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                connected = false
                CallDiagnostics.log("STT-TRANS", "[$label] Connection failure: ${t.message}", LogLevel.ERROR)
                listener.onError(t)
                scheduleReconnectIfNeeded(code = -1)
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                connected = false
                CallDiagnostics.log("STT-TRANS", "[$label] WebSocket closed ($code): $reason", LogLevel.WARN)
                listener.onClose(code, reason)
                if (code != 1000) {
                    scheduleReconnectIfNeeded(code = code)
                }
            }
        }

        webSocket = client.newWebSocket(builder.build(), wsListener)
    }

    private fun scheduleReconnectIfNeeded(code: Int) {
        if (intentionallyClosed) return
        val listener = savedListener ?: return
        val url = savedUrl.takeIf { it.isNotBlank() } ?: return
        val attempt = reconnectAttempts.incrementAndGet()
        if (attempt > maxReconnectAttempts) {
            CallDiagnostics.log("STT-TRANS", "[$label] Reconnect exhausted ($maxReconnectAttempts attempts, code=$code)", LogLevel.ERROR)
            return
        }
        val backoffMs = (1000L shl (attempt - 1)).coerceAtMost(4000L)
        CallDiagnostics.log("STT-TRANS", "[$label] Scheduling STT reconnect attempt $attempt/$maxReconnectAttempts in ${backoffMs}ms", LogLevel.WARN)
        Thread {
            try {
                Thread.sleep(backoffMs)
                synchronized(reconnectLock) {
                    if (!intentionallyClosed && !connected && savedListener === listener) {
                        openSocket(url, savedAuthToken, savedLanguage, listener)
                    }
                }
            } catch (_: InterruptedException) {}
        }.apply { isDaemon = true; start() }
    }

    override fun sendStart(language: String) {
        val ws = webSocket ?: return
        val startEvent = JSONObject().apply {
            put("event", "start")
            put("language", language)
            put("useVad", true)
            put("inputEncoding", JSONObject().apply {
                put("encoding", "linear16")
                put("samplingRate", 16000)
                put("bitsPerSample", 16)
                put("numChannels", 1)
            })
            put("vadConfig", JSONObject().apply {
                put("pStart", 0.4)
                put("pauseMs", 800)
            })
            put("interimIntervalMs", 200)
            put("preProcessors", JSONArray().put("vad"))
        }
        try {
            ws.send(startEvent.toString())
            CallDiagnostics.log("STT-TRANS", "[$label] Sent start event for lang=$language")
        } catch (e: Exception) {
            CallDiagnostics.log("STT-TRANS", "[$label] Failed to send start event: ${e.message}", LogLevel.WARN)
        }
    }

    override fun sendAudio(data: ByteArray): Boolean {
        val ws = webSocket ?: return false
        if (!connected) return false
        return try {
            ws.send(data.toByteString())
        } catch (e: Exception) {
            CallDiagnostics.log("STT-TRANS", "[$label] Send audio failed: ${e.message}", LogLevel.WARN)
            false
        }
    }

    override fun close() {
        intentionallyClosed = true
        connected = false
        savedListener = null
        webSocket?.let { ws ->
            try {
                ws.send(JSONObject().put("event", "finalize").toString())
                ws.send(JSONObject().put("event", "stop").toString())
            } catch (_: Exception) { }
            ws.close(1000, "transport closing")
        }
        webSocket = null
    }
}
