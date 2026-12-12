package com.susagi.call

import android.app.Application
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

class VoipCallingReliabilityTest {

    private class LocalHttpStub(
        private val handler: (method: String, path: String, query: String, headers: Map<String, String>) -> Pair<Int, String>
    ) {
        private val server = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        private val running = AtomicBoolean(true)
        val baseUrl: String = "http://127.0.0.1:${server.localPort}"

        private val acceptThread = thread(isDaemon = true) {
            while (running.get()) {
                val client: Socket = try {
                    server.accept()
                } catch (_: Exception) {
                    break
                }
                thread(isDaemon = true) {
                    client.use { sock ->
                        val reader = BufferedReader(InputStreamReader(sock.getInputStream(), Charsets.UTF_8))
                        val requestLine = reader.readLine() ?: return@use
                        val parts = requestLine.split(" ")
                        if (parts.size < 2) return@use
                        val method = parts[0]
                        val fullUri = parts[1]
                        val qIdx = fullUri.indexOf('?')
                        val path = if (qIdx >= 0) fullUri.substring(0, qIdx) else fullUri
                        val query = if (qIdx >= 0) fullUri.substring(qIdx + 1) else ""

                        val headers = mutableMapOf<String, String>()
                        var contentLength = 0
                        while (true) {
                            val line = reader.readLine() ?: break
                            if (line.isEmpty()) break
                            val colon = line.indexOf(':')
                            if (colon > 0) {
                                val k = line.substring(0, colon).trim().lowercase()
                                val v = line.substring(colon + 1).trim()
                                headers[k] = v
                                if (k == "content-length") {
                                    contentLength = v.toIntOrNull() ?: 0
                                }
                            }
                        }
                        if (contentLength > 0) {
                            val buf = CharArray(contentLength)
                            var read = 0
                            while (read < contentLength) {
                                val r = reader.read(buf, read, contentLength - read)
                                if (r < 0) break
                                read += r
                            }
                        }

                        val (code, body) = handler(method, path, query, headers)
                        val bodyBytes = body.toByteArray(Charsets.UTF_8)
                        val reason = when (code) {
                            200 -> "OK"
                            401 -> "Unauthorized"
                            403 -> "Forbidden"
                            404 -> "Not Found"
                            else -> "Error"
                        }
                        val respHeader = "HTTP/1.1 $code $reason\r\n" +
                            "Content-Type: application/json\r\n" +
                            "Content-Length: ${bodyBytes.size}\r\n" +
                            "Connection: close\r\n\r\n"
                        sock.getOutputStream().apply {
                            write(respHeader.toByteArray(Charsets.UTF_8))
                            write(bodyBytes)
                            flush()
                        }
                    }
                }
            }
        }

        fun stop() {
            running.set(false)
            try { server.close() } catch (_: Exception) {}
            acceptThread.interrupt()
        }
    }

    @Test
    fun testStartCall_failsClosedOnUnauthorized_neverFallsBackToEmptyToken() = runBlocking(Dispatchers.IO) {
        val joinCalls = CopyOnWriteArrayList<Triple<String, String, Int>>()
        val stub = LocalHttpStub { _, _, _, _ ->
            401 to """{"error":"UNAUTHORIZED","message":"Bearer authentication token is required."}"""
        }
        try {
            val vm = VoipCallViewModel(
                application = Application(),
                agoraAppId = "0123456789abcdef0123456789abcdef",
                tokenServerUrl = "${stub.baseUrl}/agora/token",
                enableAiPipeline = false,
                authTokenProvider = { null },
                participantIdProvider = { "harsh_device_a" },
                onJoinRtcChannel = { ch, tok, uid -> joinCalls.add(Triple(ch, tok, uid)) },
                customDispatcher = Dispatchers.IO
            )
            vm.startCall("gx_123456")
            delay(500)

            assertTrue("Must NOT join Agora with empty token when auth fails", joinCalls.isEmpty())
            val st = vm.uiState.value
            assertFalse(st.isCallActive)
            assertEquals(CallConnectionState.FAILED, st.callState)
            assertNotNull(st.diagnosticReason)
            assertTrue(st.diagnosticReason!!.contains("HTTP 401"))
        } finally {
            stub.stop()
        }
    }

    @Test
    fun testStartCall_sendsAuthAndBindsExactParticipantUid_andRenewsToken() = runBlocking(Dispatchers.IO) {
        val joinCalls = CopyOnWriteArrayList<Triple<String, String, Int>>()
        val renewedTokens = CopyOnWriteArrayList<String>()
        val seenPaths = CopyOnWriteArrayList<String>()

        val stub = LocalHttpStub { method, path, query, headers ->
            val auth = headers["authorization"]
            val participant = headers["x-participant-uid"]
            seenPaths.add("$method $path")
            when {
                method == "GET" && path == "/agora/token" -> {
                    assertEquals("Bearer valid-session-token", auth)
                    assertEquals("harsh_device_1", participant)
                    val uidParam = query.split("&").firstOrNull { it.startsWith("uid=") }?.substringAfter("=")?.toInt() ?: 0
                    assertTrue("Client must propose positive non-zero UID", uidParam > 0)
                    200 to """{"token":"007_initial_token_abc","channelName":"gx_456789","uid":$uidParam,"expiresAt":${System.currentTimeMillis() + 600_000},"tokenRequired":true}"""
                }
                method == "POST" && path == "/agora/token/renew" -> {
                    assertEquals("Bearer valid-session-token", auth)
                    200 to """{"token":"007_renewed_token_xyz","channelName":"gx_456789","uid":777123,"expiresAt":${System.currentTimeMillis() + 600_000},"tokenRequired":true}"""
                }
                else -> 404 to """{"error":"NOT_FOUND"}"""
            }
        }

        try {
            val vm = VoipCallViewModel(
                application = Application(),
                agoraAppId = "0123456789abcdef0123456789abcdef",
                tokenServerUrl = "${stub.baseUrl}/agora/token",
                enableAiPipeline = false,
                authTokenProvider = { "valid-session-token" },
                participantIdProvider = { "harsh_device_1" },
                onJoinRtcChannel = { ch, tok, uid -> joinCalls.add(Triple(ch, tok, uid)) },
                onRenewRtcToken = { tok ->
                    renewedTokens.add(tok)
                    0
                },
                customDispatcher = Dispatchers.IO
            )
            vm.startCall("gx_456789")
            delay(500)

            assertEquals(1, joinCalls.size)
            val (joinedChannel, joinedToken, joinedUid) = joinCalls[0]
            assertEquals("gx_456789", joinedChannel)
            assertEquals("007_initial_token_abc", joinedToken)
            assertTrue(joinedUid > 0)
            assertEquals(joinedUid, vm.currentRtcUid())
            assertNull(vm.uiState.value.diagnosticReason)

            val renewed = vm.renewActiveToken("gx_456789")
            assertTrue("Token renewal must succeed", renewed)
            assertEquals(listOf("007_renewed_token_xyz"), renewedTokens.toList())
            assertTrue(seenPaths.contains("POST /agora/token/renew"))
        } finally {
            stub.stop()
        }
    }

    @Test
    fun testStartCallWithToken_rejectsBlankPreIssuedToken() {
        val vm = VoipCallViewModel(
            application = Application(),
            agoraAppId = "0123456789abcdef0123456789abcdef",
            enableAiPipeline = false,
            participantIdProvider = { "harsh_device_2" },
            customDispatcher = Dispatchers.IO
        )
        vm.startCallWithToken("gx_999111", "")
        assertEquals(CallConnectionState.FAILED, vm.uiState.value.callState)
        assertFalse(vm.uiState.value.isCallActive)
        assertTrue(vm.uiState.value.diagnosticReason!!.contains("empty RTC token"))
    }

    @Test
    fun testAuthenticateCallingSession_parsesSessionTokenField() = runBlocking {
        val stub = LocalHttpStub { method, path, _, headers ->
            if (method == "POST" && path == "/auth/session") {
                assertEquals("test-app-key", headers["x-calling-app-key"])
                200 to """{"sessionToken":"sgi_v3.abc.def","participantId":"harsh_dev_1","rtcUid":551234,"expiresAt":1899999999000}"""
            } else {
                404 to """{"error":"NOT_FOUND"}"""
            }
        }
        try {
            val vm = VoipCallViewModel(
                application = Application(),
                agoraAppId = "0123456789abcdef0123456789abcdef",
                tokenServerUrl = "${stub.baseUrl}/agora/token",
                enableAiPipeline = false,
                participantIdProvider = { "harsh_dev_1" },
                customDispatcher = Dispatchers.IO
            )
            val tok = vm.authenticateCallingSession("test-app-key", "harsh_dev_1")
            assertEquals("sgi_v3.abc.def", tok)
        } finally {
            stub.stop()
        }
    }

    private fun testAppWithPrefs(initialPrefs: Map<String, Any> = emptyMap()): Application {
        val map = java.util.concurrent.ConcurrentHashMap<String, Any>(initialPrefs)
        val prefs = object : android.content.SharedPreferences {
            override fun getAll(): MutableMap<String, *> = map
            override fun getString(key: String?, defValue: String?): String? = map[key] as? String ?: defValue
            override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? = defValues
            override fun getInt(key: String?, defValue: Int): Int = map[key] as? Int ?: defValue
            override fun getLong(key: String?, defValue: Long): Long = map[key] as? Long ?: defValue
            override fun getFloat(key: String?, defValue: Float): Float = map[key] as? Float ?: defValue
            override fun getBoolean(key: String?, defValue: Boolean): Boolean = map[key] as? Boolean ?: defValue
            override fun contains(key: String?): Boolean = map.containsKey(key)
            override fun edit(): android.content.SharedPreferences.Editor = object : android.content.SharedPreferences.Editor {
                private val ops = mutableMapOf<String, Any?>()
                override fun putString(key: String?, value: String?) = apply { if (key != null) ops[key] = value }
                override fun putStringSet(key: String?, values: MutableSet<String>?) = apply { }
                override fun putInt(key: String?, value: Int) = apply { if (key != null) ops[key] = value }
                override fun putLong(key: String?, value: Long) = apply { if (key != null) ops[key] = value }
                override fun putFloat(key: String?, value: Float) = apply { if (key != null) ops[key] = value }
                override fun putBoolean(key: String?, value: Boolean) = apply { if (key != null) ops[key] = value }
                override fun remove(key: String?) = apply { if (key != null) ops[key] = null }
                override fun clear() = apply { map.clear() }
                override fun commit(): Boolean {
                    ops.forEach { (k, v) -> if (v == null) map.remove(k) else map[k] = v }
                    return true
                }
                override fun apply() { commit() }
            }
            override fun registerOnSharedPreferenceChangeListener(listener: android.content.SharedPreferences.OnSharedPreferenceChangeListener?) {}
            override fun unregisterOnSharedPreferenceChangeListener(listener: android.content.SharedPreferences.OnSharedPreferenceChangeListener?) {}
        }
        return object : Application() {
            override fun getApplicationContext(): android.content.Context = this
            override fun getSharedPreferences(name: String?, mode: Int): android.content.SharedPreferences = prefs
        }
    }

    @Test
    fun testStartCall_refreshesExpiredSessionOn401_andRetriesTokenRequest() = runBlocking(Dispatchers.IO) {
        val joinCalls = CopyOnWriteArrayList<Triple<String, String, Int>>()
        val joinLatch = java.util.concurrent.CountDownLatch(1)
        val callsSeen = CopyOnWriteArrayList<String>()
        val stub = LocalHttpStub { method, path, _, headers ->
            callsSeen.add("$method $path auth=${headers["authorization"]}")
            when {
                method == "GET" && path == "/agora/token" && headers["authorization"] == "Bearer sgi_v3.expired.sig" ->
                    401 to """{"error":"SESSION_TOKEN_EXPIRED","message":"Session token expired."}"""
                method == "POST" && path == "/auth/session" -> {
                    assertEquals("shared-dev-app-key", headers["x-calling-app-key"])
                    200 to """{"sessionToken":"sgi_v3.fresh.sig","participantId":"dev_a","rtcUid":612345,"expiresAt":1899999999000}"""
                }
                method == "GET" && path == "/agora/token" && headers["authorization"] == "Bearer sgi_v3.fresh.sig" ->
                    200 to """{"token":"007_fresh_agora_tok","channelName":"gx_778899","uid":612345,"expiresAt":${System.currentTimeMillis() + 600_000},"tokenRequired":true}"""
                else -> 403 to """{"error":"UNEXPECTED_CALL"}"""
            }
        }
        try {
            val app = testAppWithPrefs(
                mapOf(
                    "voip_participant_id" to "dev_a",
                    "voip_session_token" to "sgi_v3.expired.sig",
                    "calling_app_key" to "shared-dev-app-key"
                )
            )
            val vm = VoipCallViewModel(
                application = app,
                agoraAppId = "0123456789abcdef0123456789abcdef",
                tokenServerUrl = "${stub.baseUrl}/agora/token",
                enableAiPipeline = false,
                onJoinRtcChannel = { ch, tok, uid ->
                    joinCalls.add(Triple(ch, tok, uid))
                    joinLatch.countDown()
                },
                customDispatcher = Dispatchers.IO
            )
            vm.startCall("gx_778899")
            assertTrue(
                "Timed out waiting for refreshed token join callback",
                joinLatch.await(5, java.util.concurrent.TimeUnit.SECONDS)
            )

            assertEquals(1, joinCalls.size)
            assertEquals("gx_778899", joinCalls[0].first)
            assertEquals("007_fresh_agora_tok", joinCalls[0].second)
            assertEquals(612345, joinCalls[0].third)
            assertTrue(callsSeen.any { it.startsWith("POST /auth/session") })
            assertNull(vm.uiState.value.diagnosticReason)
        } finally {
            stub.stop()
        }
    }

    @Test
    fun testStartCall_handles503MissingAgoraCertificate_andPreflightReportsStatus() = runBlocking(Dispatchers.IO) {
        val joinCalls = CopyOnWriteArrayList<Triple<String, String, Int>>()
        val stub = LocalHttpStub { method, path, _, _ ->
            when {
                method == "GET" && path == "/health" ->
                    200 to """{"status":"ok","agora":{"appIdConfigured":true,"certificateConfigured":false,"mode":"unconfigured_certificate"},"auth":{"signedSessionConfigured":true}}"""
                method == "POST" && path == "/auth/session" ->
                    200 to """{"sessionToken":"sgi_v3.tok.ok","rtcUid":555001}"""
                method == "GET" && path == "/agora/token" ->
                    503 to """{"error":"AGORA_CERTIFICATE_REQUIRED","message":"Agora APP_CERTIFICATE is required for authenticated token issuance."}"""
                else -> 404 to """{"error":"NOT_FOUND"}"""
            }
        }
        try {
            val app = testAppWithPrefs(
                mapOf(
                    "voip_participant_id" to "dev_b",
                    "calling_app_key" to "shared-dev-app-key"
                )
            )
            val health = VoipCallViewModel.checkCallingBackendHealth(app, backendUrlOverride = stub.baseUrl)
            assertTrue(health.reachable)
            assertTrue(health.serverAppIdConfigured)
            assertFalse(health.serverCertificateConfigured)
            assertTrue(health.sessionAuthenticated)

            val vm = VoipCallViewModel(
                application = app,
                agoraAppId = "0123456789abcdef0123456789abcdef",
                tokenServerUrl = "${stub.baseUrl}/agora/token",
                enableAiPipeline = false,
                onJoinRtcChannel = { ch, tok, uid -> joinCalls.add(Triple(ch, tok, uid)) },
                customDispatcher = Dispatchers.IO
            )
            vm.startCall("gx_112233")
            delay(500)

            assertTrue(joinCalls.isEmpty())
            assertEquals(CallConnectionState.FAILED, vm.uiState.value.callState)
            assertTrue(vm.uiState.value.diagnosticReason!!.contains("APP_CERTIFICATE"))
        } finally {
            stub.stop()
        }
    }
}
