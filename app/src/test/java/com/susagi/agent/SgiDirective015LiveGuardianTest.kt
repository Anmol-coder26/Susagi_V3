package com.susagi.agent

import android.content.Context
import android.content.SharedPreferences
import com.guardian.app.protect.advanced.ConsentStatus
import com.guardian.app.protect.advanced.DeliveryStatus
import com.guardian.app.protect.advanced.TrustedContactAlertSender
import com.guardian.app.protect.advanced.TrustedContactManager
import com.susagi.agent.contracts.AgentDecision
import com.susagi.agent.contracts.AgentDecisionType
import com.susagi.agent.contracts.AgentModelClient
import com.susagi.agent.contracts.AgentModelRequest
import com.susagi.agent.contracts.AgentModelResponse
import com.susagi.agent.contracts.InferenceStatus
import com.susagi.agent.contracts.ModelCapability
import com.susagi.agent.contracts.ModelChatTemplate
import com.susagi.agent.contracts.ModelOriginClassification
import com.susagi.agent.memory.VerifiedUserPreferences
import com.susagi.agent.orchestration.GuardianOperatingMode
import com.susagi.agent.orchestration.SgiGuardianRuntime
import com.susagi.call.DevRelayAudioClient
import com.susagi.safety.Risk
import com.susagi.stt.RawWebSocketSttTransport
import com.susagi.stt.SttTransportListener
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Directive 015 Operation Live Guardian unit verification:
 * 1. RawWebSocketSttTransport partial streaming (isFinal=false -> true) & Scenario D auto-reconnect
 * 2. SgiGuardianRuntime HOSTED_RESEARCH persistence across restorePersistedStateIfNeeded (fixes 49085265322 UNAVAILABLE)
 * 3. Multi-turn Scenario C transcript session accumulation via snapshotSessionSummary
 * 4. TrustedContactAlertSender consent sync + Sandbox dispatch + DELIVERED polling + fail-closed revocation
 */
class SgiDirective015LiveGuardianTest {

    private class InMemorySharedPreferences : SharedPreferences {
        private val data = linkedMapOf<String, Any?>()
        override fun getAll(): MutableMap<String, *> = HashMap(data)
        override fun getString(key: String?, defValue: String?): String? = (data[key] as? String) ?: defValue
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? = defValues
        override fun getInt(key: String?, defValue: Int): Int = (data[key] as? Int) ?: defValue
        override fun getLong(key: String?, defValue: Long): Long = (data[key] as? Long) ?: defValue
        override fun getFloat(key: String?, defValue: Float): Float = (data[key] as? Float) ?: defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = (data[key] as? Boolean) ?: defValue
        override fun contains(key: String?): Boolean = data.containsKey(key)
        override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
        override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
        override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
            private val pending = linkedMapOf<String, Any?>()
            private var clearAll = false
            override fun putString(k: String?, v: String?) = apply { if (k != null) pending[k] = v }
            override fun putStringSet(k: String?, v: MutableSet<String>?) = apply { if (k != null) pending[k] = v }
            override fun putInt(k: String?, v: Int) = apply { if (k != null) pending[k] = v }
            override fun putLong(k: String?, v: Long) = apply { if (k != null) pending[k] = v }
            override fun putFloat(k: String?, v: Float) = apply { if (k != null) pending[k] = v }
            override fun putBoolean(k: String?, v: Boolean) = apply { if (k != null) pending[k] = v }
            override fun remove(k: String?) = apply { if (k != null) pending[k] = null }
            override fun clear() = apply { clearAll = true }
            override fun commit(): Boolean {
                if (clearAll) data.clear()
                for ((k, v) in pending) {
                    if (v == null) data.remove(k) else data[k] = v
                }
                return true
            }
            override fun apply() { commit() }
        }
    }

    private class FakeContext(private val rootDir: File) : android.content.ContextWrapper(null) {
        private val prefs = mutableMapOf<String, InMemorySharedPreferences>()
        override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences =
            prefs.getOrPut(name ?: "default") { InMemorySharedPreferences() }
        override fun getApplicationContext(): Context = this
        override fun getFilesDir(): File = rootDir
        override fun getCacheDir(): File = rootDir
    }

    @After
    fun tearDown() = runBlocking {
        SgiGuardianRuntime.clearPersistedState(null)
        SgiGuardianRuntime.releaseResourcesAndAwait()
        SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()
    }

    private fun writeWsTextFrame(out: java.io.OutputStream, text: String) {
        val payload = text.toByteArray(StandardCharsets.UTF_8)
        out.write(0x81) // FIN + text opcode
        if (payload.size < 126) {
            out.write(payload.size)
        } else {
            out.write(126)
            out.write((payload.size shr 8) and 0xFF)
            out.write(payload.size and 0xFF)
        }
        out.write(payload)
        out.flush()
    }

    @Test
    fun testRawWebSocketSttTransport_streamsPartialsAndAutoReconnectsOnTransientDrop() {
        val server = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val connCount = AtomicInteger(0)
        val received = CopyOnWriteArrayList<Pair<String, Boolean>>()
        val finalLatch = CountDownLatch(1)

        val serverThread = Thread {
            try {
                while (!server.isClosed) {
                    val sock = server.accept()
                    val n = connCount.incrementAndGet()
                    Thread {
                        sock.use { s ->
                            val input = BufferedInputStream(s.getInputStream())
                            val headerBuf = StringBuilder()
                            var wsKey = ""
                            while (true) {
                                val line = readHttpLine(input) ?: break
                                headerBuf.append(line)
                                if (line.startsWith("Sec-WebSocket-Key:", ignoreCase = true)) {
                                    wsKey = line.substringAfter(":").trim()
                                }
                                if (line.isEmpty()) break
                            }
                            if (wsKey.isNotEmpty()) {
                                val acceptHash = MessageDigest.getInstance("SHA-1")
                                    .digest((wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray(StandardCharsets.US_ASCII))
                                val accept = Base64.getEncoder().encodeToString(acceptHash)
                                val out = s.getOutputStream()
                                val handshake = (
                                    "HTTP/1.1 101 Switching Protocols\r\n" +
                                        "Upgrade: websocket\r\n" +
                                        "Connection: Upgrade\r\n" +
                                        "Sec-WebSocket-Accept: $accept\r\n\r\n"
                                    ).toByteArray(StandardCharsets.US_ASCII)
                                out.write(handshake)
                                out.flush()

                                if (n == 1) {
                                    // First connection: send an unexpected EOF / abrupt socket drop to simulate transient STT outage
                                    writeWsTextFrame(out, """{"transcript":"Calling from bank","isFinal":false}""")
                                    Thread.sleep(150L)
                                    // Abrupt drop triggers OkHttp onFailure -> automatic reconnect
                                } else {
                                    writeWsTextFrame(out, """{"transcript":"Calling from bank security team","isFinal":false}""")
                                    Thread.sleep(60L)
                                    writeWsTextFrame(out, """{"transcript":"Calling from bank security team share OTP now","isFinal":true}""")
                                    Thread.sleep(400L)
                                }
                            }
                        }
                    }.start()
                }
            } catch (_: Throwable) {
            }
        }
        serverThread.isDaemon = true
        serverThread.start()

        val transport = RawWebSocketSttTransport(label = "d015-ws-test", maxReconnectAttempts = 3)
        try {
            transport.connect(
                url = "ws://127.0.0.1:${server.localPort}",
                authToken = "test-jwt",
                language = "en",
                listener = object : SttTransportListener {
                    override fun onOpen() {}
                    override fun onTranscript(text: String, isFinal: Boolean) {
                        received.add(text to isFinal)
                        if (isFinal) finalLatch.countDown()
                    }
                    override fun onError(throwable: Throwable) {}
                    override fun onClose(code: Int, reason: String) {}
                }
            )
            assertTrue("Expected final transcript after automatic STT reconnect", finalLatch.await(8, TimeUnit.SECONDS))
            assertTrue("Expected at least 2 socket connections via auto-reconnect", connCount.get() >= 2)
            assertTrue("Expected streaming partial events (isFinal=false)", received.any { !it.second })
            assertTrue("Expected final event (isFinal=true)", received.any { it.second && it.first.contains("share OTP") })
        } finally {
            transport.close()
            server.close()
        }
    }

    private fun readHttpLine(input: BufferedInputStream): String? {
        val baos = ByteArrayOutputStream()
        var prev = -1
        while (true) {
            val b = input.read()
            if (b == -1) return if (baos.size() == 0) null else baos.toString(StandardCharsets.US_ASCII)
            if (b == '\n'.code) {
                val raw = baos.toByteArray()
                val len = if (prev == '\r'.code && raw.isNotEmpty()) raw.size - 1 else raw.size
                return String(raw, 0, len, StandardCharsets.US_ASCII)
            }
            baos.write(b)
            prev = b
        }
    }

    @Test
    fun testSgiGuardianRuntime_preservesHostedResearchModeAcrossRestorePersistedState(): Unit = runBlocking {
        val tmpDir = kotlin.io.path.createTempDirectory("d015_rt_").toFile()
        val ctx = FakeContext(tmpDir)
        SgiGuardianRuntime.releaseResourcesAndAwait()
        SgiGuardianRuntime.clearPersistedState(ctx)

        SgiGuardianRuntime.configureApprovedRemoteReferenceModel(
            endpointUrl = "https://127.0.0.1:8443/v1/chat/completions",
            approvedHosts = setOf("127.0.0.1"),
            apiKey = "test-key",
            allowInsecureLocalhostForTesting = false
        )
        assertEquals(GuardianOperatingMode.HOSTED_RESEARCH, SgiGuardianRuntime.operatingMode.value)

        // Previously in commit 63925b3, restorePersistedStateIfNeeded reset _operatingMode back to NATIVE_ON_DEVICE
        SgiGuardianRuntime.restorePersistedStateIfNeeded(ctx)
        assertEquals(
            "HOSTED_RESEARCH must remain active when MainActivity calls restorePersistedStateIfNeeded",
            GuardianOperatingMode.HOSTED_RESEARCH,
            SgiGuardianRuntime.operatingMode.value
        )
        tmpDir.deleteRecursively()
    }

    @Test
    fun testSgiGuardianRuntime_accumulatesMultiTurnSessionContextForScenarioC(): Unit = runBlocking {
        val tmpDir = kotlin.io.path.createTempDirectory("d015_ctx_").toFile()
        val ctx = FakeContext(tmpDir)
        SgiGuardianRuntime.releaseResourcesAndAwait()
        SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()

        val observedContexts = CopyOnWriteArrayList<List<String>>()
        val cap = ModelCapability(
            modelId = "Qwen/Qwen2.5-1.5B-Instruct",
            revision = "d015-test",
            chatTemplate = ModelChatTemplate.QWEN2_CHATML,
            supportsNativeToolCalling = true,
            supportsStructuredJson = true,
            maxContextTokens = 4096,
            runtimeBackend = "Hosted Reference Test",
            originClassification = ModelOriginClassification.REMOTE_REFERENCE
        )
        val multiTurnModel = object : AgentModelClient {
            override val capability: ModelCapability = cap
            override fun currentStatus(): InferenceStatus = InferenceStatus.READY
            override suspend fun decideNextStep(request: AgentModelRequest): AgentModelResponse {
                observedContexts.add(request.conversationContext.toList())
                val combined = (request.conversationContext + request.sanitizedObservation).joinToString(" ").lowercase()
                val isHigh = combined.contains("kyc") && combined.contains("anydesk") && combined.contains("otp")
                val decision = if (request.previousToolResults.none { it.toolId == "inspect_conversation_context" }) {
                    AgentDecision(
                        decisionType = AgentDecisionType.CALL_TOOL,
                        toolCall = com.susagi.agent.contracts.ToolCall(
                            callId = "call-ctx-${request.iteration}",
                            toolId = "inspect_conversation_context",
                            arguments = mapOf("context" to (request.conversationContext + request.sanitizedObservation).joinToString(" | ")),
                            purpose = "Evaluate multi-turn progression"
                        )
                    )
                } else {
                    AgentDecision(
                        decisionType = AgentDecisionType.FINAL_ASSESSMENT,
                        threatCategories = if (isHigh) listOf("remote_access_kyc_scam") else listOf("benign_check"),
                        requestedActions = if (isHigh) listOf("share_otp", "install_remote_app") else emptyList(),
                        evidenceIds = request.registeredEvidence.map { it.evidenceId }.take(4),
                        proposedProtectiveAction = if (isHigh) "PAUSE_CALL" else null,
                        userExplanation = if (isHigh) "Multi-turn escalation: KYC + AnyDesk + OTP detected." else "Early benign greeting."
                    )
                }
                return AgentModelResponse(
                    status = InferenceStatus.READY,
                    decision = decision,
                    capability = cap,
                    latencyMs = 15L,
                    generatedTokenCount = 42
                )
            }
        }

        SgiGuardianRuntime.memorySystem.updateVerifiedPreferences(
            VerifiedUserPreferences(
                realTimeCallProtectionEnabled = true,
                explicitRemoteAiConsent = true,
                remoteAiActiveDisclaimerAccepted = true
            )
        )
        SgiGuardianRuntime.replaceModelClient(multiTurnModel)
        val sessionId = "d015-scen-c-session"
        SgiGuardianRuntime.registerCallSession(sessionId, participantConsentGranted = true)

        val t1 = SgiGuardianRuntime.submitTranscriptEvent(ctx, sessionId, "remote", "Hello sir, calling from bank KYC verification desk.")
        assertNotNull(t1)
        val tr1 = SgiGuardianRuntime.scheduler.awaitObservation(t1!!.observationId, timeoutMs = 10_000L)
        assertNotNull(tr1)

        val t2 = SgiGuardianRuntime.submitTranscriptEvent(ctx, sessionId, "remote", "Please install AnyDesk to update your account.")
        assertNotNull(t2)
        val tr2 = SgiGuardianRuntime.scheduler.awaitObservation(t2!!.observationId, timeoutMs = 10_000L)
        assertNotNull(tr2)

        val t3 = SgiGuardianRuntime.submitTranscriptEvent(ctx, sessionId, "remote", "Now read the 6 digit OTP from SMS.")
        assertNotNull(t3)
        val tr3 = SgiGuardianRuntime.scheduler.awaitObservation(t3!!.observationId, timeoutMs = 10_000L)
        assertNotNull(tr3)

        assertTrue("Turn 3 model request must include accumulated earlier turns in conversationContext", observedContexts.isNotEmpty())
        val turn3Ctx = observedContexts.last().joinToString(" ").lowercase()
        assertTrue("Expected KYC from turn 1 in conversationContext: $turn3Ctx", turn3Ctx.contains("kyc"))
        assertTrue("Expected AnyDesk from turn 2 in conversationContext: $turn3Ctx", turn3Ctx.contains("anydesk"))
        assertEquals(Risk.HIGH, tr3!!.canonicalAssessment.riskBand)
        tmpDir.deleteRecursively()
    }

    @Test
    fun testTrustedContactAlertSender_syncsConsent_dispatchesSandbox_andPollsDelivered(): Unit = runBlocking {
        val tmpDir = kotlin.io.path.createTempDirectory("d015_alert_").toFile()
        val ctx = FakeContext(tmpDir)
        TrustedContactAlertSender.clearLedgerForTests(ctx)

        var consentSynced = false
        var polledStatusCalls = 0
        val httpServer = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val serverThread = Thread {
            try {
                while (!httpServer.isClosed) {
                    val sock = httpServer.accept()
                    Thread {
                        sock.use { s ->
                            val input = BufferedInputStream(s.getInputStream())
                            val requestLine = readHttpLine(input) ?: return@use
                            var contentLength = 0
                            while (true) {
                                val h = readHttpLine(input) ?: break
                                if (h.startsWith("Content-Length:", ignoreCase = true)) {
                                    contentLength = h.substringAfter(":").trim().toIntOrNull() ?: 0
                                }
                                if (h.isEmpty()) break
                            }
                            if (contentLength > 0) {
                                val buf = ByteArray(contentLength)
                                var readTotal = 0
                                while (readTotal < contentLength) {
                                    val r = input.read(buf, readTotal, contentLength - readTotal)
                                    if (r <= 0) break
                                    readTotal += r
                                }
                            }
                            val path = requestLine.split(" ").getOrNull(1).orEmpty()
                            val (statusLine, body) = when {
                                path.contains("/alerts/trusted-contact/consent") -> {
                                    consentSynced = true
                                    "200 OK" to """{"success":true}"""
                                }
                                path.endsWith("/status") -> {
                                    polledStatusCalls++
                                    "200 OK" to """{"status":"DELIVERED","provider":"sandbox-controlled-recipient","providerMessageId":"SBX_101","reason":"DELIVERED"}"""
                                }
                                !consentSynced -> {
                                    "403 Forbidden" to """{"error":"RECIPIENT_NOT_VERIFIED"}"""
                                }
                                else -> {
                                    "202 Accepted" to """{"success":true,"status":"PROVIDER_ACCEPTED","provider":"sandbox-controlled-recipient","providerMessageId":"SBX_101","isSimulatedDelivery":true}"""
                                }
                            }
                            val bytes = body.toByteArray(StandardCharsets.UTF_8)
                            val out = s.getOutputStream()
                            val respHeaders = (
                                "HTTP/1.1 $statusLine\r\n" +
                                    "Content-Type: application/json\r\n" +
                                    "Content-Length: ${bytes.size}\r\n" +
                                    "Connection: close\r\n\r\n"
                                ).toByteArray(StandardCharsets.US_ASCII)
                            out.write(respHeaders)
                            out.write(bytes)
                            out.flush()
                        }
                    }.start()
                }
            } catch (_: Throwable) {
            }
        }
        serverThread.isDaemon = true
        serverThread.start()

        try {
            val baseUrl = "http://127.0.0.1:${httpServer.localPort}"
            val contact = TrustedContactManager.TrustedContact(
                name = "Riya Sister",
                phone = "+919876543210",
                enabled = true,
                ownerOptIn = true,
                consentStatus = ConsentStatus.VERIFIED
            )
            TrustedContactManager.save(ctx, contact)

            // Sync happens automatically on dispatch if 403 or explicitly via syncConsentToBackend
            val synced = TrustedContactAlertSender.syncConsentToBackend(contact, baseUrl, bearerToken = "jwt-test")
            assertTrue(synced)
            assertTrue(consentSynced)

            val dispatched = TrustedContactAlertSender.sendAlertDetailed(
                context = ctx,
                callerNumber = "+919900112233",
                riskScore = 92,
                topSignals = listOf("Caller demanded OTP 491202"),
                backendUrl = baseUrl,
                incidentId = "inc-d015-1",
                bearerToken = "jwt-test"
            )
            assertEquals(DeliveryStatus.PROVIDER_ACCEPTED, dispatched.status)
            assertTrue(dispatched.isSimulated)
            assertEquals("SBX_101", dispatched.providerMessageId)

            val delivered = TrustedContactAlertSender.fetchDeliveryStatus(
                backendUrl = baseUrl,
                idempotencyKey = dispatched.idempotencyKey,
                bearerToken = "jwt-test"
            )
            assertNotNull(delivered)
            assertEquals(DeliveryStatus.DELIVERED, delivered!!.status)
            assertTrue(delivered.isSimulated)
            assertEquals(1, polledStatusCalls)

            // Revoked consent still fails closed locally before hitting network
            TrustedContactManager.save(ctx, contact.copy(consentStatus = ConsentStatus.REVOKED))
            val blocked = TrustedContactAlertSender.sendAlertDetailed(
                context = ctx,
                callerNumber = "+919900112233",
                riskScore = 95,
                topSignals = listOf("Remote screen share"),
                backendUrl = baseUrl,
                incidentId = "inc-d015-2",
                bearerToken = "jwt-test"
            )
            assertEquals(DeliveryStatus.FAILED, blocked.status)
            assertEquals("RECIPIENT_REVOKED", blocked.reason)
            assertFalse(blocked.acceptedByTransport)
        } finally {
            httpServer.close()
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun devRelayAudioClientConnectsOverWebSocketAndTransfersBinaryPcm() {
        val server = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val openLatch = CountDownLatch(1)
        val binaryLatch = CountDownLatch(1)
        var capturedPath = ""
        var capturedAuth = ""
        var receivedBinaryLen = 0
        val acceptThread = Thread {
            try {
                val sock = server.accept()
                sock.use { s ->
                    val inp = BufferedInputStream(s.getInputStream())
                    var wsKey = ""
                    val reqLine = readHttpLine(inp).orEmpty()
                    capturedPath = reqLine
                    while (true) {
                        val hdr = readHttpLine(inp) ?: break
                        if (hdr.isEmpty()) break
                        if (hdr.startsWith("Sec-WebSocket-Key:", ignoreCase = true)) {
                            wsKey = hdr.substringAfter(":").trim()
                        } else if (hdr.startsWith("Authorization:", ignoreCase = true)) {
                            capturedAuth = hdr.substringAfter(":").trim()
                        }
                    }
                    val acc = Base64.getEncoder().encodeToString(
                        MessageDigest.getInstance("SHA-1")
                            .digest((wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray(StandardCharsets.US_ASCII))
                    )
                    val out = s.getOutputStream()
                    out.write(
                        ("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: $acc\r\n\r\n")
                            .toByteArray(StandardCharsets.US_ASCII)
                    )
                    out.flush()
                    // Read one masked client binary WS frame
                    val b0 = inp.read()
                    val b1 = inp.read()
                    if (b0 != -1 && b1 != -1) {
                        var plen = b1 and 0x7F
                        if (plen == 126) {
                            plen = ((inp.read() and 0xFF) shl 8) or (inp.read() and 0xFF)
                        }
                        if ((b1 and 0x80) != 0) {
                            repeat(4) { inp.read() }
                        }
                        val buf = ByteArray(plen)
                        var got = 0
                        while (got < plen) {
                            val r = inp.read(buf, got, plen - got)
                            if (r <= 0) break
                            got += r
                        }
                        if ((b0 and 0x0F) == 0x2) {
                            receivedBinaryLen = got
                            binaryLatch.countDown()
                        }
                    }
                }
            } catch (_: Throwable) {
            }
        }
        acceptThread.isDaemon = true
        acceptThread.start()

        val errs = CopyOnWriteArrayList<String>()
        val client = DevRelayAudioClient(
            backendBaseUrl = "http://127.0.0.1:${server.localPort}",
            bearerToken = "sgi_v3.test_jwt",
            onRemotePcmBytes = {},
            onControlEvent = {},
            onClosedOrFailed = { errs.add(it) }
        )
        try {
            client.connectWebSocket("d015_ws_unit")
            val deadline = System.currentTimeMillis() + 5_000L
            while (System.currentTimeMillis() < deadline && !client.isConnected && errs.isEmpty()) {
                Thread.sleep(25L)
            }
            assertTrue("Expected DevRelayAudioClient isConnected (errs=$errs)", client.isConnected)
            openLatch.countDown()
            assertTrue("sendLocalPcmBytes must succeed once WS is open", client.sendLocalPcmBytes(ByteArray(320) { 0x2A }))
            assertTrue("Server must receive binary WS PCM frame", binaryLatch.await(5, TimeUnit.SECONDS))
            assertEquals(320, receivedBinaryLen)
            assertTrue(capturedPath.contains("/ws/dev-call-audio?channel=d015_ws_unit"))
            assertEquals("Bearer sgi_v3.test_jwt", capturedAuth)
        } finally {
            client.close()
            server.close()
        }
    }
}
