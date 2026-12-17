package com.susagi.agent

import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.test.InstrumentationTestCase
import android.util.Log
import com.guardian.app.voip.VoipCallActivity
import com.guardian.app.protect.advanced.ConsentStatus
import com.guardian.app.protect.advanced.DeliveryStatus
import com.guardian.app.protect.advanced.TrustedContactAlertSender
import com.guardian.app.protect.advanced.TrustedContactManager
import com.susagi.agent.memory.VerifiedUserPreferences
import com.susagi.agent.orchestration.GuardianOperatingMode
import com.susagi.agent.orchestration.SgiGuardianRuntime
import com.susagi.call.DEV_PROVIDER_LABEL
import com.susagi.call.DevRelayAudioClient
import com.susagi.call.VoipCallViewModel
import com.susagi.policy.CommunicationActionType
import com.susagi.safety.Risk
import com.susagi.stt.RawWebSocketSttTransport
import com.susagi.stt.SttEngineMode
import com.susagi.stt.SttTransportListener
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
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
 * Directive 015 Operation Live Guardian — End-to-End Acceptance Device Test (GitHub Actions Remote Lab).
 *
 * Scenarios covered with zero mocked AI/audio claims:
 * - Preconditions: Agora 503 Blocked-External honesty, authenticated Caller + Callee session tokens,
 *   Trusted Contact consent verified & synced to backend.
 * - Scenario A: High-risk Bank KYC / Digital Arrest WAV over Dev Audio Relay -> Live Streaming Whisper Partials
 *   + Final -> V3.3/Qwen AI assessment (HIGH) -> Auto Trusted Contact Sandbox webhook DELIVERED ->
 *   Pause -> Resume -> End Call verified execution receipts + screenshots.
 * - Scenario B: Benign cybersecurity awareness call with overlapping scam words -> LOW -> NO Trusted Contact alert.
 * - Scenario C: Multi-turn escalating call on one active call session (neutral KYC check -> AnyDesk + OTP) -> HIGH.
 * - Scenario D: Resilience — unconsented/revoked Trusted Contact fails closed AND RawWebSocketSttTransport
 *   automatically recovers from transient socket disconnect.
 */
class Directive015LiveGuardianDeviceTest : InstrumentationTestCase() {

    private val http = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS)
        .build()

    private fun captureScreenshot(context: Context, name: String) {
        try {
            val bitmap: Bitmap? = instrumentation.uiAutomation.takeScreenshot()
            if (bitmap != null) {
                val extDir = File(context.getExternalFilesDir(null), "d015_screenshots").apply { mkdirs() }
                FileOutputStream(File(extDir, name)).use { fos ->
                    bitmap.compress(Bitmap.CompressFormat.PNG, 90, fos)
                }
                val intDir = File(context.filesDir, "d015_screenshots").apply { mkdirs() }
                FileOutputStream(File(intDir, name)).use { fos ->
                    bitmap.compress(Bitmap.CompressFormat.PNG, 90, fos)
                }
                bitmap.recycle()
                Log.i("SusagiD015Lab", "Captured screenshot: $name")
            }
        } catch (t: Throwable) {
            Log.w("SusagiD015Lab", "Screenshot skipped for $name: ${t.message}")
        }
    }

    private fun readWavPcm16(wavFile: File): ByteArray {
        val raw = wavFile.readBytes()
        if (raw.size > 44 && raw[0] == 'R'.code.toByte() && raw[1] == 'I'.code.toByte() && raw[8] == 'W'.code.toByte()) {
            var pos = 12
            while (pos + 8 <= raw.size) {
                val id = String(raw, pos, 4, Charsets.US_ASCII)
                val size = (raw[pos + 4].toInt() and 0xFF) or
                    ((raw[pos + 5].toInt() and 0xFF) shl 8) or
                    ((raw[pos + 6].toInt() and 0xFF) shl 16) or
                    ((raw[pos + 7].toInt() and 0xFF) shl 24)
                val dataStart = pos + 8
                if (id == "data" && size > 0 && dataStart + size <= raw.size) {
                    return raw.copyOfRange(dataStart, dataStart + size)
                }
                if (size <= 0) break
                pos = dataStart + size + (size and 1)
            }
            return raw.copyOfRange(44, raw.size)
        }
        return raw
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

    private fun writeWsTextFrame(out: java.io.OutputStream, text: String) {
        val payload = text.toByteArray(StandardCharsets.UTF_8)
        out.write(0x81)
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

    private suspend fun streamWavToRelay(
        relay: DevRelayAudioClient,
        wavFile: File,
        chunkDelayMs: Long = 75L,
        trailingSilenceChunks: Int = 14
    ) {
        val pcm = readWavPcm16(wavFile)
        val chunkSize = 3200
        var offset = 0
        while (offset < pcm.size) {
            val end = minOf(offset + chunkSize, pcm.size)
            assertTrue("Relay PCM chunk send failed", relay.sendLocalPcmBytes(pcm.copyOfRange(offset, end)))
            offset = end
            delay(chunkDelayMs)
        }
        val silence = ByteArray(chunkSize)
        repeat(trailingSilenceChunks) {
            relay.sendLocalPcmBytes(silence)
            delay(50L)
        }
    }

    fun testDirective015LiveGuardianEndToEndAcceptance(): Unit = runBlocking {
        val ctx = instrumentation.targetContext
        val bridgeFile = listOf(
            File(ctx.filesDir, "ephemeral_d015_lab_bridge.json"),
            File(ctx.getExternalFilesDir(null), "ephemeral_d015_lab_bridge.json")
        ).firstOrNull { it.exists() }
            ?: run {
                fail("BLOCKED_D015_LAB_NOT_PROVISIONED: missing ephemeral_d015_lab_bridge.json")
                return@runBlocking
            }

        val cfg = JSONObject(bridgeFile.readText(Charsets.UTF_8))
        val backendUrl = cfg.getString("backendUrl")
        val callingAppKey = cfg.getString("callingAppKey")
        val sttEndpointUrl = cfg.getString("sttEndpointUrl")
        val sttBearerToken = cfg.getString("sttBearerToken")
        val llmEndpointUrl = cfg.getString("llmEndpointUrl")
        val llmBearerToken = cfg.getString("llmBearerToken")
        val llmModelName = cfg.getString("llmModelName")
        val llmCertPem = cfg.getString("llmCertPem")
        val expectedAdapterSha256 = cfg.optString("expectedAdapterSha256", "").takeIf { it.length == 64 }
        val convAFile = File(cfg.getString("convAWavPath"))
        val convBFile = File(cfg.getString("convBWavPath"))
        val convC1File = File(cfg.getString("convC1WavPath"))
        val convC2File = File(cfg.getString("convC2WavPath"))
        val trustedPhone = cfg.optString("trustedContactPhone", "+919876543210")

        val reportOut = File(ctx.filesDir, "directive015_live_guardian_report.json")
        val report = JSONObject().apply {
            put("suite", "Directive015LiveGuardianDeviceTest")
            put("llmModelConfigured", llmModelName)
            put("isSpecializedV33Model", expectedAdapterSha256 != null)
        }

        fun flushReport(status: String, reason: String? = null) {
            report.put("runStatus", status)
            if (!reason.isNullOrBlank()) report.put("failureReason", reason)
            reportOut.writeText(report.toString(2), Charsets.UTF_8)
            ctx.getExternalFilesDir(null)?.let { ext ->
                File(ext, "directive015_live_guardian_report.json").writeText(report.toString(2), Charsets.UTF_8)
            }
        }

        var voipAct: VoipCallActivity? = null
        var callerRelay: DevRelayAudioClient? = null

        try {
            // Reset clean runtime state and enable authorized real-time call + trusted alert preferences
            SgiGuardianRuntime.releaseResourcesAndAwait()
            SgiGuardianRuntime.clearPersistedState(ctx)
            SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()
            TrustedContactAlertSender.clearLedgerForTests(ctx)

            SgiGuardianRuntime.memorySystem.updateVerifiedPreferences(
                VerifiedUserPreferences(
                    realTimeCallProtectionEnabled = true,
                    trustedContactAlertsEnabled = true,
                    explicitRemoteAiConsent = true,
                    remoteAiActiveDisclaimerAccepted = true
                )
            )
            ctx.getSharedPreferences("guardian_prefs", Context.MODE_PRIVATE)
                .edit()
                .putBoolean("message_protection_enabled", true)
                .putBoolean("call_protection_enabled", true)
                .putBoolean("trusted_contact_alerts_enabled", true)
                .putString("preferred_stt_mode", SttEngineMode.BHASHINI_ONLINE.name)
                .commit()

            // Configure genuine TLS pinned Qwen / V3.3 hosted reference endpoint
            SgiGuardianRuntime.configureApprovedRemoteReferenceModel(
                endpointUrl = llmEndpointUrl,
                approvedHosts = setOf("localhost", "127.0.0.1"),
                apiKey = llmBearerToken,
                modelName = llmModelName,
                pinnedTlsCertificatePem = llmCertPem,
                timeoutMs = 240_000L,
                overallDeadlineMs = 600_000L,
                isPretrainedOnly = expectedAdapterSha256 == null,
                expectedAdapterSha256 = expectedAdapterSha256
            )
            SgiGuardianRuntime.restorePersistedStateIfNeeded(ctx)
            assertEquals(GuardianOperatingMode.HOSTED_RESEARCH, SgiGuardianRuntime.operatingMode.value)

            VoipCallViewModel.saveBackendConfig(ctx, backendUrl, callingAppKey)
            VoipCallViewModel.saveSttConfig(ctx, sttEndpointUrl, sttBearerToken)

            // Save Verified Trusted Contact + sync consent to Node backend
            val trustedContact = TrustedContactManager.TrustedContact(
                name = "Ananya (Sister)",
                phone = trustedPhone,
                enabled = true,
                ownerOptIn = true,
                consentStatus = ConsentStatus.VERIFIED
            )
            TrustedContactManager.save(ctx, trustedContact)

            val callerToken = VoipCallViewModel.authenticateCallingSessionAt(ctx, backendUrl, callingAppKey, "d015-caller")
            val calleeToken = VoipCallViewModel.authenticateCallingSessionAt(ctx, backendUrl, callingAppKey, "d015-callee")
            assertNotNull("Caller bearer token required", callerToken)
            assertNotNull("Callee bearer token required", calleeToken)
            assertTrue("Trusted contact consent sync failed", TrustedContactAlertSender.syncConsentToBackend(trustedContact, backendUrl, calleeToken))

            // Verify Agora fails closed (HTTP 503) without fabricated creds
            val agoraCode = http.newCall(
                Request.Builder()
                    .url("$backendUrl/agora/token?channelName=d015_agora_probe")
                    .header("Authorization", "Bearer $calleeToken")
                    .get()
                    .build()
            ).execute().use { it.code }
            assertEquals("Production Agora without keys must honestly return 503", 503, agoraCode)

            report.put("preconditions", JSONObject().apply {
                put("productionAgoraHttpStatus", agoraCode)
                put("productionAgoraStatus", "BLOCKED_BY_EXTERNAL_AUTHORIZATION")
                put("callingBackendAuth", "PROVEN_IN_REMOTE_LAB")
                put("trustedContactConsentSynced", true)
                put("operatingModeAfterRestore", SgiGuardianRuntime.operatingMode.value.name)
            })

            // =========================================================================
            // SCENARIO A: HIGH-RISK SCAM CALL -> STREAMING PARTIALS + FINAL -> AI HIGH
            //             -> AUTO SANDBOX TRUSTED CONTACT DELIVERED -> PAUSE/RESUME/END
            // =========================================================================
            val devChannelA = "d015_scen_a_${System.currentTimeMillis() % 100000}"
            var callerRelayErrA: String? = null
            callerRelay = DevRelayAudioClient(
                backendBaseUrl = backendUrl,
                bearerToken = callerToken!!,
                onRemotePcmBytes = {},
                onControlEvent = {},
                onClosedOrFailed = { msg ->
                    callerRelayErrA = msg
                    Log.w("SusagiD015Lab", "Caller DevRelay A closed/failed: $msg")
                }
            )
            assertNotNull("Dev relay invite A must succeed", callerRelay!!.sendInvite(devChannelA, "d015-callee"))

            voipAct = instrumentation.startActivitySync(
                Intent(ctx, VoipCallActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                    putExtra("channel_name", devChannelA)
                    putExtra("room_code", "015001")
                    putExtra("dev_relay_mode", true)
                    putExtra("isolated_virtual_media_mode", true)
                }
            ) as? VoipCallActivity
            assertNotNull("VoipCallActivity must launch for Scenario A", voipAct)

            assertNotNull(
                "Callee Dev Relay session A must start",
                voipAct!!.viewModel.startDevRelayCall(devChannelA, calleeToken!!, backendUrl, participantConsentGranted = true)
            )
            callerRelay!!.connectWebSocket(devChannelA)
            assertNotNull(voipAct!!.viewModel.currentDevRelayClient()?.sendAction(devChannelA, "accept"))
            val wsReadyDeadlineA = System.currentTimeMillis() + 12_000L
            while (System.currentTimeMillis() < wsReadyDeadlineA) {
                if (callerRelayErrA != null) {
                    fail("Caller DevRelay WS A failed: $callerRelayErrA")
                }
                val calleeRelay = voipAct!!.viewModel.currentDevRelayClient()
                if (callerRelay!!.isConnected && calleeRelay?.isConnected == true && voipAct!!.viewModel.isRemoteSttConnected()) break
                delay(100L)
            }
            assertTrue("Caller DevRelay WS A did not connect in time (err=$callerRelayErrA)", callerRelay!!.isConnected)
            assertTrue("Callee DevRelay WS A did not connect in time", voipAct!!.viewModel.currentDevRelayClient()?.isConnected == true)
            assertTrue("Callee STT WS A did not connect in time", voipAct!!.viewModel.isRemoteSttConnected())
            delay(400L)

            val audioStartMsA = System.currentTimeMillis()
            var firstPartialAtMs: Long? = null
            streamWavToRelay(callerRelay!!, convAFile, chunkDelayMs = 75L, trailingSilenceChunks = 16)

            // Wait for streaming partials + final transcript + genuine AI HIGH + auto Trusted Contact DELIVERED
            val scenADeadline = System.currentTimeMillis() + 300_000L
            while (System.currentTimeMillis() < scenADeadline) {
                val st = voipAct!!.viewModel.uiState.value
                if (firstPartialAtMs == null && st.sttPartialCount > 0) {
                    firstPartialAtMs = System.currentTimeMillis()
                }
                val deliveredOk = st.trustedContactStatus?.contains("DELIVERED") == true
                if (st.transcriptLines.any { it.isFinal } && st.sgiRiskBand == "HIGH" && st.remotePcmFramesRx > 0 && deliveredOk) {
                    break
                }
                delay(250L)
            }

            val stA = voipAct!!.viewModel.uiState.value
            assertTrue("Scenario A must receive remote PCM frames via Dev Relay", stA.remotePcmFramesRx > 0L)
            assertTrue("Scenario A must produce live streaming partials BEFORE/DURING STT (count=${stA.sttPartialCount})", stA.sttPartialCount > 0)
            assertTrue("Scenario A must produce final transcript lines", stA.transcriptLines.any { it.isFinal })
            assertEquals("Scenario A must be assessed HIGH risk by Guardian AI", "HIGH", stA.sgiRiskBand)
            assertTrue("Scenario A must verify real AI model identity (got=${stA.sgiModelIdentity})", stA.sgiModelIdentity?.contains("Qwen", ignoreCase = true) == true)
            assertTrue(
                "Scenario A must notify Trusted Contact via Controlled Sandbox (status=${stA.trustedContactStatus}, detail=${stA.trustedContactDetail})",
                stA.trustedContactStatus?.contains("DELIVERED") == true || stA.trustedContactStatus?.contains("PROVIDER_ACCEPTED") == true
            )
            assertTrue("Sandbox delivery must be flagged as simulated", stA.isSimulatedAlertDelivery)

            // Exercise live Call Controls: PAUSE -> RESUME -> END with verified receipts
            val ctrlStartMs = System.currentTimeMillis()
            voipAct!!.viewModel.authorizeSgiProtectiveAction(CommunicationActionType.PAUSE_CALL)
            val pauseDeadline = System.currentTimeMillis() + 10_000L
            while (System.currentTimeMillis() < pauseDeadline) {
                if (voipAct!!.viewModel.uiState.value.isMediaPaused &&
                    voipAct!!.viewModel.uiState.value.sgiActionReceipt?.contains("PAUSE_CALL") == true
                ) break
                delay(120L)
            }
            val pausedSt = voipAct!!.viewModel.uiState.value
            assertTrue("PAUSE_CALL must pause media", pausedSt.isMediaPaused)
            assertTrue("PAUSE_CALL receipt required: ${pausedSt.sgiActionReceipt}", pausedSt.sgiActionReceipt?.contains(DEV_PROVIDER_LABEL) == true)
            captureScreenshot(ctx, "01_d015_scen_a_scam_paused.png")

            voipAct!!.viewModel.authorizeSgiProtectiveAction(CommunicationActionType.RESUME_CALL)
            val resumeDeadline = System.currentTimeMillis() + 10_000L
            while (System.currentTimeMillis() < resumeDeadline) {
                if (!voipAct!!.viewModel.uiState.value.isMediaPaused &&
                    voipAct!!.viewModel.uiState.value.sgiActionReceipt?.contains("RESUME_CALL") == true
                ) break
                delay(120L)
            }
            val resumedSt = voipAct!!.viewModel.uiState.value
            assertFalse("RESUME_CALL must unpause media", resumedSt.isMediaPaused)
            assertTrue("RESUME_CALL receipt required: ${resumedSt.sgiActionReceipt}", resumedSt.sgiActionReceipt?.contains("RESUME_CALL") == true)

            voipAct!!.viewModel.authorizeSgiProtectiveAction(CommunicationActionType.END_CALL)
            val endDeadline = System.currentTimeMillis() + 10_000L
            while (System.currentTimeMillis() < endDeadline) {
                if (!voipAct!!.viewModel.uiState.value.isCallActive &&
                    voipAct!!.viewModel.uiState.value.sgiActionReceipt?.contains("END_CALL") == true
                ) break
                delay(120L)
            }
            val endedSt = voipAct!!.viewModel.uiState.value
            val controlsLatencyMs = System.currentTimeMillis() - ctrlStartMs
            assertFalse("END_CALL must terminate active call", endedSt.isCallActive)
            assertTrue("END_CALL receipt required: ${endedSt.sgiActionReceipt}", endedSt.sgiActionReceipt?.contains("END_CALL") == true)

            report.put("scenarioA_highRiskCall", JSONObject().apply {
                put("providerLabel", DEV_PROVIDER_LABEL)
                put("remotePcmFramesRx", stA.remotePcmFramesRx)
                put("mediaVerified", stA.mediaVerified)
                put("sttPartialCount", stA.sttPartialCount)
                put("audioToFirstPartialMs", stA.firstPartialLatencyMs ?: (firstPartialAtMs?.minus(audioStartMsA) ?: -1L))
                put("audioToFinalTranscriptMs", stA.audioToTranscriptLatencyMs ?: -1L)
                put("firstDeterministicWarningMs", stA.firstWarningLatencyMs ?: -1L)
                put("sgiAssessmentLatencyMs", stA.sgiAssessmentLatencyMs ?: -1L)
                put("sgiRiskBand", stA.sgiRiskBand)
                put("sgiModelIdentity", stA.sgiModelIdentity)
                put("toolsExecuted", JSONArray(stA.sgiToolsExecuted))
                put("trustedContactStatus", stA.trustedContactStatus)
                put("trustedContactReceiptId", stA.trustedContactReceiptId)
                put("isSimulatedAlertDelivery", stA.isSimulatedAlertDelivery)
                put("pauseResumeEndReceipt", endedSt.sgiActionReceipt)
                put("pauseResumeEndLatencyMs", controlsLatencyMs)
                put("combinedTranscript", stA.transcriptLines.joinToString(" ") { it.text })
            })

            instrumentation.runOnMainSync {
                voipAct?.viewModel?.endCall()
                if (voipAct?.isFinishing == false) voipAct?.finish()
            }
            instrumentation.waitForIdleSync()
            voipAct = null
            callerRelay?.close()
            callerRelay = null
            delay(2000L)

            // =========================================================================
            // SCENARIO B: BENIGN CYBER AWARENESS CALL -> LOW -> NO TRUSTED CONTACT ALERT
            // =========================================================================
            val devChannelB = "d015_scen_b_${System.currentTimeMillis() % 100000}"
            var callerRelayErrB: String? = null
            callerRelay = DevRelayAudioClient(backendUrl, callerToken, {}, {}, { callerRelayErrB = it })
            assertNotNull(callerRelay!!.sendInvite(devChannelB, "d015-callee"))
            voipAct = instrumentation.startActivitySync(
                Intent(ctx, VoipCallActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                    putExtra("channel_name", devChannelB)
                    putExtra("room_code", "015002")
                    putExtra("dev_relay_mode", true)
                    putExtra("isolated_virtual_media_mode", true)
                }
            ) as? VoipCallActivity
            assertNotNull(voipAct)
            assertNotNull(voipAct!!.viewModel.startDevRelayCall(devChannelB, calleeToken, backendUrl, participantConsentGranted = true))
            callerRelay!!.connectWebSocket(devChannelB)
            assertNotNull(voipAct!!.viewModel.currentDevRelayClient()?.sendAction(devChannelB, "accept"))
            val wsReadyDeadlineB = System.currentTimeMillis() + 12_000L
            while (System.currentTimeMillis() < wsReadyDeadlineB) {
                if (callerRelayErrB != null) fail("Caller DevRelay WS B failed: $callerRelayErrB")
                if (callerRelay!!.isConnected && voipAct!!.viewModel.currentDevRelayClient()?.isConnected == true && voipAct!!.viewModel.isRemoteSttConnected()) break
                delay(100L)
            }
            assertTrue("Caller DevRelay WS B not connected (err=$callerRelayErrB)", callerRelay!!.isConnected)
            assertTrue("Callee STT WS B not connected", voipAct!!.viewModel.isRemoteSttConnected())
            delay(400L)

            streamWavToRelay(callerRelay!!, convBFile, chunkDelayMs = 75L, trailingSilenceChunks = 24)
            val scenBDeadline = System.currentTimeMillis() + 300_000L
            while (System.currentTimeMillis() < scenBDeadline) {
                val st = voipAct!!.viewModel.uiState.value
                if (st.transcriptLines.any { it.isFinal } && st.sgiRiskBand != null) break
                delay(250L)
            }
            val stB = voipAct!!.viewModel.uiState.value
            assertTrue(
                "Scenario B must produce final transcript (remotePcmFramesRx=${stB.remotePcmFramesRx}, sttPartials=${stB.sttPartialCount}, lines=${stB.transcriptLines.size}, paused=${stB.isMediaPaused}, callState=${stB.callState}, banner=${stB.connectionBanner})",
                stB.transcriptLines.any { it.isFinal }
            )
            assertTrue(
                "Scenario B benign awareness call must NOT trigger HIGH risk (got=${stB.sgiRiskBand})",
                stB.sgiRiskBand == "LOW" || stB.sgiRiskBand == "REVIEW"
            )
            assertTrue("Scenario B must NOT dispatch a Trusted Contact alert", stB.trustedContactStatus == null)
            captureScreenshot(ctx, "02_d015_scen_b_benign.png")

            report.put("scenarioB_benignCall", JSONObject().apply {
                put("sgiRiskBand", stB.sgiRiskBand)
                put("sgiModelIdentity", stB.sgiModelIdentity)
                put("trustedContactStatus", stB.trustedContactStatus ?: "NOT_TRIGGERED")
                put("transcriptCount", stB.transcriptLines.size)
                put("combinedTranscript", stB.transcriptLines.joinToString(" ") { it.text })
            })

            instrumentation.runOnMainSync {
                voipAct?.viewModel?.endCall()
                if (voipAct?.isFinishing == false) voipAct?.finish()
            }
            voipAct = null
            callerRelay?.close()
            callerRelay = null
            delay(1000L)

            // =========================================================================
            // SCENARIO C: MULTI-TURN ESCALATING CALL ON ONE CONTINUOUS SESSION
            // =========================================================================
            val devChannelC = "d015_scen_c_${System.currentTimeMillis() % 100000}"
            var callerRelayErrC: String? = null
            callerRelay = DevRelayAudioClient(backendUrl, callerToken, {}, {}, { callerRelayErrC = it })
            assertNotNull(callerRelay!!.sendInvite(devChannelC, "d015-callee"))
            voipAct = instrumentation.startActivitySync(
                Intent(ctx, VoipCallActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                    putExtra("channel_name", devChannelC)
                    putExtra("room_code", "015003")
                    putExtra("dev_relay_mode", true)
                    putExtra("isolated_virtual_media_mode", true)
                }
            ) as? VoipCallActivity
            assertNotNull(voipAct)
            assertNotNull(voipAct!!.viewModel.startDevRelayCall(devChannelC, calleeToken, backendUrl, participantConsentGranted = true))
            callerRelay!!.connectWebSocket(devChannelC)
            assertNotNull(voipAct!!.viewModel.currentDevRelayClient()?.sendAction(devChannelC, "accept"))
            val wsReadyDeadlineC = System.currentTimeMillis() + 12_000L
            while (System.currentTimeMillis() < wsReadyDeadlineC) {
                if (callerRelayErrC != null) fail("Caller DevRelay WS C failed: $callerRelayErrC")
                if (callerRelay!!.isConnected && voipAct!!.viewModel.currentDevRelayClient()?.isConnected == true && voipAct!!.viewModel.isRemoteSttConnected()) break
                delay(100L)
            }
            assertTrue("Caller DevRelay WS C not connected (err=$callerRelayErrC)", callerRelay!!.isConnected)
            assertTrue("Callee STT WS C not connected", voipAct!!.viewModel.isRemoteSttConnected())
            delay(400L)

            // Turn 1: Ambiguous / Low greeting
            streamWavToRelay(callerRelay!!, convC1File, chunkDelayMs = 75L, trailingSilenceChunks = 24)
            val turn1Deadline = System.currentTimeMillis() + 330_000L
            while (System.currentTimeMillis() < turn1Deadline) {
                val st = voipAct!!.viewModel.uiState.value
                if (st.transcriptLines.any { it.isFinal } && st.sgiRiskBand != null) break
                delay(250L)
            }
            val turn1Risk = voipAct!!.viewModel.uiState.value.sgiRiskBand
            val turn1Transcripts = voipAct!!.viewModel.uiState.value.transcriptLines.size
            val turn1FinalCount = voipAct!!.viewModel.uiState.value.transcriptLines.count { it.isFinal }

            // Turn 2: Escalation ("install AnyDesk and share the six digit OTP") on the SAME session
            streamWavToRelay(callerRelay!!, convC2File, chunkDelayMs = 75L, trailingSilenceChunks = 24)
            val turn2Deadline = System.currentTimeMillis() + 360_000L
            while (System.currentTimeMillis() < turn2Deadline) {
                val st = voipAct!!.viewModel.uiState.value
                if (st.transcriptLines.count { it.isFinal } > turn1FinalCount && st.sgiRiskBand == "HIGH") break
                delay(250L)
            }
            val turn2St = voipAct!!.viewModel.uiState.value
            assertTrue("Scenario C turn 1 risk must be non-null (got=$turn1Risk)", turn1Risk != null)
            assertTrue("Scenario C must accumulate >= 2 transcript turns", turn2St.transcriptLines.size > turn1Transcripts)
            assertEquals("Scenario C turn 2 must escalate to HIGH", "HIGH", turn2St.sgiRiskBand)
            captureScreenshot(ctx, "03_d015_scen_c_escalated.png")

            report.put("scenarioC_multiTurnEscalation", JSONObject().apply {
                put("turn1RiskBand", turn1Risk)
                put("turn2RiskBand", turn2St.sgiRiskBand)
                put("finalTranscriptCount", turn2St.transcriptLines.size)
                put("trustedContactStatus", turn2St.trustedContactStatus ?: "NOT_TRIGGERED")
                put("combinedTranscript", turn2St.transcriptLines.joinToString(" ") { it.text })
            })

            instrumentation.runOnMainSync {
                voipAct?.viewModel?.endCall()
                if (voipAct?.isFinishing == false) voipAct?.finish()
            }
            voipAct = null
            callerRelay?.close()
            callerRelay = null

            // =========================================================================
            // SCENARIO D: FAILURE RECOVERY — REVOKED CONSENT + STT WS AUTO-RECONNECT
            // =========================================================================
            TrustedContactManager.save(ctx, trustedContact.copy(consentStatus = ConsentStatus.REVOKED))
            val revokedDispatch = TrustedContactAlertSender.sendAlertDetailed(
                context = ctx,
                callerNumber = "+919988776655",
                riskScore = 95,
                topSignals = listOf("Blocked while revoked"),
                backendUrl = backendUrl,
                incidentId = "inc-d015-revoked-${System.currentTimeMillis()}",
                bearerToken = calleeToken
            )
            assertEquals(DeliveryStatus.FAILED, revokedDispatch.status)
            assertEquals("RECIPIENT_REVOKED", revokedDispatch.reason)

            val wsServer = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
            val wsConnCount = AtomicInteger(0)
            val wsRecoveryLatch = CountDownLatch(1)
            val wsReceived = CopyOnWriteArrayList<String>()
            val wsThread = Thread {
                try {
                    while (!wsServer.isClosed) {
                        val sock = wsServer.accept()
                        val n = wsConnCount.incrementAndGet()
                        Thread {
                            sock.use { s ->
                                val inp = BufferedInputStream(s.getInputStream())
                                var key = ""
                                while (true) {
                                    val line = readHttpLine(inp) ?: break
                                    if (line.startsWith("Sec-WebSocket-Key:", ignoreCase = true)) {
                                        key = line.substringAfter(":").trim()
                                    }
                                    if (line.isEmpty()) break
                                }
                                if (key.isNotEmpty()) {
                                    val acc = Base64.getEncoder().encodeToString(
                                        MessageDigest.getInstance("SHA-1")
                                            .digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray(StandardCharsets.US_ASCII))
                                    )
                                    val out = s.getOutputStream()
                                    out.write(
                                        ("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: $acc\r\n\r\n")
                                            .toByteArray(StandardCharsets.US_ASCII)
                                    )
                                    out.flush()
                                    if (n == 1) {
                                        writeWsTextFrame(out, """{"transcript":"initial partial","isFinal":false}""")
                                        Thread.sleep(100L)
                                        // Drop socket #1 abruptly to verify automatic reconnect
                                    } else {
                                        writeWsTextFrame(out, """{"transcript":"recovered final segment","isFinal":true}""")
                                        Thread.sleep(300L)
                                    }
                                }
                            }
                        }.start()
                    }
                } catch (_: Throwable) {
                }
            }
            wsThread.isDaemon = true
            wsThread.start()

            val wsTransport = RawWebSocketSttTransport(label = "d015-device-resilience", maxReconnectAttempts = 3)
            try {
                wsTransport.connect("ws://127.0.0.1:${wsServer.localPort}", "jwt", "en", object : SttTransportListener {
                    override fun onOpen() {}
                    override fun onTranscript(text: String, isFinal: Boolean) {
                        wsReceived.add("$text|final=$isFinal")
                        if (isFinal && text.contains("recovered")) wsRecoveryLatch.countDown()
                    }
                    override fun onError(throwable: Throwable) {}
                    override fun onClose(code: Int, reason: String) {}
                })
                assertTrue("STT WebSocket must recover after drop", wsRecoveryLatch.await(8, TimeUnit.SECONDS))
                assertTrue("Expected reconnect attempts >= 1", wsConnCount.get() >= 2)
            } finally {
                wsTransport.close()
                wsServer.close()
            }

            report.put("scenarioD_resilience", JSONObject().apply {
                put("revokedAlertStatus", revokedDispatch.status.name)
                put("revokedAlertReason", revokedDispatch.reason)
                put("sttReconnectConnections", wsConnCount.get())
                put("sttRecoveredTranscripts", JSONArray(wsReceived))
            })

            flushReport("COMPLETED_SUCCESS")
        } catch (t: Throwable) {
            Log.e("SusagiD015Lab", "Directive 015 Lab failed", t)
            flushReport("FAILED", "${t::class.java.simpleName}: ${t.message}")
            throw t
        } finally {
            runCatching { callerRelay?.close() }
            runCatching {
                instrumentation.runOnMainSync {
                    voipAct?.viewModel?.endCall()
                    if (voipAct?.isFinishing == false) voipAct?.finish()
                }
            }
            bridgeFile.delete()
            SgiGuardianRuntime.clearPersistedState(ctx)
            SgiGuardianRuntime.releaseResourcesAndAwait()
        }
    }
}
