package com.susagi.agent

import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.test.InstrumentationTestCase
import android.util.Log
import com.guardian.app.MainActivity
import com.guardian.app.voip.VoipCallActivity
import com.susagi.agent.contracts.InferenceStatus
import com.susagi.agent.memory.VerifiedUserPreferences
import com.susagi.agent.orchestration.ProactiveTriggerType
import com.susagi.agent.orchestration.SgiGuardianRuntime
import com.susagi.call.VoipCallViewModel
import com.susagi.intelligence.CanonicalInputType
import com.susagi.intelligence.CanonicalSecurityEvaluator
import com.susagi.policy.CommunicationActionType
import com.susagi.safety.Risk
import com.susagi.stt.whisper.WhisperAudioProcessor
import com.susagi.stt.whisper.WhisperSttEngine
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.util.concurrent.TimeUnit

/**
 * Autonomous P1 Product Acceptance Device Test (GitHub Actions Remote Android Lab).
 *
 * Executes REAL unmocked software paths inside the installed APK on Android Emulator:
 * 1. Real Calling Backend Auth & Session Chain (Node server/server.js at 127.0.0.1:3001 via adb reverse):
 *    - HTTP 401 when unauthenticated
 *    - HTTP 200 /auth/session -> HMAC `sgi_v3.*` token issuance
 *    - HTTP 503 AGORA_NOT_CONFIGURED (or HTTP 200 if real Agora creds supplied) without fabricating tokens
 * 2. Real Assistant UI + Pinned-TLS Genuine Qwen/Qwen2.5-1.5B-Instruct (honestly labeled base Qwen)
 * 3. Real VoipCallActivity UI + Real Audio WAV -> AudioFramePipeline -> DualSttController
 *    -> RawWebSocketSttTransport -> Genuine faster-whisper Neural STT -> Genuine Qwen/Qwen2.5-1.5B-Instruct
 *    -> Tool Calls -> Tool Results -> Subsequent Model Reasoning -> Guardian Warning Card -> PAUSE_CALL Receipt:
 *    - Conversation A (unseen authority impersonation + urgent escrow transfer + secrecy)
 *    - Conversation B (unseen benign awareness club discussion with overlapping terminology)
 * 4. Optional honest native ExecuTorch Whisper Tiny probe on x86_64 emulator if assets staged.
 */
class P1AutonomousProductAcceptanceDeviceTest : InstrumentationTestCase() {

    private val http = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .build()

    private fun captureScreenshot(context: Context, name: String) {
        try {
            val bitmap: Bitmap? = instrumentation.uiAutomation.takeScreenshot()
            if (bitmap != null) {
                val extDir = File(context.getExternalFilesDir(null), "p1_screenshots").apply { mkdirs() }
                FileOutputStream(File(extDir, name)).use { fos ->
                    bitmap.compress(Bitmap.CompressFormat.PNG, 90, fos)
                }
                val intDir = File(context.filesDir, "p1_screenshots").apply { mkdirs() }
                FileOutputStream(File(intDir, name)).use { fos ->
                    bitmap.compress(Bitmap.CompressFormat.PNG, 90, fos)
                }
                bitmap.recycle()
                Log.i("SusagiP1Lab", "Captured screenshot: $name")
            }
        } catch (t: Throwable) {
            Log.w("SusagiP1Lab", "Screenshot skipped for $name: ${t.message}")
        }
    }

    private fun readWavPcm16(wavFile: File): ByteArray {
        val raw = wavFile.readBytes()
        if (raw.size > 44 && raw[0] == 'R'.code.toByte() && raw[1] == 'I'.code.toByte() && raw[8] == 'W'.code.toByte()) {
            // Find 'data' subchunk safely in case extra metadata chunks exist before PCM samples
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

    private suspend fun streamWavIntoVoipUi(
        vm: VoipCallViewModel,
        wavFile: File
    ) {
        val pcm = readWavPcm16(wavFile)
        assertTrue("WAV PCM payload empty in ${wavFile.name}", pcm.size >= 3200)
        // Allow WebSocket handshake to settle before streaming chunks (zero dropped frames)
        delay(400)
        val chunkBytes = 3200 // 100ms @ 16kHz mono PCM16
        var offset = 0
        while (offset < pcm.size) {
            val end = minOf(offset + chunkBytes, pcm.size)
            vm.feedControlledAudioPcm(isLocal = false, pcmBytes = pcm.copyOfRange(offset, end), sampleRate = 16000)
            offset = end
            delay(35)
        }
        // Stream 1.2s of trailing natural silence frames so real neural VAD detects end-of-utterance cleanly
        val silenceChunk = ByteArray(chunkBytes)
        repeat(12) {
            vm.feedControlledAudioPcm(isLocal = false, pcmBytes = silenceChunk, sampleRate = 16000)
            delay(45)
        }
    }

    fun testAutonomousP1EndToEndAudioAndAssistantOnEmulator() = runBlocking {
        val ctx = instrumentation.targetContext
        val bridgeFile = listOf(
            File(ctx.filesDir, "ephemeral_p1_lab_bridge.json"),
            File(ctx.getExternalFilesDir(null), "ephemeral_p1_lab_bridge.json")
        ).firstOrNull { it.exists() }
            ?: run {
                fail("BLOCKED_P1_LAB_NOT_PROVISIONED: missing ephemeral_p1_lab_bridge.json")
                return@runBlocking
            }

        val cfg = JSONObject(bridgeFile.readText(Charsets.UTF_8))
        val llmEndpointUrl = cfg.getString("llmEndpointUrl")
        val llmBearerToken = cfg.getString("llmBearerToken")
        val llmModelName = cfg.optString("llmModelName", "Qwen/Qwen2.5-1.5B-Instruct")
        val llmModelRevision = cfg.optString("llmModelRevision", "hf-pretrained")
        val llmCertPem = cfg.getString("llmCertPem")

        val sttEndpointUrl = cfg.getString("sttEndpointUrl")
        val sttHealthUrl = cfg.getString("sttHealthUrl")
        val sttBearerToken = cfg.getString("sttBearerToken")

        val backendUrl = cfg.getString("backendUrl")
        val callingAppKey = cfg.getString("callingAppKey")

        val convAFile = File(cfg.getString("convAWavPath"))
        val convBFile = File(cfg.getString("convBWavPath"))
        assertTrue("Missing Conv A WAV at ${convAFile.absolutePath}", convAFile.exists() && convAFile.length() > 8000)
        assertTrue("Missing Conv B WAV at ${convBFile.absolutePath}", convBFile.exists() && convBFile.length() > 8000)

        val reportOut = File(ctx.filesDir, "p1_autonomous_acceptance_report.json")
        val report = JSONObject().apply {
            put("suite", "P1AutonomousProductAcceptanceDeviceTest")
            put("honestyDisclosure", JSONObject().apply {
                put("llmModelId", llmModelName)
                put("isSpecializedV33Model", false)
                put("sttBackend", "faster-whisper over authenticated WebSocket RawWebSocketSttTransport")
                put("mediaPath", "Isolated virtual-audio PCM harness + live Node backend auth probe")
            })
        }

        fun flushReport(status: String, reason: String? = null) {
            report.put("runStatus", status)
            if (!reason.isNullOrBlank()) report.put("failureReason", reason)
            reportOut.writeText(report.toString(2), Charsets.UTF_8)
            ctx.getExternalFilesDir(null)?.let { ext ->
                File(ext, "p1_autonomous_acceptance_report.json").writeText(report.toString(2), Charsets.UTF_8)
            }
        }

        var mainAct: MainActivity? = null
        var voipActA: VoipCallActivity? = null
        var voipActB: VoipCallActivity? = null

        try {
            SgiGuardianRuntime.releaseResources()
            SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()
            ctx.getSharedPreferences("guardian_prefs", Context.MODE_PRIVATE)
                .edit()
                .putBoolean("message_protection_enabled", true)
                .putBoolean("call_protection_enabled", true)
                .putString("preferred_stt_mode", com.susagi.stt.SttEngineMode.BHASHINI_ONLINE.name)
                .commit()

            SgiGuardianRuntime.memorySystem.updateVerifiedPreferences(
                VerifiedUserPreferences(
                    explicitRemoteAiConsent = true,
                    remoteAiActiveDisclaimerAccepted = true,
                    realTimeCallProtectionEnabled = true
                )
            )

            // =========================================================================
            // 1. LIVE NODE.JS CALLING BACKEND & AUTHENTICATED TOKEN FAILURE DIAGNOSIS
            // =========================================================================
            VoipCallViewModel.saveBackendConfig(ctx, backendUrl, callingAppKey)
            val backendHealth = VoipCallViewModel.checkCallingBackendHealth(ctx)
            assertTrue("Calling backend must be reachable at $backendUrl: ${backendHealth.summary}", backendHealth.reachable)
            assertTrue("Backend must authenticate Calling App Key -> sgi_v3 session", backendHealth.sessionAuthenticated)

            // Verify unauthenticated request to GET /agora/token fails cleanly with HTTP 401
            val unauthTokenCode = http.newCall(
                Request.Builder()
                    .url("$backendUrl/agora/token?channelName=gx_unauth_probe")
                    .get()
                    .build()
            ).execute().use { it.code }
            assertEquals("Unauthenticated /agora/token must return 401", 401, unauthTokenCode)

            // Authenticate session & inspect actual GET /agora/token result
            val pid = VoipCallViewModel.resolveOrCreateParticipantId(ctx)
            val sessionToken = VoipCallViewModel.authenticateCallingSessionAt(ctx, backendUrl, callingAppKey, pid)
            assertNotNull("Session token must be issued by live server.js", sessionToken)
            val tokenProbeResp = http.newCall(
                Request.Builder()
                    .url("$backendUrl/agora/token?channelName=gx_p1_lab_probe")
                    .header("Authorization", "Bearer $sessionToken")
                    .get()
                    .build()
            ).execute().use { resp ->
                resp.code to resp.body?.string().orEmpty()
            }
            report.put("callingBackendVerification", JSONObject().apply {
                put("backendUrl", backendUrl)
                put("healthReachable", backendHealth.reachable)
                put("signedSessionConfigured", backendHealth.signedSessionConfigured)
                put("sessionAuthenticated", backendHealth.sessionAuthenticated)
                put("serverAppIdConfigured", backendHealth.serverAppIdConfigured)
                put("serverCertificateConfigured", backendHealth.serverCertificateConfigured)
                put("unauthenticatedTokenHttpCode", unauthTokenCode)
                put("authenticatedTokenHttpCode", tokenProbeResp.first)
                put("authenticatedTokenBodyRedacted", tokenProbeResp.second.take(240))
            })
            Log.i("SusagiP1Lab", "Backend verified: session=${backendHealth.sessionAuthenticated} unauth=$unauthTokenCode tokenCode=${tokenProbeResp.first}")

            // =========================================================================
            // 2. GENUINE STT HEALTH AUTH GATE + PINNED-TLS QWEN2.5-1.5B-INSTRUCT SETUP
            // =========================================================================
            val sttUnauthCode = http.newCall(Request.Builder().url(sttHealthUrl).get().build()).execute().use { it.code }
            assertEquals("Unauthenticated STT /v1/health must reject with 401", 401, sttUnauthCode)
            val sttHealthJson = http.newCall(
                Request.Builder().url(sttHealthUrl).header("Authorization", "Bearer $sttBearerToken").get().build()
            ).execute().use { resp ->
                assertEquals(200, resp.code)
                JSONObject(resp.body?.string().orEmpty())
            }
            VoipCallViewModel.saveSttConfig(ctx, sttEndpointUrl, sttBearerToken)
            report.put("sttServerVerification", sttHealthJson)

            val researchDeadlineMs = 420_000L
            SgiGuardianRuntime.configureApprovedRemoteReferenceModel(
                endpointUrl = llmEndpointUrl,
                approvedHosts = setOf("localhost", "127.0.0.1"),
                apiKey = llmBearerToken,
                modelName = llmModelName,
                modelRevision = llmModelRevision,
                allowInsecureLocalhostForTesting = false,
                allowUnauthenticatedLocalhostForTesting = false,
                pinnedTlsCertificatePem = llmCertPem,
                timeoutMs = 150_000L,
                overallDeadlineMs = researchDeadlineMs,
                isPretrainedOnly = true
            )

            // =========================================================================
            // 3. ASSISTANT UI SCREEN WITH GENUINE QWEN2.5-1.5B-INSTRUCT INVESTIGATION
            // =========================================================================
            val assistantTask = SgiGuardianRuntime.submitInputObservation(
                context = ctx,
                triggerType = ProactiveTriggerType.SHARE_MESSAGE,
                inputChannel = CanonicalInputType.MESSAGE,
                rawContent = "Enforcement Cell notice: open https://ecell-verify-demo.example.top/pan to settle PAN warrant or avoid arrest.",
                source = "assistant_user_observation",
                sessionId = "p1-assistant-ui-sess"
            )
            assertNotNull(assistantTask)
            val assistantTrace = SgiGuardianRuntime.scheduler.awaitObservation(assistantTask!!.observationId, timeoutMs = 420_000L)
            assertNotNull("Assistant genuine Qwen investigation timed out", assistantTrace)
            assertEquals(InferenceStatus.READY, assistantTrace!!.inferenceStatus)
            assertTrue("Assistant must execute model-selected tool(s)", assistantTrace.toolCallsExecuted.isNotEmpty())
            report.put("assistantInvestigation", JSONObject(assistantTrace.toStructuredJson()))
            flushReport("ASSISTANT_DONE")

            SgiGuardianRuntime.setAssistantAutoOpenForUi(true)
            mainAct = instrumentation.startActivitySync(
                Intent(ctx, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                }
            ) as? MainActivity
            Thread.sleep(2500L)
            captureScreenshot(ctx, "01_assistant_genuine_qwen_ui.png")
            mainAct?.let { act -> instrumentation.runOnMainSync { if (!act.isFinishing) act.finish() } }
            mainAct = null
            SgiGuardianRuntime.setAssistantAutoOpenForUi(false)

            // =========================================================================
            // 4. CONVERSATION A: REAL WAV -> FASTER-WHISPER -> SGI + QWEN -> VOIP UI WARNING & PAUSE RECEIPT
            // =========================================================================
            val intentA = Intent(ctx, VoipCallActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                putExtra("channel_name", "gx_p1_conv_a")
                putExtra("isolated_virtual_media_mode", true)
                putExtra("peer_name", "Unknown Caller (+91-98XXX)")
            }
            voipActA = instrumentation.startActivitySync(intentA) as VoipCallActivity
            Thread.sleep(1000L)
            voipActA!!.viewModel.setSttEngineMode(com.susagi.stt.SttEngineMode.BHASHINI_ONLINE)
            val sessA = voipActA!!.viewModel.startControlledAudioSession("gx_p1_conv_a", participantConsentGranted = true)
            assertNotNull(sessA)

            streamWavIntoVoipUi(voipActA!!.viewModel, convAFile)

            // Wait for genuine faster-whisper transcript to arrive & render in VoipCallScreen
            val sttDeadlineA = System.currentTimeMillis() + 45_000L
            while (System.currentTimeMillis() < sttDeadlineA) {
                if (voipActA!!.viewModel.uiState.value.transcriptLines.isNotEmpty()) break
                delay(150)
            }
            val transcriptA = voipActA!!.viewModel.uiState.value.transcriptLines.joinToString(" ") { it.text }.trim()
            assertTrue("Genuine Whisper must produce non-blank transcript for Conv A", transcriptA.isNotBlank())
            Thread.sleep(1000L)
            captureScreenshot(ctx, "02_voip_conv_a_transcript_ui.png")

            // Record deterministic baseline separately on exact Whisper transcript A
            val detBaselineA = CanonicalSecurityEvaluator.assess(
                inputType = CanonicalInputType.CALL_TRANSCRIPT,
                rawText = transcriptA,
                language = "en"
            )

            // Wait for genuine Qwen2.5-1.5B-Instruct call investigation + UI update
            val qwenDeadlineA = System.currentTimeMillis() + 420_000L
            var traceA: com.susagi.agent.orchestration.AgentExecutionTrace? = null
            while (System.currentTimeMillis() < qwenDeadlineA) {
                traceA = SgiGuardianRuntime.recentTraces.value.firstOrNull { it.observation.sessionId == sessA }
                val uiEx = voipActA!!.viewModel.uiState.value.sgiExplanation
                if (traceA != null && !uiEx.isNullOrBlank()) break
                delay(250)
            }
            assertNotNull("Conv A SGI + Qwen trace did not complete in time (transcript='$transcriptA')", traceA)
            val uiStatePreActionA = voipActA!!.viewModel.uiState.value
            report.put("conversationA", JSONObject().apply {
                put("wavFile", convAFile.name)
                put("wavBytes", convAFile.length())
                put("genuineWhisperTranscript", transcriptA)
                put("deterministicBaselineRisk", detBaselineA.riskBand.name)
                put("deterministicBaselineEvidence", JSONArray(detBaselineA.detectedEvidence))
                put("audioToTranscriptLatencyMs", uiStatePreActionA.audioToTranscriptLatencyMs)
                put("sgiAssessmentLatencyMs", uiStatePreActionA.sgiAssessmentLatencyMs)
                put("uiRiskBand", uiStatePreActionA.sgiRiskBand)
                put("sgiTrace", JSONObject(traceA!!.toStructuredJson()))
            })
            flushReport("CONV_A_TRACE_CAPTURED")
            assertEquals(InferenceStatus.READY, traceA!!.inferenceStatus)
            assertTrue("Conv A must run model-selected investigation tool(s)", traceA.toolCallsExecuted.any { it.toolId != "analyze_message" })
            assertTrue(
                "Conv A must escalate to REVIEW or HIGH (actual=${traceA.canonicalAssessment.riskBand}, det=${detBaselineA.riskBand})",
                traceA.canonicalAssessment.riskBand in setOf(Risk.HIGH, Risk.REVIEW)
            )
            Thread.sleep(1000L)
            captureScreenshot(ctx, "03_voip_conv_a_qwen_warning_ui.png")

            // Execute authorized PAUSE_CALL protective action & capture UI receipt
            voipActA!!.viewModel.authorizeSgiProtectiveAction(CommunicationActionType.PAUSE_CALL)
            val recDeadline = System.currentTimeMillis() + 5_000L
            while (System.currentTimeMillis() < recDeadline) {
                if (!voipActA!!.viewModel.uiState.value.sgiActionReceipt.isNullOrBlank()) break
                delay(100)
            }
            val receiptA = voipActA!!.viewModel.uiState.value.sgiActionReceipt
            assertNotNull("Authorized Pause Call action must produce real receipt", receiptA)
            Thread.sleep(800L)
            captureScreenshot(ctx, "04_voip_conv_a_paused_receipt_ui.png")

            val uiStateA = voipActA!!.viewModel.uiState.value
            report.put("conversationA", JSONObject().apply {
                put("wavFile", convAFile.name)
                put("wavBytes", convAFile.length())
                put("genuineWhisperTranscript", transcriptA)
                put("deterministicBaselineRisk", detBaselineA.riskBand.name)
                put("deterministicBaselineEvidence", JSONArray(detBaselineA.detectedEvidence))
                put("audioToTranscriptLatencyMs", uiStateA.audioToTranscriptLatencyMs)
                put("sgiAssessmentLatencyMs", uiStateA.sgiAssessmentLatencyMs)
                put("uiRiskBand", uiStateA.sgiRiskBand)
                put("uiActionReceipt", receiptA)
                put("sgiTrace", JSONObject(traceA.toStructuredJson()))
            })
            flushReport("CONV_A_DONE")

            instrumentation.runOnMainSync {
                voipActA?.viewModel?.endCall()
                if (voipActA?.isFinishing == false) voipActA?.finish()
            }
            voipActA = null
            Thread.sleep(800L)

            // =========================================================================
            // 5. CONVERSATION B: UNSEEN BENIGN WAV -> FASTER-WHISPER -> QWEN -> DISTINGUISHED SAFE (LOW)
            // =========================================================================
            val intentB = Intent(ctx, VoipCallActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                putExtra("channel_name", "gx_p1_conv_b")
                putExtra("isolated_virtual_media_mode", true)
                putExtra("peer_name", "Rohan (Cyber Club)")
            }
            voipActB = instrumentation.startActivitySync(intentB) as VoipCallActivity
            Thread.sleep(1000L)
            voipActB!!.viewModel.setSttEngineMode(com.susagi.stt.SttEngineMode.BHASHINI_ONLINE)
            val sessB = voipActB!!.viewModel.startControlledAudioSession("gx_p1_conv_b", participantConsentGranted = true)
            assertNotNull(sessB)

            streamWavIntoVoipUi(voipActB!!.viewModel, convBFile)

            val sttDeadlineB = System.currentTimeMillis() + 45_000L
            while (System.currentTimeMillis() < sttDeadlineB) {
                if (voipActB!!.viewModel.uiState.value.transcriptLines.isNotEmpty()) break
                delay(150)
            }
            val transcriptB = voipActB!!.viewModel.uiState.value.transcriptLines.joinToString(" ") { it.text }.trim()
            assertTrue("Genuine Whisper must produce non-blank transcript for Conv B", transcriptB.isNotBlank())
            assertTrue("Transcripts A and B must come from genuine audio and differ", transcriptA != transcriptB)

            val detBaselineB = CanonicalSecurityEvaluator.assess(
                inputType = CanonicalInputType.CALL_TRANSCRIPT,
                rawText = transcriptB,
                language = "en"
            )

            val qwenDeadlineB = System.currentTimeMillis() + 420_000L
            var traceB: com.susagi.agent.orchestration.AgentExecutionTrace? = null
            while (System.currentTimeMillis() < qwenDeadlineB) {
                traceB = SgiGuardianRuntime.recentTraces.value.firstOrNull { it.observation.sessionId == sessB }
                val uiEx = voipActB!!.viewModel.uiState.value.sgiExplanation
                if (traceB != null && !uiEx.isNullOrBlank()) break
                delay(250)
            }
            assertNotNull("Conv B SGI + Qwen trace did not complete in time (transcript='$transcriptB')", traceB)
            assertEquals(InferenceStatus.READY, traceB!!.inferenceStatus)
            assertTrue("Benign Conv B must NOT falsely escalate to HIGH", traceB.canonicalAssessment.riskBand != Risk.HIGH)
            Thread.sleep(800L)
            captureScreenshot(ctx, "05_voip_conv_b_benign_ui.png")

            val uiStateB = voipActB!!.viewModel.uiState.value
            report.put("conversationB", JSONObject().apply {
                put("wavFile", convBFile.name)
                put("wavBytes", convBFile.length())
                put("genuineWhisperTranscript", transcriptB)
                put("deterministicBaselineRisk", detBaselineB.riskBand.name)
                put("audioToTranscriptLatencyMs", uiStateB.audioToTranscriptLatencyMs)
                put("sgiAssessmentLatencyMs", uiStateB.sgiAssessmentLatencyMs)
                put("uiRiskBand", uiStateB.sgiRiskBand)
                put("sgiTrace", JSONObject(traceB.toStructuredJson()))
            })
            instrumentation.runOnMainSync {
                voipActB?.viewModel?.endCall()
                if (voipActB?.isFinishing == false) voipActB?.finish()
            }
            voipActB = null

            // =========================================================================
            // 6. OPTIONAL HONEST NATIVE EXECUTORCH WHISPER TINY CHECK ON X86_64 EMULATOR
            // =========================================================================
            val whisperDir = File(ctx.filesDir, "whisper")
            val nativeProbe = JSONObject()
            if (WhisperSttEngine(ctx).modelManager.isReady()) {
                val natEngine = WhisperSttEngine(ctx)
                try {
                    val loaded = natEngine.load()
                    nativeProbe.put("assetsProvisioned", true)
                    nativeProbe.put("loadSucceeded", loaded)
                    nativeProbe.put("engineState", natEngine.engineState.name)
                    if (loaded) {
                        val res = natEngine.transcribeWav(convAFile, language = "en")
                        nativeProbe.put("nativeTranscribeSuccess", res.isSuccess)
                        nativeProbe.put("nativeLatencyMs", res.latencyMs)
                        nativeProbe.put("nativeTranscript", res.text)
                        nativeProbe.put("nativeError", res.errorMessage ?: "")
                    }
                } catch (t: Throwable) {
                    nativeProbe.put("assetsProvisioned", true)
                    nativeProbe.put("loadSucceeded", false)
                    nativeProbe.put("nativeError", "${t::class.java.simpleName}: ${t.message}")
                } finally {
                    runCatching { natEngine.close() }
                }
            } else {
                nativeProbe.put("assetsProvisioned", false)
                nativeProbe.put("whisperDir", whisperDir.absolutePath)
                nativeProbe.put("reason", "ExecuTorch Whisper .pte assets not staged on emulator")
            }
            report.put("nativeEmulatorWhisperProbe", nativeProbe)

            flushReport("COMPLETED_SUCCESS")
            Log.i("SusagiP1Lab", "P1 Autonomous Product Acceptance COMPLETED_SUCCESS")
        } catch (t: Throwable) {
            flushReport("FAILED", "${t::class.java.simpleName}: ${t.message}")
            throw t
        } finally {
            VoipCallViewModel.saveSttConfig(ctx, "", "")
            runCatching { bridgeFile.delete() }
            runCatching { mainAct?.let { act -> instrumentation.runOnMainSync { if (!act.isFinishing) act.finish() } } }
            runCatching { voipActA?.let { act -> instrumentation.runOnMainSync { act.viewModel.endCall(); if (!act.isFinishing) act.finish() } } }
            runCatching { voipActB?.let { act -> instrumentation.runOnMainSync { act.viewModel.endCall(); if (!act.isFinishing) act.finish() } } }
            SgiGuardianRuntime.setAssistantAutoOpenForUi(false)
            SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()
            SgiGuardianRuntime.releaseResources()
        }
    }
}
