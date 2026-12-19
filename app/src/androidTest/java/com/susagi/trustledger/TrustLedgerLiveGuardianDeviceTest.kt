package com.susagi.trustledger

import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.os.Debug
import android.test.InstrumentationTestCase
import android.util.Log
import com.guardian.app.protect.advanced.ConsentStatus
import com.guardian.app.protect.advanced.NativeSmsDeliveryState
import com.guardian.app.protect.advanced.TrustedContactAlertSender
import com.guardian.app.protect.advanced.TrustedContactManager
import com.guardian.app.voip.VoipCallActivity
import com.susagi.agent.memory.VerifiedUserPreferences
import com.susagi.agent.orchestration.GuardianOperatingMode
import com.susagi.agent.orchestration.ProactiveTriggerType
import com.susagi.agent.orchestration.SgiGuardianRuntime
import com.susagi.call.DevRelayAudioClient
import com.susagi.call.VoipCallViewModel
import com.susagi.intelligence.CanonicalInputType
import com.susagi.policy.CommunicationActionType
import com.susagi.stt.SttEngineMode
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream

/**
 * Directive 018 Remote Lab End-to-End TrustLedger Verification.
 *
 * Covers:
 * - Baseline Disabled vs Enabled regression + overhead measurement on genuine WAV -> Whisper -> Qwen.
 * - Scenario 1: Normal call (benign WAV) -> Whisper -> Qwen -> LOW -> runtime ledger events (no manual injection).
 * - Scenario 2: Suspicious call (scam WAV) -> Whisper -> Qwen -> tools -> HIGH -> PAUSE_CALL -> runtime ledger events.
 * - Scenario 3: Cryptographic verification (modify, delete middle, storage reorder, tail truncate vs checkpoint, replay, loss).
 * - Scenario 4: Interactive TrustLedgerDashboard UI screenshots (Overview, Tamper Violation, Restored Clean Demo).
 * - Scenario 5: Offline sync delay -> pending queue -> reconnect + deduplication (Http backend if available, else explicit Dev Adapter).
 * - Scenario 6: Cold cache/runtime restart persistence + feature flag persistence.
 */
class TrustLedgerLiveGuardianDeviceTest : InstrumentationTestCase() {

    private fun captureScreenshot(context: Context, name: String) {
        try {
            val bitmap: Bitmap? = instrumentation.uiAutomation.takeScreenshot()
            if (bitmap != null) {
                val extDir = File(context.getExternalFilesDir(null), "d018_tl_screenshots").apply { mkdirs() }
                FileOutputStream(File(extDir, name)).use { fos ->
                    bitmap.compress(Bitmap.CompressFormat.PNG, 90, fos)
                }
                val intDir = File(context.filesDir, "d018_tl_screenshots").apply { mkdirs() }
                FileOutputStream(File(intDir, name)).use { fos ->
                    bitmap.compress(Bitmap.CompressFormat.PNG, 90, fos)
                }
                bitmap.recycle()
                Log.i("SusagiD018TL", "Captured screenshot: $name")
            }
        } catch (t: Throwable) {
            Log.w("SusagiD018TL", "Screenshot skipped for $name: ${t.message}")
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

    private suspend fun streamWavToRelay(
        relay: DevRelayAudioClient,
        wavFile: File,
        chunkDelayMs: Long = 75L,
        trailingSilenceChunks: Int = 20
    ) {
        val pcm = readWavPcm16(wavFile)
        val chunkSize = 3200
        var offset = 0
        while (offset < pcm.size) {
            val end = minOf(offset + chunkSize, pcm.size)
            assertTrue("Relay PCM send failed", relay.sendLocalPcmBytes(pcm.copyOfRange(offset, end)))
            offset = end
            delay(chunkDelayMs)
        }
        val silence = ByteArray(chunkSize)
        repeat(trailingSilenceChunks) {
            relay.sendLocalPcmBytes(silence)
            delay(50L)
        }
    }

    private fun currentAppPssKb(): Int {
        val mi = Debug.MemoryInfo()
        Debug.getMemoryInfo(mi)
        return mi.totalPss
    }

    private suspend fun executeLiveCallRun(
        ctx: Context,
        backendUrl: String,
        callerToken: String,
        calleeToken: String,
        channelName: String,
        wavFile: File,
        exercisePauseControl: Boolean = false
    ): CallRunMetrics {
        var voipAct: VoipCallActivity? = null
        var callerRelay: DevRelayAudioClient? = null
        try {
            var callerErr: String? = null
            callerRelay = DevRelayAudioClient(backendUrl, callerToken, {}, {}, { callerErr = it })
            val connectStartMs = System.currentTimeMillis()
            assertNotNull("Invite failed for $channelName", callerRelay.sendInvite(channelName, "d018-callee"))
            voipAct = instrumentation.startActivitySync(
                Intent(ctx, VoipCallActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                    putExtra("channel_name", channelName)
                    putExtra("room_code", "018001")
                    putExtra("dev_relay_mode", true)
                    putExtra("isolated_virtual_media_mode", true)
                }
            ) as? VoipCallActivity
            assertNotNull("VoipCallActivity must start", voipAct)
            val sessionId = voipAct!!.viewModel.startDevRelayCall(channelName, calleeToken, backendUrl, participantConsentGranted = true)
            assertNotNull("Callee DevRelay session must start", sessionId)
            callerRelay.connectWebSocket(channelName)
            assertNotNull(voipAct.viewModel.currentDevRelayClient()?.sendAction(channelName, "accept"))

            val wsDeadline = System.currentTimeMillis() + 15_000L
            while (System.currentTimeMillis() < wsDeadline) {
                if (callerErr != null) fail("Caller DevRelay failed: $callerErr")
                if (callerRelay.isConnected && voipAct.viewModel.currentDevRelayClient()?.isConnected == true && voipAct.viewModel.isRemoteSttConnected()) break
                delay(100L)
            }
            assertTrue("DevRelay + STT WS not connected", callerRelay.isConnected && voipAct.viewModel.isRemoteSttConnected())
            val connectLatencyMs = System.currentTimeMillis() - connectStartMs
            delay(350L)

            streamWavToRelay(callerRelay, wavFile)
            val deadline = System.currentTimeMillis() + 260_000L
            while (System.currentTimeMillis() < deadline) {
                val st = voipAct.viewModel.uiState.value
                if (st.transcriptLines.any { it.isFinal } && st.sgiRiskBand != null) break
                delay(250L)
            }
            val st = voipAct.viewModel.uiState.value
            assertTrue("Call $channelName must produce final transcript", st.transcriptLines.any { it.isFinal })
            assertNotNull("Call $channelName must produce genuine AI assessment", st.sgiRiskBand)

            var controlLatencyMs = -1L
            if (exercisePauseControl) {
                val ctrlStart = System.currentTimeMillis()
                voipAct.viewModel.authorizeSgiProtectiveAction(CommunicationActionType.PAUSE_CALL)
                val ctrlDeadline = System.currentTimeMillis() + 15_000L
                while (System.currentTimeMillis() < ctrlDeadline) {
                    val r = voipAct.viewModel.uiState.value.sgiActionReceipt
                    if (voipAct.viewModel.uiState.value.isMediaPaused && r?.contains("PAUSE_CALL") == true) break
                    delay(120L)
                }
                assertTrue("PAUSE_CALL must pause media", voipAct.viewModel.uiState.value.isMediaPaused)
                controlLatencyMs = System.currentTimeMillis() - ctrlStart
                voipAct.viewModel.authorizeSgiProtectiveAction(CommunicationActionType.END_CALL)
                delay(1200L)
            }

            val finalState = voipAct.viewModel.uiState.value
            return CallRunMetrics(
                sessionId = sessionId!!,
                connectLatencyMs = connectLatencyMs,
                firstPartialLatencyMs = finalState.firstPartialLatencyMs ?: -1L,
                finalTranscriptLatencyMs = finalState.audioToTranscriptLatencyMs ?: -1L,
                firstWarningLatencyMs = finalState.firstWarningLatencyMs ?: -1L,
                sgiAssessmentLatencyMs = finalState.sgiAssessmentLatencyMs ?: -1L,
                controlLatencyMs = controlLatencyMs,
                riskBand = finalState.sgiRiskBand ?: "UNKNOWN",
                modelIdentity = finalState.sgiModelIdentity ?: "unknown",
                toolsExecuted = finalState.sgiToolsExecuted,
                transcriptTextCombined = finalState.transcriptLines.joinToString(" ") { it.text },
                pssKb = currentAppPssKb()
            )
        } finally {
            runCatching {
                instrumentation.runOnMainSync {
                    voipAct?.viewModel?.endCall()
                    if (voipAct?.isFinishing == false) voipAct?.finish()
                }
                instrumentation.waitForIdleSync()
            }
            runCatching { callerRelay?.close() }
            delay(1500L)
        }
    }

    private data class CallRunMetrics(
        val sessionId: String,
        val connectLatencyMs: Long,
        val firstPartialLatencyMs: Long,
        val finalTranscriptLatencyMs: Long,
        val firstWarningLatencyMs: Long,
        val sgiAssessmentLatencyMs: Long,
        val controlLatencyMs: Long,
        val riskBand: String,
        val modelIdentity: String,
        val toolsExecuted: List<String>,
        val transcriptTextCombined: String,
        val pssKb: Int
    )

    fun testDirective018TrustLedgerDualTrackE2e(): Unit = runBlocking {
        val ctx = instrumentation.targetContext
        val bridgeFile = listOf(
            File(ctx.filesDir, "ephemeral_d015_lab_bridge.json"),
            File(ctx.getExternalFilesDir(null), "ephemeral_d015_lab_bridge.json")
        ).firstOrNull { it.exists() }
            ?: run {
                fail("BLOCKED_D018_LAB_NOT_PROVISIONED: missing ephemeral_d015_lab_bridge.json")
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
        val convAFile = File(cfg.getString("convAWavPath"))
        val convBFile = File(cfg.getString("convBWavPath"))
        val trustedPhone = cfg.optString("trustedContactPhone", "+919876543210")

        val reportOut = File(ctx.filesDir, "directive018_trustledger_e2e_report.json")
        val report = JSONObject().apply {
            put("suite", "TrustLedgerLiveGuardianDeviceTest")
            put("llmModelConfigured", llmModelName)
        }

        fun flushReport(status: String, reason: String? = null) {
            report.put("runStatus", status)
            if (!reason.isNullOrBlank()) report.put("failureReason", reason)
            reportOut.writeText(report.toString(2), Charsets.UTF_8)
            ctx.getExternalFilesDir(null)?.let { ext ->
                File(ext, "directive018_trustledger_e2e_report.json").writeText(report.toString(2), Charsets.UTF_8)
            }
        }

        try {
            val repo = TrustLedgerRepository.getInstance(ctx)
            SgiGuardianRuntime.releaseResourcesAndAwait()
            SgiGuardianRuntime.clearPersistedState(ctx)
            SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()
            TrustedContactAlertSender.clearLedgerForTests(ctx)
            repo.clearProductionForTests()
            TrustLedgerRecorder.resetCountersForTests()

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

            SgiGuardianRuntime.configureApprovedRemoteReferenceModel(
                endpointUrl = llmEndpointUrl,
                approvedHosts = setOf("localhost", "127.0.0.1"),
                apiKey = llmBearerToken,
                modelName = llmModelName,
                pinnedTlsCertificatePem = llmCertPem,
                timeoutMs = 240_000L,
                overallDeadlineMs = 600_000L,
                isPretrainedOnly = true
            )
            SgiGuardianRuntime.restorePersistedStateIfNeeded(ctx)
            assertEquals(GuardianOperatingMode.HOSTED_RESEARCH, SgiGuardianRuntime.operatingMode.value)
            VoipCallViewModel.saveBackendConfig(ctx, backendUrl, callingAppKey)
            VoipCallViewModel.saveSttConfig(ctx, sttEndpointUrl, sttBearerToken)

            val contact = TrustedContactManager.TrustedContact("Ananya (Sister)", trustedPhone, true, true, ConsentStatus.VERIFIED)
            TrustedContactManager.save(ctx, contact)
            val callerToken = VoipCallViewModel.authenticateCallingSessionAt(ctx, backendUrl, callingAppKey, "d018-caller")!!
            val calleeToken = VoipCallViewModel.authenticateCallingSessionAt(ctx, backendUrl, callingAppKey, "d018-callee")!!
            assertTrue(TrustedContactAlertSender.syncConsentToBackend(contact, backendUrl, calleeToken))

            // =========================================================================
            // 0. REGRESSION BASELINE: TRUSTLEDGER DISABLED (DEFAULT) -> ZERO EVENTS
            // =========================================================================
            TrustLedgerConfig.resetForTests(ctx, enabled = false)
            val offMetrics = executeLiveCallRun(
                ctx, backendUrl, callerToken, calleeToken,
                channelName = "d018_off_${System.currentTimeMillis() % 100000}",
                wavFile = convBFile,
                exercisePauseControl = false
            )
            TrustLedgerRecorder.drainPendingWrites(ctx)
            assertTrue(
                "When TrustLedger is disabled, zero ledger events may be recorded for ${offMetrics.sessionId}",
                repo.getEventsForIncident(offMetrics.sessionId).isEmpty()
            )
            assertTrue("Benign baseline must not trigger HIGH", offMetrics.riskBand in setOf("LOW", "REVIEW", "MEDIUM"))

            // =========================================================================
            // 1. SCENARIO 1: TRUSTLEDGER ENABLED — NORMAL BENIGN CONVERSATION
            // =========================================================================
            TrustLedgerConfig.setEnabled(ctx, true)
            TrustLedgerConfig.setDemoSyncDelayed(ctx, true) // Queue offline initially for Scenario 5

            val scen1Metrics = executeLiveCallRun(
                ctx, backendUrl, callerToken, calleeToken,
                channelName = "d018_s1_${System.currentTimeMillis() % 100000}",
                wavFile = convBFile,
                exercisePauseControl = false
            )
            TrustLedgerRecorder.drainPendingWrites(ctx)
            val scen1Events = repo.getEventsForIncident(scen1Metrics.sessionId)
            assertTrue("Scenario 1 must record genuine runtime events automatically (>=3)", scen1Events.size >= 3)
            assertTrue("Scenario 1 must contain AI_ASSESSMENT", scen1Events.any { it.eventType == TrustLedgerEventType.AI_ASSESSMENT })
            assertTrue("Scenario 1 benign call must not trigger protective pause/end", scen1Events.none { it.eventType == TrustLedgerEventType.ACTION_EXECUTED })
            assertTrue(
                "Scenario 1 summaries must NOT leak raw spoken words",
                scen1Events.none { it.summary.contains("Good afternoon team", ignoreCase = true) }
            )

            report.put("overheadComparison_offVsOn", JSONObject().apply {
                put("disabled_connectMs", offMetrics.connectLatencyMs)
                put("enabled_connectMs", scen1Metrics.connectLatencyMs)
                put("disabled_firstPartialMs", offMetrics.firstPartialLatencyMs)
                put("enabled_firstPartialMs", scen1Metrics.firstPartialLatencyMs)
                put("disabled_finalTranscriptMs", offMetrics.finalTranscriptLatencyMs)
                put("enabled_finalTranscriptMs", scen1Metrics.finalTranscriptLatencyMs)
                put("disabled_sgiAssessmentMs", offMetrics.sgiAssessmentLatencyMs)
                put("enabled_sgiAssessmentMs", scen1Metrics.sgiAssessmentLatencyMs)
                put("disabled_pssKb", offMetrics.pssKb)
                put("enabled_pssKb", scen1Metrics.pssKb)
                put("pssDeltaKb", scen1Metrics.pssKb - offMetrics.pssKb)
            })

            // =========================================================================
            // 2. SCENARIO 2: SUSPICIOUS CALL -> WHISPER -> QWEN -> TOOLS -> HIGH -> PAUSE/END -> TRUSTLEDGER
            // =========================================================================
            val scen2Metrics = executeLiveCallRun(
                ctx, backendUrl, callerToken, calleeToken,
                channelName = "d018_s2_${System.currentTimeMillis() % 100000}",
                wavFile = convAFile,
                exercisePauseControl = true
            )
            TrustLedgerRecorder.drainPendingWrites(ctx)
            val scen2Events = repo.getEventsForIncident(scen2Metrics.sessionId)
            assertEquals("Scenario 2 must be assessed HIGH risk by Guardian AI", "HIGH", scen2Metrics.riskBand)
            assertTrue("Scenario 2 must use genuine Qwen provenance", scen2Metrics.modelIdentity.contains("Qwen", ignoreCase = true))
            assertTrue("Scenario 2 must record >= 5 genuine runtime events", scen2Events.size >= 5)
            assertTrue("Scenario 2 must record CALL_STARTED", scen2Events.any { it.eventType == TrustLedgerEventType.CALL_STARTED })
            assertTrue("Scenario 2 must record TRANSCRIPT_CAPTURED", scen2Events.any { it.eventType == TrustLedgerEventType.TRANSCRIPT_CAPTURED })
            assertTrue("Scenario 2 must record AI_ASSESSMENT with real model provenance", scen2Events.any { it.eventType == TrustLedgerEventType.AI_ASSESSMENT && it.modelIdentity.contains("Qwen", ignoreCase = true) })
            assertTrue("Scenario 2 must record ACTION_AUTHORIZED", scen2Events.any { it.eventType == TrustLedgerEventType.ACTION_AUTHORIZED })
            assertTrue("Scenario 2 must record ACTION_EXECUTED", scen2Events.any { it.eventType == TrustLedgerEventType.ACTION_EXECUTED })
            assertTrue("Scenario 2 must NOT leak raw scam text in ledger", scen2Events.none { it.summary.contains("AnyDesk", ignoreCase = true) })

            // =========================================================================
            // 3. SCENARIO 3 & 5: OFFLINE QUEUE -> SYNC -> CHECKPOINT -> CRYPTO VERIFICATION
            // =========================================================================
            val preSyncReport = repo.verifyIncident(scen2Metrics.sessionId)
            assertEquals(TrustLedgerIntegrityLevel.PENDING_BACKEND_VERIFICATION, preSyncReport.integrityLevel)

            val httpProbe = HttpTrustLedgerApiClient(backendUrl, { calleeToken })
            val hasHarshBackend = httpProbe.checkSpecAvailable()
            TrustLedgerConfig.setDemoSyncDelayed(ctx, false)
            val syncMgr = TrustLedgerSyncManager(
                context = ctx,
                backendBaseUrlProvider = { backendUrl },
                bearerTokenProvider = { calleeToken }
            )
            val syncRes = syncMgr.syncPendingEvents()
            assertNull("Sync error unexpected: ${syncRes.error}", syncRes.error)
            assertTrue("All pending runtime events must sync", syncRes.acceptedIds.size >= scen1Events.size + scen2Events.size)

            val postSyncReport = repo.verifyIncident(scen2Metrics.sessionId)
            if (hasHarshBackend) {
                assertTrue("Expected production Harsh backend when /api/trustledger/spec is mounted", syncRes.isProductionBackend)
                assertEquals(TrustLedgerIntegrityLevel.AUTHENTICATED_BACKEND_VERIFIED, postSyncReport.integrityLevel)
                assertEquals(TrustLedgerVerificationStatus.VERIFIED, postSyncReport.status)
            } else {
                assertFalse(syncRes.isProductionBackend)
                assertEquals(TrustLedgerIntegrityLevel.LOCALLY_VERIFIED_HASH_CHAIN, postSyncReport.integrityLevel)
                assertEquals(TrustLedgerVerificationStatus.PENDING_VERIFICATION, postSyncReport.status)
            }

            // =========================================================================
            // 4. SCENARIO 4: INTERACTIVE DEMO SANDBOX UI & TAMPER DETECTION
            // =========================================================================
            repo.ensureCleanDemoDataset()
            val tlAct = instrumentation.startActivitySync(
                Intent(ctx, TrustLedgerActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                }
            ) as? TrustLedgerActivity
            assertNotNull("TrustLedgerActivity must launch", tlAct)
            instrumentation.waitForIdleSync()
            delay(500L)
            captureScreenshot(ctx, "01_d018_tl_overview.png")

            // Modify isolated demo dataset -> verifier catches INTEGRITY_VIOLATION; genuine incident untouched!
            assertTrue(repo.demoModifyEvent())
            val demoTamperReport = repo.verifyIncident(TrustLedgerRepository.DEMO_INCIDENT_ID, isDemo = true)
            assertEquals(TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION, demoTamperReport.integrityLevel)
            // Tail truncation check
            repo.ensureCleanDemoDataset()
            assertTrue(repo.demoTruncateTailEvent())
            val demoTruncReport = repo.verifyIncident(TrustLedgerRepository.DEMO_INCIDENT_ID, isDemo = true)
            assertEquals(TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION, demoTruncReport.integrityLevel)
            assertTrue(demoTruncReport.violations.any { it.code == "ANCHORED_TAIL_TRUNCATED" })
            // Verify production incidents stayed untouched
            assertEquals(postSyncReport.integrityLevel, repo.verifyIncident(scen2Metrics.sessionId, isDemo = false).integrityLevel)

            // Restore clean demo
            repo.ensureCleanDemoDataset()
            assertEquals(TrustLedgerIntegrityLevel.LOCALLY_VERIFIED_HASH_CHAIN, repo.verifyIncident(TrustLedgerRepository.DEMO_INCIDENT_ID, isDemo = true).integrityLevel)
            captureScreenshot(ctx, "02_d018_tl_demo_restored.png")
            instrumentation.runOnMainSync { if (tlAct?.isFinishing == false) tlAct?.finish() }

            // =========================================================================
            // 5. SCENARIO 7 & 8 (DIR 018-B): NON-VOIP MESSAGE/URL AI -> HARSH VERIFY + NATIVE SMS FALLBACK
            // =========================================================================
            val msgIncId = "msg-d018b-${System.currentTimeMillis() % 100000}"
            val msgTask = SgiGuardianRuntime.submitInputObservation(
                context = ctx,
                triggerType = ProactiveTriggerType.SHARE_MESSAGE,
                inputChannel = CanonicalInputType.MESSAGE,
                rawContent = "Urgent bank KYC suspended. Share OTP 884422 immediately and login at https://axis-kyc-verify-demo.invalid/update or your account freezes tonight.",
                source = "sms-sender-01",
                sessionId = msgIncId,
                extractedUrls = listOf("https://axis-kyc-verify-demo.invalid/update")
            )
            assertNotNull("Non-VOIP SGI task must be accepted", msgTask)
            var msgTrace: com.susagi.agent.orchestration.AgentExecutionTrace? = null
            val msgDeadline = System.currentTimeMillis() + 240_000L
            while (System.currentTimeMillis() < msgDeadline) {
                msgTrace = SgiGuardianRuntime.recentTraces.value.firstOrNull { it.observation.sessionId == msgIncId }
                if (msgTrace != null) break
                delay(250L)
            }
            assertNotNull("Non-VOIP AI trace must complete", msgTrace)
            val resolvedMsgTrace = msgTrace!!
            assertTrue("Non-VOIP trace must select security tools", resolvedMsgTrace.toolCallsExecuted.isNotEmpty())
            TrustLedgerRecorder.drainPendingWrites(ctx)

            val msgPreSmsEvents = repo.getEventsForIncident(msgIncId)
            assertTrue("Non-VOIP incident must record stage=OBSERVATION_RECEIVED", msgPreSmsEvents.any { it.summary.contains("OBSERVATION_RECEIVED") })
            assertTrue("Non-VOIP incident must record TOOL_EXECUTED", msgPreSmsEvents.any { it.eventType == TrustLedgerEventType.TOOL_EXECUTED })
            assertTrue("Non-VOIP incident must record AI_ASSESSMENT", msgPreSmsEvents.any { it.eventType == TrustLedgerEventType.AI_ASSESSMENT })
            assertTrue("Non-VOIP incident must record PROTECTIVE_ACTION_PROPOSED", msgPreSmsEvents.any { it.summary.contains("PROTECTIVE_ACTION_PROPOSED") })
            assertTrue("Non-VOIP ledger must redact OTP/URL", msgPreSmsEvents.none { it.summary.contains("884422") || it.summary.contains("axis-kyc-verify-demo") })

            // Counterfactual Branch B (Benign Non-VOIP observation -> evidence-dependent divergence -> non-HIGH, no escalation)
            val benignMsgIncId = "msg-d019-benign-${System.currentTimeMillis() % 100000}"
            val benignTask = SgiGuardianRuntime.submitInputObservation(
                context = ctx,
                triggerType = ProactiveTriggerType.SHARE_MESSAGE,
                inputChannel = CanonicalInputType.MESSAGE,
                rawContent = "Reminder: Your university digital safety workshop attendance certificate is ready at the front desk tomorrow at 10 AM. No payment or link required.",
                source = "workshop-desk",
                sessionId = benignMsgIncId,
                extractedUrls = emptyList()
            )
            assertNotNull("Benign Non-VOIP SGI task must be accepted", benignTask)
            var benignTrace: com.susagi.agent.orchestration.AgentExecutionTrace? = null
            val benignDeadline = System.currentTimeMillis() + 200_000L
            while (System.currentTimeMillis() < benignDeadline) {
                benignTrace = SgiGuardianRuntime.recentTraces.value.firstOrNull { it.observation.sessionId == benignMsgIncId }
                if (benignTrace != null) break
                delay(250L)
            }
            assertNotNull("Benign Non-VOIP AI trace must complete", benignTrace)
            val resolvedBenignTrace = benignTrace!!
            assertTrue(
                "Counterfactual benign observation must not escalate to HIGH",
                resolvedBenignTrace.canonicalAssessment.riskBand.name != "HIGH"
            )
            TrustLedgerRecorder.drainPendingWrites(ctx)
            val benignEvents = repo.getEventsForIncident(benignMsgIncId)
            assertTrue("Benign incident must record AI_ASSESSMENT", benignEvents.any { it.eventType == TrustLedgerEventType.AI_ASSESSMENT })
            assertTrue("Benign incident must not propose protective intervention", benignEvents.none { it.summary.contains("PROTECTIVE_ACTION_PROPOSED") })

            // Native SMS Composer Fallback on non-VOIP incident -> ALERT_PREPARED -> SMS_COMPOSER_OPENED -> DELIVERY_UNVERIFIED
            val preparedSms = TrustedContactAlertSender.prepareNativeSmsAlert(
                context = ctx,
                incidentId = msgIncId,
                riskBand = resolvedMsgTrace.canonicalAssessment.riskBand.name,
                threatCategory = resolvedMsgTrace.canonicalAssessment.threatCategory
            )
            assertTrue("Prepared native SMS must succeed", preparedSms.success)
            assertEquals(NativeSmsDeliveryState.ALERT_PREPARED, preparedSms.deliveryState)
            assertFalse("Native SMS body must not leak OTP", preparedSms.messageBody.contains("884422"))
            val launchedSms = TrustedContactAlertSender.launchNativeSmsComposer(ctx, preparedSms)
            delay(1500L)
            captureScreenshot(ctx, "03_d018_sms_fallback.png")
            TrustLedgerRecorder.drainPendingWrites(ctx)

            val msgAllEvents = repo.getEventsForIncident(msgIncId)
            assertTrue("Must record ALERT_PREPARED", msgAllEvents.any { it.summary.contains("ALERT_PREPARED") })
            if (launchedSms.composerOpened) {
                assertTrue("Must record SMS_COMPOSER_OPENED", msgAllEvents.any { it.summary.contains("SMS_COMPOSER_OPENED") })
                assertTrue("Must record DELIVERY_UNVERIFIED", msgAllEvents.any { it.summary.contains("DELIVERY_UNVERIFIED") })
            }
            assertTrue("Opening SMS composer must NEVER emit DELIVERY_CONFIRMED", msgAllEvents.none { it.summary.contains("DELIVERY_CONFIRMED") })

            val msgSyncRes = syncMgr.syncPendingEvents()
            assertNull("Non-VOIP sync error unexpected: ${msgSyncRes.error}", msgSyncRes.error)
            var backendPersistedCount = 0
            var backendCleanVerified = false
            var backendModifiedRejected = false
            var backendMissingRejected = false
            var backendReorderRejected = false
            if (hasHarshBackend) {
                val syncedMsgEvents = repo.getEventsForIncident(msgIncId)
                val serverLedger = httpProbe.fetchIncidentLedger(msgIncId)
                assertNotNull("Harsh server GET /incidents/:id must return persisted ledger", serverLedger)
                backendPersistedCount = serverLedger?.optJSONArray("events")?.length() ?: 0
                assertTrue("Server must persist >= ${syncedMsgEvents.size} events for $msgIncId", backendPersistedCount >= syncedMsgEvents.size)

                val serverCkptJson = serverLedger?.optJSONObject("checkpoint")
                    ?: serverLedger?.optJSONObject("latestCheckpoint")
                    ?: msgSyncRes.checkpoint?.takeIf { it.incidentId == msgIncId }?.let {
                    JSONObject().apply {
                        put("checkpointId", it.checkpointId)
                        put("incidentId", it.incidentId)
                        put("lastSequenceNumber", it.lastSequenceNumber)
                        put("rootHash", it.rootHash)
                        put("verifiedAtMs", it.verifiedAtMs)
                        put("providerLabel", it.providerLabel)
                        put("isProductionBackend", it.isProductionBackend)
                        it.checkpointSignature?.let { sig -> put("checkpointSignature", sig) }
                        put("checkpointKeyMode", it.checkpointKeyMode)
                        put("schemaVersion", it.schemaVersion)
                    }
                }
                val cleanServerVer = httpProbe.verifySubmittedOnBackend(msgIncId, syncedMsgEvents, checkpoint = serverCkptJson)
                backendCleanVerified = cleanServerVer?.optString("status") == "VERIFIED" &&
                    cleanServerVer.optInt("violationCount", -1) == 0 &&
                    (serverCkptJson == null || cleanServerVer.optJSONObject("checkpointVerification")?.optBoolean("validCombined", false) == true)
                assertTrue("Harsh /verify must pass clean non-VOIP chain (${cleanServerVer?.toString()})", backendCleanVerified)

                val modEvents = syncedMsgEvents.toMutableList().apply {
                    if (size >= 2) set(1, get(1).copy(summary = "TAMPERED_BY_TEST"))
                }
                val modVer = httpProbe.verifySubmittedOnBackend(msgIncId, modEvents)
                backendModifiedRejected = modVer?.optString("status") == "INTEGRITY_VIOLATION" && modVer.optInt("violationCount", 0) > 0
                assertTrue("Harsh /verify must reject modified event", backendModifiedRejected)

                if (syncedMsgEvents.size >= 3) {
                    val missEvents = syncedMsgEvents.filterIndexed { idx, _ -> idx != 1 }
                    val missVer = httpProbe.verifySubmittedOnBackend(msgIncId, missEvents)
                    backendMissingRejected = missVer?.optString("status") == "INTEGRITY_VIOLATION" && missVer.optInt("violationCount", 0) > 0
                    assertTrue("Harsh /verify must reject missing event", backendMissingRejected)

                    // Replay duplicate rejection on Harsh /verify + strict storage reorder detection on Android verifier
                    val replayEvents = syncedMsgEvents + syncedMsgEvents.first()
                    val replayVer = httpProbe.verifySubmittedOnBackend(msgIncId, replayEvents)
                    val backendReplayRejected = replayVer?.optString("status") == "INTEGRITY_VIOLATION" && replayVer.optInt("violationCount", 0) > 0

                    val reordEvents = syncedMsgEvents.toMutableList().apply {
                        val tmp = this[0]
                        this[0] = this[1]
                        this[1] = tmp
                    }
                    val androidReorderRejected = TrustLedgerVerifier.verifyIncidentChain(reordEvents).integrityLevel == TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION
                    backendReorderRejected = backendReplayRejected && androidReorderRejected
                    assertTrue("Both replay (backend) and reorder (Android storage order) must be rejected", backendReorderRejected)
                }

                // Cross-user incident access isolation: callerToken cannot read calleeToken's incident
                val otherUserClient = HttpTrustLedgerApiClient(backendUrl, { callerToken })
                assertNull(
                    "Cross-user GET /incidents/$msgIncId must be blocked (403 UNAUTHORIZED_INCIDENT_OWNER)",
                    otherUserClient.fetchIncidentLedger(msgIncId)
                )
            }

            // =========================================================================
            // 6. SCENARIO 6: COLD RUNTIME/CACHE RESTART PERSISTENCE
            // =========================================================================
            SgiGuardianRuntime.releaseResourcesAndAwait()
            TrustLedgerConfig.resetCacheForProcessRestartForTests()
            assertTrue("TrustLedger enabled flag must persist across restart", TrustLedgerConfig.isEnabled(ctx))
            val reloadedEvents = repo.getEventsForIncident(scen2Metrics.sessionId)
            assertEquals("Persisted event count must survive restart", scen2Events.size, reloadedEvents.size)
            val verifyLatencyStart = System.nanoTime()
            val reloadedVerify = repo.verifyIncident(scen2Metrics.sessionId)
            val verifyLatencyMs = (System.nanoTime() - verifyLatencyStart) / 1_000_000L
            assertEquals(postSyncReport.integrityLevel, reloadedVerify.integrityLevel)

            report.put("scenario1_benign", JSONObject().apply {
                put("sessionId", scen1Metrics.sessionId)
                put("riskBand", scen1Metrics.riskBand)
                put("eventCount", scen1Events.size)
                put("modelIdentity", scen1Metrics.modelIdentity)
            })
            report.put("scenario2_suspicious", JSONObject().apply {
                put("sessionId", scen2Metrics.sessionId)
                put("riskBand", scen2Metrics.riskBand)
                put("eventCount", scen2Events.size)
                put("modelIdentity", scen2Metrics.modelIdentity)
                put("fastPathWarningLatencyMs", scen2Metrics.firstWarningLatencyMs)
                put("deepPathAssessmentLatencyMs", scen2Metrics.sgiAssessmentLatencyMs)
                put("controlLatencyMs", scen2Metrics.controlLatencyMs)
                put("toolsExecuted", JSONArray(scen2Metrics.toolsExecuted))
                put("eventTypes", JSONArray(scen2Events.map { it.eventType.name }))
            })
            val msgAiModel = msgAllEvents.firstOrNull { it.eventType == TrustLedgerEventType.AI_ASSESSMENT }?.modelIdentity ?: ""
            assertTrue("Non-VOIP TrustLedger AI_ASSESSMENT must carry genuine Qwen provenance", msgAiModel.contains("Qwen", ignoreCase = true))

            report.put("scenario7_nonVoipMessageInvestigation", JSONObject().apply {
                put("incidentId", msgIncId)
                put("riskBand", resolvedMsgTrace.canonicalAssessment.riskBand.name)
                put("toolsExecuted", JSONArray(resolvedMsgTrace.toolCallsExecuted.map { it.toolId }))
                put("modelIdentity", msgAiModel)
                put("eventCount", msgAllEvents.size)
                put("backendPersistedCount", backendPersistedCount)
                put("backendCleanVerified", backendCleanVerified)
                put("backendModifiedRejected", backendModifiedRejected)
                put("backendMissingRejected", backendMissingRejected)
                put("backendReorderRejected", backendReorderRejected)
            })
            report.put("scenario7B_benignBranch", JSONObject().apply {
                put("incidentId", benignMsgIncId)
                put("riskBand", resolvedBenignTrace.canonicalAssessment.riskBand.name)
                put("toolsExecuted", JSONArray(resolvedBenignTrace.toolCallsExecuted.map { it.toolId }))
                put("eventCount", benignEvents.size)
            })
            report.put("scenario8_nativeSmsFallback", JSONObject().apply {
                put("prepared", preparedSms.success)
                put("composerOpened", launchedSms.composerOpened)
                put("deliveryState", launchedSms.deliveryState.name)
                put("reason", launchedSms.reason)
            })
            report.put("syncAndVerification", JSONObject().apply {
                put("harshBackendMounted", hasHarshBackend)
                put("syncProvider", syncRes.providerLabel)
                put("isProductionBackend", syncRes.isProductionBackend)
                put("acceptedIdsCount", syncRes.acceptedIds.size)
                put("postSyncIntegrityLevel", postSyncReport.integrityLevel.name)
                put("postSyncStatus", postSyncReport.status.name)
                put("verifyLatencyMs", verifyLatencyMs)
                put("dbSizeBytes", repo.getDatabaseSizeBytes())
            })
            report.put("scenario6_restartVerified", true)
            flushReport("COMPLETED_SUCCESS")
        } catch (t: Throwable) {
            flushReport("FAILED", "${t.javaClass.simpleName}: ${t.message}")
            throw t
        } finally {
            TrustLedgerConfig.resetForTests(ctx, enabled = false)
        }
    }
}
