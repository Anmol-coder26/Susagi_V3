package com.susagi.trustledger

import android.content.Intent
import android.test.InstrumentationTestCase
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue

class TrustLedgerDeviceTest : InstrumentationTestCase() {

    fun testTrustLedgerEndToEndAndIsolatedDemo(): Unit = runBlocking {
        val ctx = instrumentation.targetContext
        val repo = TrustLedgerRepository.getInstance(ctx)
        repo.clearProductionForTests()
        TrustLedgerRecorder.resetCountersForTests()

        // 1. Feature flag disabled by default -> zero recording
        TrustLedgerConfig.resetForTests(ctx, enabled = false)
        assertFalse(
            TrustLedgerRecorder.recordAsync(
                context = ctx,
                incidentId = "inc-disabled",
                sessionId = "sess-disabled",
                eventType = TrustLedgerEventType.CALL_STARTED,
                actor = "test",
                summary = "must not persist while disabled"
            )
        )
        assertTrue(repo.getEventsForIncident("inc-disabled").isEmpty())

        // 2. Enable TrustLedger & record lifecycle events while sync delayed offline
        TrustLedgerConfig.setEnabled(ctx, true)
        TrustLedgerConfig.setDemoSyncDelayed(ctx, true)
        val incId = "call-ps27-smoke"
        assertTrue(TrustLedgerRecorder.recordAsync(ctx, incId, incId, TrustLedgerEventType.CALL_STARTED, "VoipCallViewModel", riskBand = "LOW", summary = "Call session started"))
        assertTrue(TrustLedgerRecorder.recordAsync(ctx, incId, incId, TrustLedgerEventType.TRANSCRIPT_CAPTURED, "Caller", riskBand = "LOW", summary = "Transcript segment words=9"))
        assertTrue(TrustLedgerRecorder.recordAsync(ctx, incId, incId, TrustLedgerEventType.TOOL_EXECUTED, "GuardianAgentOrchestrator", modelIdentity = "Qwen/Qwen2.5-1.5B-Instruct", riskBand = "REVIEW", summary = "Executed analyze_message", evidenceRefs = listOf("ev-1")))
        assertTrue(TrustLedgerRecorder.recordAsync(ctx, incId, incId, TrustLedgerEventType.AI_ASSESSMENT, "SgiGuardianRuntime", modelIdentity = "Qwen/Qwen2.5-1.5B-Instruct", riskBand = "HIGH", summary = "AI assessment risk=HIGH", evidenceRefs = listOf("ev-1")))
        assertTrue(TrustLedgerRecorder.recordAsync(ctx, incId, incId, TrustLedgerEventType.ACTION_EXECUTED, "RtcProtectiveActionExecutor", riskBand = "HIGH", summary = "PAUSE_CALL executed"))
        TrustLedgerRecorder.drainPendingWrites(ctx, timeoutMs = 15_000L)

        val recorded = repo.getEventsForIncident(incId)
        assertEquals(5, recorded.size)
        // REVIEW must be normalized to MEDIUM to satisfy Harsh V1 schema
        assertEquals("MEDIUM", recorded[2].riskBand)
        assertEquals(TrustLedgerIntegrityLevel.PENDING_BACKEND_VERIFICATION, repo.verifyIncident(incId).integrityLevel)

        // 3. Offline sync fails cleanly, then reconnects using Dev Adapter (must stay LOCAL_CHAIN, NEVER VERIFIED)
        val syncMgr = TrustLedgerSyncManager(ctx)
        val delayedRes = syncMgr.syncPendingEvents()
        assertEquals("OFFLINE_OR_SYNC_DELAYED", delayedRes.error)

        TrustLedgerConfig.setDemoSyncDelayed(ctx, false)
        val devRes = syncMgr.syncPendingEvents()
        assertEquals(5, devRes.acceptedIds.size)
        assertFalse(devRes.isProductionBackend)
        val devReport = repo.verifyIncident(incId)
        assertEquals(TrustLedgerIntegrityLevel.LOCALLY_VERIFIED_HASH_CHAIN, devReport.integrityLevel)
        assertEquals(TrustLedgerVerificationStatus.PENDING_VERIFICATION, devReport.status)

        // Duplicate re-upload is safely deduplicated by adapter
        val dupRes = DevTrustLedgerSyncAdapter { true }.uploadBatch(repo.getEventsForIncident(incId))
        assertEquals(5, dupRes.acceptedIds.size)

        // 4. Loss tracking marks an incident INCOMPLETE_AUDIT_HISTORY cleanly
        repo.recordIncidentLoss("inc-loss-check", isWriteFailure = false, reason = "BOUNDED_QUEUE_OVERFLOW")
        val lossReport = repo.verifyIncident("inc-loss-check")
        assertEquals(TrustLedgerIntegrityLevel.INCOMPLETE_AUDIT_HISTORY, lossReport.integrityLevel)

        // 5. Isolated Demo Sandbox tampering + tail truncation + restore never affects production records
        repo.ensureCleanDemoDataset()
        assertEquals(TrustLedgerIntegrityLevel.LOCALLY_VERIFIED_HASH_CHAIN, repo.verifyIncident(TrustLedgerRepository.DEMO_INCIDENT_ID, isDemo = true).integrityLevel)
        assertTrue(repo.demoTruncateTailEvent())
        val truncReport = repo.verifyIncident(TrustLedgerRepository.DEMO_INCIDENT_ID, isDemo = true)
        assertEquals(TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION, truncReport.integrityLevel)
        assertTrue(truncReport.violations.any { it.code == "ANCHORED_TAIL_TRUNCATED" })
        assertEquals(TrustLedgerIntegrityLevel.LOCALLY_VERIFIED_HASH_CHAIN, repo.verifyIncident(incId, isDemo = false).integrityLevel)

        repo.ensureCleanDemoDataset()
        val act = instrumentation.startActivitySync(
            Intent(ctx, TrustLedgerActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            }
        ) as? TrustLedgerActivity
        assertNotNull(act)
        instrumentation.waitForIdleSync()
        instrumentation.runOnMainSync { if (act?.isFinishing == false) act?.finish() }

        // 6. Native SMS Composer Fallback enforces ALERT_PREPARED -> SMS_COMPOSER_OPENED -> DELIVERY_UNVERIFIED (never DELIVERED/CONFIRMED)
        com.guardian.app.protect.advanced.TrustedContactManager.save(
            ctx,
            com.guardian.app.protect.advanced.TrustedContactManager.TrustedContact(
                name = "Sister",
                phone = "+919876543210",
                enabled = true,
                ownerOptIn = true,
                consentStatus = com.guardian.app.protect.advanced.ConsentStatus.VERIFIED
            )
        )
        val smsInc = "inc-native-sms-smoke"
        val prepared = com.guardian.app.protect.advanced.TrustedContactAlertSender.prepareNativeSmsAlert(
            context = ctx,
            incidentId = smsInc,
            riskBand = "HIGH",
            threatCategory = "Phishing Link OTP 112233"
        )
        assertTrue(prepared.success)
        assertFalse(prepared.messageBody.contains("112233"))
        val smsIntent = com.guardian.app.protect.advanced.TrustedContactAlertSender.buildNativeSmsIntent(prepared)
        assertEquals(Intent.ACTION_SENDTO, smsIntent.action)
        assertEquals("smsto:%2B919876543210", smsIntent.dataString)
        assertEquals(prepared.messageBody, smsIntent.getStringExtra("sms_body"))
        var capturedIntentAction: String? = null
        val launched = com.guardian.app.protect.advanced.TrustedContactAlertSender.launchNativeSmsComposer(
            context = ctx,
            prepared = prepared,
            startActivityOverride = { intent ->
                capturedIntentAction = intent.action
                true
            }
        )
        assertEquals(Intent.ACTION_SENDTO, capturedIntentAction)
        assertTrue(launched.composerOpened)
        assertEquals(com.guardian.app.protect.advanced.NativeSmsDeliveryState.DELIVERY_UNVERIFIED, launched.deliveryState)
        TrustLedgerRecorder.drainPendingWrites(ctx, timeoutMs = 15_000L)
        val smsEvents = repo.getEventsForIncident(smsInc)
        assertEquals(3, smsEvents.size)
        assertTrue(smsEvents.any { it.summary.contains("ALERT_PREPARED") })
        assertTrue(smsEvents.any { it.summary.contains("SMS_COMPOSER_OPENED") })
        assertTrue(smsEvents.any { it.summary.contains("DELIVERY_UNVERIFIED") })
        assertTrue(smsEvents.none { it.summary.contains("DELIVERY_CONFIRMED") })

        // 7. Checkpoint rollback rejection on real SQLite store
        val ckptHigh = TrustLedgerCheckpoint(
            checkpointId = "ckpt-high",
            incidentId = incId,
            lastSequenceNumber = 5L,
            rootHash = repo.getEventsForIncident(incId).last().eventHash,
            verifiedAtMs = System.currentTimeMillis(),
            providerLabel = "SUSAGI_HARSH_TRUSTLEDGER_ENGINE_V1",
            isProductionBackend = true,
            checkpointSignature = "a".repeat(64)
        )
        assertTrue(repo.saveCheckpoint(ckptHigh))
        val ckptRollback = ckptHigh.copy(checkpointId = "ckpt-low", lastSequenceNumber = 2L)
        assertFalse("Checkpoint rollback must be rejected", repo.saveCheckpoint(ckptRollback))
        assertEquals(5L, repo.getLatestCheckpoint(incId)?.lastSequenceNumber)

        // 8. Concurrent coroutine recording (40 events) + SQLite close/reopen + DB size check
        val concInc = "inc-conc-sqlite"
        val dbBefore = repo.getDatabaseSizeBytes()
        kotlinx.coroutines.coroutineScope {
            (1..40).map { idx ->
                async {
                    TrustLedgerRecorder.recordAsync(
                        context = ctx,
                        incidentId = concInc,
                        sessionId = concInc,
                        eventType = TrustLedgerEventType.TOOL_EXECUTED,
                        actor = "ConcurrentWorker",
                        riskBand = "LOW",
                        summary = "Concurrent step #$idx"
                    )
                }
            }.awaitAll()
        }
        TrustLedgerRecorder.drainPendingWrites(ctx, timeoutMs = 15_000L)
        repo.close()
        val reopenedEvents = repo.getEventsForIncident(concInc)
        assertEquals(40, reopenedEvents.size)
        assertEquals((1L..40L).toList(), reopenedEvents.map { it.sequenceNumber })
        assertEquals(TrustLedgerIntegrityLevel.PENDING_BACKEND_VERIFICATION, repo.verifyIncident(concInc).integrityLevel)
        assertTrue("TrustLedger SQLite DB must exist and stay non-empty", repo.getDatabaseSizeBytes() >= dbBefore && repo.getDatabaseSizeBytes() > 0L)

        TrustLedgerConfig.resetForTests(ctx, enabled = false)
    }
}
