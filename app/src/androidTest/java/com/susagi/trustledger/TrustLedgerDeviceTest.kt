package com.susagi.trustledger

import android.content.Intent
import android.test.InstrumentationTestCase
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

        // 1. Feature flag disabled by default -> no events recorded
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

        // 2. Enable TrustLedger & record real runtime lifecycle events offline
        TrustLedgerConfig.setEnabled(ctx, true)
        TrustLedgerConfig.setDemoSyncDelayed(ctx, true)
        val incId = "call-ps27-e2e"
        assertTrue(TrustLedgerRecorder.recordAsync(ctx, incId, incId, TrustLedgerEventType.CALL_STARTED, "VoipCallViewModel", riskBand = "LOW", summary = "Call started"))
        assertTrue(TrustLedgerRecorder.recordAsync(ctx, incId, incId, TrustLedgerEventType.TRANSCRIPT_CAPTURED, "Caller", riskBand = "LOW", summary = "Caller requested verification"))
        assertTrue(TrustLedgerRecorder.recordAsync(ctx, incId, incId, TrustLedgerEventType.TOOL_EXECUTED, "GuardianAgentOrchestrator", modelIdentity = "Qwen/Qwen2.5-1.5B-Instruct", riskBand = "REVIEW", summary = "Executed analyze_message", evidenceRefs = listOf("ev-1")))
        assertTrue(TrustLedgerRecorder.recordAsync(ctx, incId, incId, TrustLedgerEventType.AI_ASSESSMENT, "SgiGuardianRuntime", modelIdentity = "Qwen/Qwen2.5-1.5B-Instruct", riskBand = "HIGH", summary = "Coercion & credential request detected", evidenceRefs = listOf("ev-1")))
        assertTrue(TrustLedgerRecorder.recordAsync(ctx, incId, incId, TrustLedgerEventType.ACTION_EXECUTED, "RtcProtectiveActionExecutor", riskBand = "HIGH", summary = "PAUSE_CALL executed"))
        TrustLedgerRecorder.drainPendingWrites(ctx)

        val recorded = repo.getEventsForIncident(incId)
        assertEquals(5, recorded.size)
        assertEquals(TrustLedgerVerificationStatus.PENDING_SYNC, TrustLedgerVerifier.verifyIncidentChain(recorded).status)

        // 3. Offline sync fails cleanly, then reconnects and verifies
        val syncMgr = TrustLedgerSyncManager(ctx)
        val delayedRes = syncMgr.syncPendingEvents()
        assertEquals("OFFLINE_OR_SYNC_DELAYED", delayedRes.error)

        TrustLedgerConfig.setDemoSyncDelayed(ctx, false)
        val onlineRes = syncMgr.syncPendingEvents()
        assertEquals(5, onlineRes.acceptedIds.size)
        assertNotNull(onlineRes.checkpoint)
        assertEquals(TrustLedgerVerificationStatus.VERIFIED, TrustLedgerVerifier.verifyIncidentChain(repo.getEventsForIncident(incId)).status)

        // 4. Isolated Demo Sandbox tampering does NOT affect production incident
        repo.ensureCleanDemoDataset()
        assertEquals(TrustLedgerVerificationStatus.VERIFIED, TrustLedgerVerifier.verifyIncidentChain(repo.getEventsForIncident(TrustLedgerRepository.DEMO_INCIDENT_ID, isDemo = true)).status)
        assertTrue(repo.demoModifyEvent())
        assertEquals(TrustLedgerVerificationStatus.INTEGRITY_VIOLATION, TrustLedgerVerifier.verifyIncidentChain(repo.getEventsForIncident(TrustLedgerRepository.DEMO_INCIDENT_ID, isDemo = true)).status)
        assertEquals(TrustLedgerVerificationStatus.VERIFIED, TrustLedgerVerifier.verifyIncidentChain(repo.getEventsForIncident(incId, isDemo = false)).status)

        // Restore clean demo and launch UI
        repo.ensureCleanDemoDataset()
        val act = instrumentation.startActivitySync(
            Intent(ctx, TrustLedgerActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            }
        ) as? TrustLedgerActivity
        assertNotNull(act)
        instrumentation.waitForIdleSync()
        instrumentation.runOnMainSync { if (act?.isFinishing == false) act?.finish() }

        // Restore default disabled flag at end of test
        TrustLedgerConfig.resetForTests(ctx, enabled = false)
    }
}
