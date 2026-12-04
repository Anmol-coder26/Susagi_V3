package com.susagi.security

import android.content.Intent
import android.test.InstrumentationTestCase
import com.susagi.agent.orchestration.ProactiveTriggerType
import com.susagi.agent.orchestration.SgiGuardianRuntime
import com.susagi.agent.policy.CentralActionAuthorization
import com.susagi.agent.policy.CentralActionType
import com.susagi.agent.policy.DestinationActionState
import com.susagi.agent.policy.IntentDispatchDelegate
import com.susagi.agent.policy.ProtectedNavigationDispatcher
import com.susagi.intelligence.CanonicalInputType
import com.susagi.safety.Risk
import kotlinx.coroutines.runBlocking

/**
 * Directive 019 Emulator Device Test (Level-B Android instrumentation):
 * Exercises real Android [ProtectedNavigationDispatcher] Intent suppression vs launch and
 * [SgiGuardianRuntime] coroutine execution directly on the Android ART runtime.
 */
class ProtectedNavigationDeviceTest : InstrumentationTestCase() {

    fun testAndroidDispatcherSuppressesMaliciousLaunchAndAllowsVerifiedDestination() = runBlocking {
        val ctx = instrumentation.targetContext
        val capturedIntents = mutableListOf<Intent>()
        val dispatcher = ProtectedNavigationDispatcher(
            context = ctx,
            dispatchDelegate = IntentDispatchDelegate { intent ->
                capturedIntents.add(intent)
                true
            }
        )

        val auth = CentralActionAuthorization(
            authorized = true,
            boundRequestId = "emu-req-1",
            boundIncidentId = "emu-inc-1",
            boundActionType = CentralActionType.BLOCK_NAVIGATION,
            boundDestinationOrRecipient = "https://sbi-kyc.example.xyz/update.apk",
            reason = "AUTHORIZED_BLOCK_NAVIGATION",
            expiresAtMs = System.currentTimeMillis() + 60_000L
        )
        val blockResult = dispatcher.executeDestinationAction(
            canonicalDestination = "https://sbi-kyc.example.xyz/update.apk",
            actionType = CentralActionType.BLOCK_NAVIGATION,
            authorization = auth
        )
        assertTrue(blockResult.confirmedBlocked)
        assertTrue("No Intent may be dispatched when blocked", capturedIntents.isEmpty())

        val safeOutcome = dispatcher.launchDestinationIfPermitted(
            url = "https://www.sbi.co.in/",
            preferSafeBrowserFallback = false
        )
        assertEquals(DestinationActionState.ALLOWED, safeOutcome.resultingState)
        assertTrue(safeOutcome.activityLaunched)
        assertEquals(1, capturedIntents.size)
        assertEquals(Intent.ACTION_VIEW, capturedIntents.single().action)
        assertEquals("https://www.sbi.co.in/", capturedIntents.single().dataString)

        val scheduled = SgiGuardianRuntime.submitInputObservation(
            context = ctx,
            triggerType = ProactiveTriggerType.SHARE_URL,
            inputChannel = CanonicalInputType.URL,
            rawContent = "https://sbi-kyc.example.xyz/update.apk",
            source = "emulator_test",
            sessionId = "emu-sess-1"
        )
        assertNotNull(scheduled)
        val trace = SgiGuardianRuntime.scheduler.awaitObservation(scheduled!!.observationId, timeoutMs = 8_000L)
        assertNotNull(trace)
        assertEquals(Risk.HIGH, trace!!.canonicalAssessment.riskBand)
        assertFalse(trace.finalExplanation.isBlank())
    }
}
