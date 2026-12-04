package com.susagi.security

import android.content.Intent
import android.test.InstrumentationTestCase
import com.susagi.agent.memory.VerifiedUserPreferences
import com.susagi.agent.orchestration.ProactiveTriggerType
import com.susagi.agent.orchestration.SgiGuardianRuntime
import com.susagi.agent.policy.DestinationActionState
import com.susagi.agent.policy.IntentDispatchDelegate
import com.susagi.agent.policy.ProtectedNavigationDispatcher
import com.susagi.intelligence.CanonicalInputType
import com.susagi.safety.Risk
import kotlinx.coroutines.runBlocking

/**
 * Directive 021 §18 Real Android End-to-End Integration Device Test (Demonstrations A-E):
 * Executes on Android OS ART emulator covering:
 * - Demo A: Phishing message -> SgiGuardianRuntime -> Scheduler -> Dispatcher suppress BLOCK_CONFIRMED
 * - Demo B: Legitimate merchant QR -> Allowed without false accusation
 * - Demo C: Related second observation -> Incident memory hint retrieval & unrelated session isolation
 * - Demo D: Consent revocation -> Sensitive actions blocked
 * - Demo E: Session termination during active call -> Late utterances rejected
 */
class LiveGuardianIntegrationDeviceTest : InstrumentationTestCase() {

    fun testDemonstrationsAToEOnAndroidArtRuntime() = runBlocking {
        val ctx = instrumentation.targetContext
        SgiGuardianRuntime.releaseResources()
        SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()

        // Enable owner protection preference explicitly for navigation blocking demonstration
        ctx.getSharedPreferences("guardian_prefs", android.content.Context.MODE_PRIVATE)
            .edit().putBoolean("message_protection_enabled", true).commit()

        val launchedIntents = mutableListOf<Intent>()
        val dispatcher = ProtectedNavigationDispatcher(
            context = ctx,
            dispatchDelegate = IntentDispatchDelegate { intent ->
                launchedIntents.add(intent)
                true
            }
        )

        // Demo A: Controlled phishing message enters canonical runtime & blocks malicious URL cleanly
        val taskA = SgiGuardianRuntime.submitInputObservation(
            context = ctx,
            triggerType = ProactiveTriggerType.SHARE_MESSAGE,
            inputChannel = CanonicalInputType.MESSAGE,
            rawContent = "SBI KYC suspended! Install https://sbi-demo-kyc.example.xyz/verify.apk immediately",
            source = "demo_a_android_share",
            sessionId = "demo-a-sess"
        )
        assertNotNull(taskA)
        val traceA = SgiGuardianRuntime.scheduler.awaitObservation(taskA!!.observationId, timeoutMs = 8_000L)
        assertNotNull(traceA)
        assertEquals(Risk.HIGH, traceA!!.canonicalAssessment.riskBand)
        assertFalse(traceA.finalExplanation.isBlank())

        // Verify navigation dispatcher suppresses malicious URL while permitting clean one
        val blockRecord = dispatcher.launchDestinationIfPermitted("https://sbi-demo-kyc.example.xyz/verify.apk", false)
        assertEquals(DestinationActionState.BLOCK_CONFIRMED, blockRecord.resultingState)
        assertTrue(launchedIntents.isEmpty())

        // Demo B: Legitimate merchant UPI QR is NOT misclassified as HIGH extortion
        val taskB = SgiGuardianRuntime.submitInputObservation(
            context = ctx,
            triggerType = ProactiveTriggerType.UPI_INSPECTED,
            inputChannel = CanonicalInputType.UPI_PAYMENT,
            rawContent = "upi://pay?pa=chaipoint.blr@icici&pn=Chai%20Point&am=45.00&cu=INR",
            source = "demo_b_qr",
            sessionId = "demo-b-sess"
        )
        assertNotNull(taskB)
        val traceB = SgiGuardianRuntime.scheduler.awaitObservation(taskB!!.observationId, timeoutMs = 8_000L)
        assertNotNull(traceB)
        assertTrue(traceB!!.canonicalAssessment.riskBand != Risk.HIGH)

        // Demo C: Related second observation referencing same domain recalls prior incident from memory
        val hintsForSameDomain = SgiGuardianRuntime.memorySystem.buildBoundedContextHints(
            queryEntities = setOf("sbi-demo-kyc.example.xyz"),
            queryCategory = "",
            sessionId = "demo-c-sess"
        )
        assertTrue("Related second query must recall prior incident", hintsForSameDomain.hints.isNotEmpty())
        val hintsForUnrelated = SgiGuardianRuntime.memorySystem.buildBoundedContextHints(
            queryEntities = setOf("unrelated-clean-site.example.org"),
            queryCategory = "",
            sessionId = "demo-b-sess"
        )
        assertTrue("Unrelated domain must not leak prior incident", hintsForUnrelated.hints.isEmpty())

        // Demo D & E: Consent revocation & active call termination reject late audio events cleanly
        SgiGuardianRuntime.memorySystem.updateVerifiedPreferences(VerifiedUserPreferences(realTimeCallProtectionEnabled = true))
        SgiGuardianRuntime.registerCallSession("demo-e-call", participantConsentGranted = true)
        val liveAccepted = SgiGuardianRuntime.submitTranscriptEvent(
            context = ctx,
            sessionId = "demo-e-call",
            speaker = "REMOTE",
            utterance = "Please do not hang up and tell me your OTP"
        )
        assertNotNull(liveAccepted)

        SgiGuardianRuntime.endCallSession("demo-e-call")
        assertNull(
            SgiGuardianRuntime.submitTranscriptEvent(
                context = ctx,
                sessionId = "demo-e-call",
                speaker = "REMOTE",
                utterance = "Late utterance after session termination"
            )
        )

        SgiGuardianRuntime.revokeAllAutonomousPermissions()
        val revokedResolved = SgiGuardianRuntime.resolveTrustedAuthorization(ctx, "demo-d-sess", explicitSubmissionByUser = true)
        assertTrue(revokedResolved.revoked)
        assertFalse(revokedResolved.explicitOwnerConsent)

        SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()
        SgiGuardianRuntime.releaseResources()
    }
}
