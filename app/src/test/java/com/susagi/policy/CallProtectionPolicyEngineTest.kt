package com.susagi.policy

import com.susagi.safety.Risk
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CallProtectionPolicyEngineTest {

    private class FakeMediaController(
        var micMuted: Boolean = false,
        var speakerphone: Boolean = true
    ) : RtcMediaController {
        var pauseCount = 0
        var restoreCount = 0
        var terminateCount = 0

        override fun captureSnapshot() = AudioControlSnapshot(micMuted, speakerphone)
        override fun pauseMediaStream() {
            pauseCount++
            micMuted = true
            speakerphone = false
        }

        override fun restoreMediaStream(snapshot: AudioControlSnapshot) {
            restoreCount++
            micMuted = snapshot.previousMicMuted
            speakerphone = snapshot.previousSpeakerphone
        }

        override fun terminateCallStream() {
            terminateCount++
        }
    }

    private fun highRiskAssessment() = PolicyAssessmentSummary(
        threatCategory = "Digital Arrest Coercion",
        riskBand = Risk.HIGH,
        detectedEvidence = listOf("[ARREST] Digital arrest coercion", "[OTP] Requested OTP disclosure"),
        explanation = "Caller demanded transfer under fake digital arrest threat."
    )

    @Test
    fun `default disabled autonomous config emits CAUTION without altering media stream`() {
        val media = FakeMediaController(micMuted = false, speakerphone = true)
        val engine = CallProtectionPolicyEngine(ProtectionPolicyConfig(), media)

        val decision = engine.evaluate(PolicySignalInput(highRiskAssessment(), corroboratedEvidenceCount = 2))
        assertEquals(ProtectionPolicyState.CAUTION, decision.state)
        assertEquals(0, media.pauseCount)
        assertEquals(0, media.terminateCount)
        assertNotNull(decision.warningBannerText)
    }

    @Test
    fun `pause restores pre-pause mute and speakerphone state when user continues`() {
        val media = FakeMediaController(micMuted = false, speakerphone = true)
        val engine = CallProtectionPolicyEngine(
            ProtectionPolicyConfig(enableAutonomousIntervention = true, strictAutoTerminationOptIn = false),
            media
        )

        val paused = engine.evaluate(PolicySignalInput(highRiskAssessment(), corroboratedEvidenceCount = 1))
        assertEquals(ProtectionPolicyState.PAUSED_FOR_SAFETY, paused.state)
        assertEquals(1, media.pauseCount)
        assertTrue(media.micMuted)
        assertFalse(media.speakerphone)

        val continued = engine.onUserContinue()
        assertEquals(ProtectionPolicyState.USER_CONTINUED, continued)
        assertEquals(1, media.restoreCount)
        assertFalse(media.micMuted)
        assertTrue(media.speakerphone)
    }

    @Test
    fun `auto termination requires explicit strict opt-in, rejects LLM-score-only and emergency calls`() {
        val media = FakeMediaController()
        val strictEngine = CallProtectionPolicyEngine(
            ProtectionPolicyConfig(enableAutonomousIntervention = true, strictAutoTerminationOptIn = true),
            media
        )

        // Emergency number must never be paused or terminated
        val emergencyDecision = strictEngine.evaluate(
            PolicySignalInput(highRiskAssessment(), corroboratedEvidenceCount = 3, peerNumberOrChannel = "112")
        )
        assertEquals(ProtectionPolicyState.MONITORING, emergencyDecision.state)
        assertEquals(0, media.terminateCount)

        // LLM numeric score without deterministic evidence must NOT terminate
        val llmOnly = strictEngine.evaluate(
            PolicySignalInput(highRiskAssessment(), corroboratedEvidenceCount = 3, llmNumericalScoreOnly = true)
        )
        assertFalse(llmOnly.state == ProtectionPolicyState.TERMINATED_BY_POLICY)
        assertEquals(0, media.terminateCount)

        // Uncertain transcript must NOT terminate
        val uncertain = strictEngine.evaluate(
            PolicySignalInput(highRiskAssessment(), corroboratedEvidenceCount = 3, hasUncertainTranscript = true)
        )
        assertFalse(uncertain.state == ProtectionPolicyState.TERMINATED_BY_POLICY)
        assertEquals(0, media.terminateCount)

        // Corroborated critical evidence + strict opt-in terminates and creates reviewable draft
        val terminated = strictEngine.evaluate(
            PolicySignalInput(highRiskAssessment(), corroboratedEvidenceCount = 2, peerNumberOrChannel = "room_test")
        )
        assertEquals(ProtectionPolicyState.TERMINATED_BY_POLICY, terminated.state)
        assertEquals(1, media.terminateCount)
        assertTrue(terminated.trustedContactAuthorized)
        assertTrue(terminated.cybercrimeDraft?.submissionChannelNotice?.contains("USER_REVIEW_REQUIRED") == true)
    }

    @Test
    fun `trusted contact dispatch records genuine delivery failure instead of faking success`() = runBlocking {
        val engine = CallProtectionPolicyEngine(
            ProtectionPolicyConfig(enableAutonomousIntervention = true, strictAutoTerminationOptIn = true),
            FakeMediaController()
        )
        val decision = engine.evaluate(PolicySignalInput(highRiskAssessment(), corroboratedEvidenceCount = 2))

        val unconfigured = engine.dispatchTrustedContactAlert(decision, "", object : TrustedContactTransport {
            override suspend fun sendAlert(payload: TrustedContactDispatchPayload) =
                TrustedContactDeliveryOutcome.SentVerified("msg_1")
        })
        assertTrue(unconfigured is TrustedContactDeliveryOutcome.BlockedUnconfigured)

        val transportFailure = engine.dispatchTrustedContactAlert(decision, "+919999900000", object : TrustedContactTransport {
            override suspend fun sendAlert(payload: TrustedContactDispatchPayload) =
                TrustedContactDeliveryOutcome.Failed("HTTP 503 downstream push unconfigured")
        })
        assertTrue(transportFailure is TrustedContactDeliveryOutcome.Failed)

        val delivered = engine.dispatchTrustedContactAlert(decision, "+919999900000", object : TrustedContactTransport {
            override suspend fun sendAlert(payload: TrustedContactDispatchPayload) =
                TrustedContactDeliveryOutcome.SentVerified("fcm_abc123")
        })
        assertEquals("fcm_abc123", (delivered as TrustedContactDeliveryOutcome.SentVerified).providerMessageId)
    }
}
