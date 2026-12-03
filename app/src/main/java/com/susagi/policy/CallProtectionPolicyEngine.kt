package com.susagi.policy

import com.susagi.safety.Risk

/**
 * Work Package E: Deterministic protective-action policy state machine for in-app call defense.
 * Autonomous interventions stay disabled by default until runtime verification and explicit user opt-in.
 */
enum class ProtectionPolicyState {
    MONITORING,
    CAUTION,
    PAUSED_FOR_SAFETY,
    USER_CONTINUED,
    TERMINATED_BY_USER,
    TERMINATED_BY_POLICY
}

data class AudioControlSnapshot(
    val previousMicMuted: Boolean,
    val previousSpeakerphone: Boolean
)

interface RtcMediaController {
    fun captureSnapshot(): AudioControlSnapshot
    fun pauseMediaStream()
    fun restoreMediaStream(snapshot: AudioControlSnapshot)
    fun terminateCallStream()
}

data class ProtectionPolicyConfig(
    val enableAutonomousIntervention: Boolean = false,
    val strictAutoTerminationOptIn: Boolean = false
)

data class PolicyAssessmentSummary(
    val threatCategory: String,
    val riskBand: Risk,
    val detectedEvidence: List<String>,
    val explanation: String
)

data class PolicySignalInput(
    val assessment: PolicyAssessmentSummary,
    val corroboratedEvidenceCount: Int,
    val hasUncertainTranscript: Boolean = false,
    val llmNumericalScoreOnly: Boolean = false,
    val peerNumberOrChannel: String? = null
)

data class PolicyDecision(
    val state: ProtectionPolicyState,
    val warningBannerText: String? = null,
    val explanationText: String? = null,
    val trustedContactAuthorized: Boolean = false,
    val cybercrimeDraft: CybercrimeIncidentDraft? = null
)

data class TrustedContactDispatchPayload(
    val recipientId: String,
    val threatCategory: String,
    val detectedSignals: List<String>,
    val safeSummary: String
)

sealed class TrustedContactDeliveryOutcome {
    data class SentVerified(val providerMessageId: String) : TrustedContactDeliveryOutcome()
    data class Failed(val reason: String) : TrustedContactDeliveryOutcome()
    data class BlockedUnconfigured(val reason: String) : TrustedContactDeliveryOutcome()
}

interface TrustedContactTransport {
    suspend fun sendAlert(payload: TrustedContactDispatchPayload): TrustedContactDeliveryOutcome
}

data class CybercrimeIncidentDraft(
    val threatCategory: String,
    val detectedEvidence: List<String>,
    val callerOrChannelHint: String,
    val summaryForUserReview: String,
    val submissionChannelNotice: String =
        "USER_REVIEW_REQUIRED: Inspect before submitting via official cybercrime.gov.in or helpline 1930. Automatic submission is disabled."
)

class CallProtectionPolicyEngine(
    private val config: ProtectionPolicyConfig = ProtectionPolicyConfig(),
    private val mediaController: RtcMediaController? = null
) {
    private val emergencyNumbers = setOf("100", "101", "102", "108", "112", "181", "1098", "1930", "911", "999")

    var currentState: ProtectionPolicyState = ProtectionPolicyState.MONITORING
        private set

    private var savedSnapshot: AudioControlSnapshot? = null

    fun isEmergencyCommunication(peerNumberOrChannel: String?): Boolean {
        val digitsOnly = peerNumberOrChannel.orEmpty().filter { it.isDigit() }
        return digitsOnly in emergencyNumbers
    }

    fun evaluate(input: PolicySignalInput): PolicyDecision {
        if (currentState == ProtectionPolicyState.TERMINATED_BY_USER ||
            currentState == ProtectionPolicyState.TERMINATED_BY_POLICY
        ) {
            return PolicyDecision(state = currentState)
        }

        if (isEmergencyCommunication(input.peerNumberOrChannel)) {
            currentState = ProtectionPolicyState.MONITORING
            return PolicyDecision(
                state = ProtectionPolicyState.MONITORING,
                explanationText = "Emergency communication protected from automated pause or termination."
            )
        }

        val hasDeterministicHighRisk =
            input.assessment.riskBand == Risk.HIGH &&
                !input.llmNumericalScoreOnly &&
                input.corroboratedEvidenceCount >= 1 &&
                !input.hasUncertainTranscript

        val hasCriticalCorroboratedRisk =
            hasDeterministicHighRisk && input.corroboratedEvidenceCount >= 2

        // E3: Automatic termination requires explicit strict opt-in + autonomous enable + >=2 corroborated signals + non-uncertain transcript
        if (config.enableAutonomousIntervention &&
            config.strictAutoTerminationOptIn &&
            hasCriticalCorroboratedRisk &&
            currentState != ProtectionPolicyState.USER_CONTINUED
        ) {
            mediaController?.terminateCallStream()
            savedSnapshot = null
            currentState = ProtectionPolicyState.TERMINATED_BY_POLICY
            val draft = buildIncidentDraft(input)
            return PolicyDecision(
                state = currentState,
                warningBannerText = "Call terminated under Strict Protection Policy: ${input.assessment.threatCategory}",
                explanationText = input.assessment.explanation,
                trustedContactAuthorized = true,
                cybercrimeDraft = draft
            )
        }

        // E2: Temporary pause on corroborated high-risk evidence when autonomous intervention is enabled
        if (config.enableAutonomousIntervention &&
            hasDeterministicHighRisk &&
            currentState != ProtectionPolicyState.USER_CONTINUED
        ) {
            if (savedSnapshot == null && mediaController != null) {
                savedSnapshot = mediaController.captureSnapshot()
                mediaController.pauseMediaStream()
            }
            currentState = ProtectionPolicyState.PAUSED_FOR_SAFETY
            return PolicyDecision(
                state = currentState,
                warningBannerText = "Media paused for safety inspection: ${input.assessment.threatCategory}",
                explanationText = input.assessment.explanation,
                trustedContactAuthorized = hasCriticalCorroboratedRisk,
                cybercrimeDraft = buildIncidentDraft(input)
            )
        }

        // E1: Caution / clear non-technical warning on corroborated suspicious or high-risk evidence without forced media cutoff
        if (input.assessment.riskBand == Risk.HIGH || input.assessment.riskBand == Risk.REVIEW) {
            if (currentState != ProtectionPolicyState.USER_CONTINUED) {
                currentState = ProtectionPolicyState.CAUTION
            }
            return PolicyDecision(
                state = currentState,
                warningBannerText = "Warning: ${input.assessment.threatCategory}. Do not share OTP or transfer money.",
                explanationText = input.assessment.explanation,
                trustedContactAuthorized = hasCriticalCorroboratedRisk,
                cybercrimeDraft = if (input.assessment.riskBand == Risk.HIGH) buildIncidentDraft(input) else null
            )
        }

        return PolicyDecision(state = currentState)
    }

    fun onUserContinue(): ProtectionPolicyState {
        if (currentState == ProtectionPolicyState.PAUSED_FOR_SAFETY) {
            savedSnapshot?.let { snap ->
                mediaController?.restoreMediaStream(snap)
            }
            savedSnapshot = null
        }
        currentState = ProtectionPolicyState.USER_CONTINUED
        return currentState
    }

    fun onUserTerminate(): ProtectionPolicyState {
        mediaController?.terminateCallStream()
        savedSnapshot = null
        currentState = ProtectionPolicyState.TERMINATED_BY_USER
        return currentState
    }

    suspend fun dispatchTrustedContactAlert(
        decision: PolicyDecision,
        authorizedRecipientId: String?,
        transport: TrustedContactTransport
    ): TrustedContactDeliveryOutcome {
        if (!decision.trustedContactAuthorized) {
            return TrustedContactDeliveryOutcome.BlockedUnconfigured("Policy has not authorized a Trusted Contact alert for this evidence state.")
        }
        val recipient = authorizedRecipientId?.trim().orEmpty()
        if (recipient.isEmpty()) {
            return TrustedContactDeliveryOutcome.BlockedUnconfigured("No authorized test Trusted Contact recipient configured.")
        }
        val draft = decision.cybercrimeDraft
            ?: return TrustedContactDeliveryOutcome.BlockedUnconfigured("Missing evidence draft for Trusted Contact alert.")
        return transport.sendAlert(
            TrustedContactDispatchPayload(
                recipientId = recipient,
                threatCategory = draft.threatCategory,
                detectedSignals = draft.detectedEvidence,
                safeSummary = draft.summaryForUserReview
            )
        )
    }

    private fun buildIncidentDraft(input: PolicySignalInput): CybercrimeIncidentDraft {
        return CybercrimeIncidentDraft(
            threatCategory = input.assessment.threatCategory,
            detectedEvidence = input.assessment.detectedEvidence,
            callerOrChannelHint = input.peerNumberOrChannel ?: "In-App Call Session",
            summaryForUserReview = input.assessment.explanation
        )
    }
}
