package com.susagi.intelligence

import com.susagi.audio.AudioSource
import com.susagi.policy.PolicyAssessmentSummary
import com.susagi.policy.PolicySignalInput
import com.susagi.safety.Risk
import com.susagi.safety.SafetyBarrier
import java.util.Locale

enum class EscalationStage {
    IDENTITY_CLAIM,
    ARTIFICIAL_URGENCY,
    CREDENTIAL_OR_PAYMENT_DEMAND,
    SECRECY_OR_ISOLATION
}

data class SessionTranscriptTurn(
    val sessionId: String,
    val speaker: AudioSource,
    val participantId: String? = null,
    val sequenceNumber: Long,
    val timestampMs: Long,
    val text: String,
    val transcriptConfidence: Float = 1.0f,
    val hasAudioDiscontinuity: Boolean = false
)

data class ConversationProgressionResult(
    val sessionId: String,
    val stagesObserved: Set<EscalationStage>,
    val uniqueCorroboratingSignals: Int,
    val riskBand: Risk,
    val isSuspicionOnly: Boolean,
    val hasUncertainTranscript: Boolean,
    val summaryExplanation: String,
    val recommendedPolicyInput: PolicySignalInput
)

/**
 * Shared contract binding AI / CallProtectionPolicyEngine cleanly to Harsh's Agora RTC executor (Directive 017 Part 18).
 * Never reports PAUSED / TERMINATED until the RTC executor confirms actual media state.
 */
enum class RtcInterventionAckStatus {
    REQUESTED,
    CONFIRMED_MEDIA_PAUSED,
    CONFIRMED_MEDIA_RESUMED,
    CONFIRMED_CALL_TERMINATED,
    ACTION_FAILED,
    CANCELLED
}

data class RtcInterventionConfirmation(
    val incidentId: String,
    val sessionId: String,
    val status: RtcInterventionAckStatus,
    val localMicStopped: Boolean = false,
    val remoteAudioMuted: Boolean = false,
    val rtcSessionEnded: Boolean = false,
    val errorReason: String? = null
)

interface RtcInterventionBridge {
    fun requestPause(incidentId: String, sessionId: String): RtcInterventionConfirmation
    fun requestResume(incidentId: String, sessionId: String): RtcInterventionConfirmation
    fun requestTerminate(incidentId: String, sessionId: String): RtcInterventionConfirmation
    fun cancelPendingIntervention(incidentId: String, sessionId: String): RtcInterventionConfirmation
}

/**
 * Event-driven live conversation intelligence analyzer (Directive 017 Parts 16-17).
 * Rejects stale sessions, deduplicates repeated turns so identical phrases never double-count,
 * respects transcription uncertainty/discontinuity, and pairs with EducationalContentDetector.
 */
class ConversationProgressionAnalyzer(private var activeSessionId: String) {
    private val seenNormalizedRemoteTurns = mutableSetOf<String>()
    private val stagesObserved = mutableSetOf<EscalationStage>()
    private val distinctEvidence = mutableSetOf<String>()

    @Synchronized
    fun resetForSession(sessionId: String) {
        activeSessionId = sessionId
        seenNormalizedRemoteTurns.clear()
        stagesObserved.clear()
        distinctEvidence.clear()
    }

    @Synchronized
    fun ingestTurn(turn: SessionTranscriptTurn, peerNumberOrChannel: String? = null): ConversationProgressionResult {
        if (turn.sessionId != activeSessionId) {
            return ConversationProgressionResult(
                sessionId = activeSessionId,
                stagesObserved = emptySet(),
                uniqueCorroboratingSignals = 0,
                riskBand = Risk.LOW,
                isSuspicionOnly = true,
                hasUncertainTranscript = true,
                summaryExplanation = "Rejected stale transcript turn belonging to session '${turn.sessionId}'.",
                recommendedPolicyInput = PolicySignalInput(
                    assessment = PolicyAssessmentSummary("stale_session", Risk.LOW, emptyList(), "Stale session ignored."),
                    corroboratedEvidenceCount = 0,
                    hasUncertainTranscript = true,
                    peerNumberOrChannel = peerNumberOrChannel
                )
            )
        }

        val norm = turn.text.lowercase(Locale.ROOT).replace(Regex("""\s+"""), " ").trim()
        val uncertain = turn.transcriptConfidence < 0.55f || turn.hasAudioDiscontinuity || norm.split(" ").size < 4

        // Do not analyze educational benign explanations as active caller extortion
        if (EducationalContentDetector.isEducationalOrAnalysis(turn.text)) {
            return ConversationProgressionResult(
                sessionId = activeSessionId,
                stagesObserved = stagesObserved.toSet(),
                uniqueCorroboratingSignals = distinctEvidence.size,
                riskBand = Risk.LOW,
                isSuspicionOnly = false,
                hasUncertainTranscript = uncertain,
                summaryExplanation = "Educational/advisory context detected.",
                recommendedPolicyInput = PolicySignalInput(
                    assessment = PolicyAssessmentSummary("educational_context", Risk.LOW, emptyList(), "Educational context."),
                    corroboratedEvidenceCount = 0,
                    hasUncertainTranscript = uncertain,
                    peerNumberOrChannel = peerNumberOrChannel
                )
            )
        }

        // Detect retractions/contradictions cleanly without forcing false alarm
        val hasRetractionCue = listOf("just kidding", "mazak", "ignore that", "wrong number", "गलती से", "मजाक").any { it in norm }

        // Only deduplicated remote/mixed utterances advance scam escalation stages
        val isNewUtterance = turn.speaker != AudioSource.LOCAL && seenNormalizedRemoteTurns.add(norm)
        if (isNewUtterance && !uncertain && !hasRetractionCue) {
            if (listOf("bank", "sbi", "hdfc", "icici", "police", "cbi", "trai", "customs", "सीबीआई", "पुलिस", "रकम").any { it in norm }) {
                if (stagesObserved.add(EscalationStage.IDENTITY_CLAIM)) distinctEvidence.add("unverified_authority_identity_claim")
            }
            if (listOf("immediately", "urgent", "right now", "tonight", "minutes", "तुरंत", "abhi", "turant").any { it in norm }) {
                if (stagesObserved.add(EscalationStage.ARTIFICIAL_URGENCY)) distinctEvidence.add("artificial_urgency_pressure")
            }
            val assessment = SafetyBarrier.analyzeMessageSync(turn.text)
            if (assessment.risk == Risk.HIGH) {
                stagesObserved.add(EscalationStage.CREDENTIAL_OR_PAYMENT_DEMAND)
                assessment.evidence.forEach { distinctEvidence.add(it.id.name) }
            }
            if (listOf("do not tell", "do not hang up", "keep secret", "kisi ko mat batana", "फोन मत काटना", "mat batao").any { it in norm }) {
                if (stagesObserved.add(EscalationStage.SECRECY_OR_ISOLATION)) distinctEvidence.add("secrecy_isolation_demand")
            }
        }

        val hasCredentialOrDemand = EscalationStage.CREDENTIAL_OR_PAYMENT_DEMAND in stagesObserved
        val riskBand = when {
            uncertain && distinctEvidence.isEmpty() -> Risk.UNKNOWN
            hasCredentialOrDemand && distinctEvidence.size >= 2 -> Risk.HIGH
            stagesObserved.size >= 2 -> Risk.REVIEW
            else -> Risk.LOW
        }
        val isSuspicion = riskBand != Risk.HIGH
        val summary = if (distinctEvidence.isEmpty()) {
            "No confirmed escalation cues across active session."
        } else {
            "Observed escalation stages=${stagesObserved.joinToString()} (${distinctEvidence.size} unique indicators)."
        }

        return ConversationProgressionResult(
            sessionId = activeSessionId,
            stagesObserved = stagesObserved.toSet(),
            uniqueCorroboratingSignals = distinctEvidence.size,
            riskBand = riskBand,
            isSuspicionOnly = isSuspicion,
            hasUncertainTranscript = uncertain,
            summaryExplanation = summary,
            recommendedPolicyInput = PolicySignalInput(
                assessment = PolicyAssessmentSummary(
                    threatCategory = if (hasCredentialOrDemand) "live_call_coercion_progression" else "conversation_caution",
                    riskBand = riskBand,
                    detectedEvidence = distinctEvidence.toList(),
                    explanation = summary
                ),
                corroboratedEvidenceCount = distinctEvidence.size,
                hasUncertainTranscript = uncertain,
                llmNumericalScoreOnly = false,
                peerNumberOrChannel = peerNumberOrChannel
            )
        )
    }
}
