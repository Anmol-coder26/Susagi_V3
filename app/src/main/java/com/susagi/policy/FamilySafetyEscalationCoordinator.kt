package com.susagi.policy

import android.content.Context
import android.content.Intent
import com.guardian.app.FamilyAlertDetailActivity
import com.guardian.app.protect.advanced.ConsentStatus
import com.guardian.app.protect.advanced.TrustedContactManager
import com.susagi.agent.orchestration.SgiGuardianRuntime
import com.susagi.agent.policy.AuthorizationContext
import com.susagi.agent.policy.CentralActionRequest
import com.susagi.agent.policy.CentralActionType
import com.susagi.agent.policy.CentralProtectiveActionPolicy
import com.susagi.intelligence.CanonicalInputType
import com.susagi.safety.Risk
import java.util.UUID

enum class FamilyEscalationState {
    NOT_NEEDED,
    RECOMMENDED_UNCONFIGURED_CONTACT,
    AWAITING_EXPLICIT_AUTHORIZATION,
    READY_FOR_AUTHORIZED_DISPATCH,
    DISPATCHED,
    BLOCKED_BY_POLICY
}

data class FamilySafetyEscalationProposal(
    val incidentId: String,
    val sessionId: String,
    val channel: CanonicalInputType,
    val riskScore: Int,
    val threatCategory: String,
    val evidenceItems: List<String>,
    val correlatedHints: List<String>,
    val uncertaintyNote: String,
    val recipientId: String,
    val recipientDisplayName: String,
    val recipientVerified: Boolean,
    val ownerOptInEnabled: Boolean,
    val authorizationReason: String,
    val state: FamilyEscalationState
)

/**
 * Shared Family Safety escalation coordinator (Directive 025 Phase 2).
 * Evaluates cross-channel evidence & risk thresholds, preserves strict explicit owner
 * authorization via [CentralProtectiveActionPolicy], and routes user-confirmed dispatches
 * through [SgiGuardianRuntime.getCommunicationGateway].
 */
object FamilySafetyEscalationCoordinator {

    fun buildEscalationRecommendation(
        context: Context?,
        sessionId: String,
        channel: CanonicalInputType,
        riskScore: Int,
        threatCategory: String,
        evidence: List<String>,
        correlatedHints: List<String>,
        uncertaintyNote: String = "Offline inspection; independent verification recommended.",
        incidentId: String = "fam-${UUID.randomUUID().toString().take(8)}",
        policy: CentralProtectiveActionPolicy = CentralProtectiveActionPolicy()
    ): FamilySafetyEscalationProposal {
        val tc = context?.let { runCatching { TrustedContactManager.load(it) }.getOrNull() }
        val prefs = SgiGuardianRuntime.memorySystem.getVerifiedPreferences()
        val hasVerifiedContact = tc != null &&
            tc.enabled &&
            tc.phone.isNotBlank() &&
            tc.consentStatus == ConsentStatus.VERIFIED
        val ownerOptIn = (tc?.ownerOptIn == true) || prefs.trustedContactAlertsEnabled
        val escalated = riskScore >= 75 || (riskScore >= 60 && correlatedHints.isNotEmpty())

        if (!escalated) {
            return FamilySafetyEscalationProposal(
                incidentId = incidentId,
                sessionId = sessionId,
                channel = channel,
                riskScore = riskScore,
                threatCategory = threatCategory,
                evidenceItems = evidence.distinct(),
                correlatedHints = correlatedHints.distinct(),
                uncertaintyNote = uncertaintyNote,
                recipientId = tc?.phone.orEmpty(),
                recipientDisplayName = tc?.name.orEmpty(),
                recipientVerified = hasVerifiedContact,
                ownerOptInEnabled = ownerOptIn,
                authorizationReason = "RISK_BELOW_ESCALATION_THRESHOLD",
                state = FamilyEscalationState.NOT_NEEDED
            )
        }

        if (!hasVerifiedContact) {
            return FamilySafetyEscalationProposal(
                incidentId = incidentId,
                sessionId = sessionId,
                channel = channel,
                riskScore = riskScore,
                threatCategory = threatCategory,
                evidenceItems = evidence.distinct(),
                correlatedHints = correlatedHints.distinct(),
                uncertaintyNote = uncertaintyNote,
                recipientId = tc?.phone.orEmpty(),
                recipientDisplayName = tc?.name.orEmpty(),
                recipientVerified = false,
                ownerOptInEnabled = ownerOptIn,
                authorizationReason = "TRUSTED_CONTACT_NOT_VERIFIED",
                state = FamilyEscalationState.RECOMMENDED_UNCONFIGURED_CONTACT
            )
        }

        val authCheck = policy.authorize(
            CentralActionRequest(
                requestId = "$incidentId-fam-preview",
                incidentId = incidentId,
                sessionId = sessionId,
                actionType = CentralActionType.SEND_TRUSTED_ALERT,
                evidenceIds = listOf("ev-fam-${incidentId.take(6)}"),
                destinationOrRecipientRef = tc!!.phone,
                riskBand = Risk.HIGH,
                authorizationContext = AuthorizationContext(
                    explicitOwnerConsent = ownerOptIn,
                    userConfirmedAction = false,
                    sessionActive = SgiGuardianRuntime.isSessionActive(sessionId),
                    protectionSettingEnabled = true,
                    recipientVerified = true
                ),
                expiresAtMs = System.currentTimeMillis() + 60_000L,
                idempotencyKey = "$incidentId:preview"
            )
        )

        val state = when {
            authCheck.authorized -> FamilyEscalationState.READY_FOR_AUTHORIZED_DISPATCH
            ownerOptIn -> FamilyEscalationState.AWAITING_EXPLICIT_AUTHORIZATION
            else -> FamilyEscalationState.AWAITING_EXPLICIT_AUTHORIZATION
        }

        return FamilySafetyEscalationProposal(
            incidentId = incidentId,
            sessionId = sessionId,
            channel = channel,
            riskScore = riskScore,
            threatCategory = threatCategory,
            evidenceItems = evidence.distinct(),
            correlatedHints = correlatedHints.distinct(),
            uncertaintyNote = uncertaintyNote,
            recipientId = tc.phone,
            recipientDisplayName = tc.name.ifBlank { "Trusted Contact" },
            recipientVerified = true,
            ownerOptInEnabled = ownerOptIn,
            authorizationReason = authCheck.reason,
            state = state
        )
    }

    suspend fun executeUserAuthorizedEscalation(
        proposal: FamilySafetyEscalationProposal,
        explicitUserConfirmation: Boolean,
        evidenceIds: List<String> = listOf("ev-fam-${proposal.incidentId.take(8)}"),
        policy: CentralProtectiveActionPolicy = CentralProtectiveActionPolicy()
    ): Pair<FamilyEscalationState, CommunicationExecutionOutcome?> {
        if (!explicitUserConfirmation || proposal.recipientId.isBlank() || !proposal.recipientVerified) {
            return FamilyEscalationState.BLOCKED_BY_POLICY to null
        }

        val auth = policy.authorize(
            CentralActionRequest(
                requestId = "${proposal.incidentId}-fam-dispatch",
                incidentId = proposal.incidentId,
                sessionId = proposal.sessionId,
                actionType = CentralActionType.SEND_TRUSTED_ALERT,
                evidenceIds = evidenceIds,
                destinationOrRecipientRef = proposal.recipientId,
                riskBand = Risk.HIGH,
                authorizationContext = AuthorizationContext(
                    explicitOwnerConsent = true,
                    userConfirmedAction = true,
                    sessionActive = SgiGuardianRuntime.isSessionActive(proposal.sessionId),
                    protectionSettingEnabled = true,
                    recipientVerified = proposal.recipientVerified,
                    researchModeExperimental = false
                ),
                expiresAtMs = System.currentTimeMillis() + 60_000L,
                idempotencyKey = "${proposal.incidentId}:${proposal.sessionId}:SEND_TRUSTED_ALERT"
            )
        )
        if (!auth.authorized) {
            return FamilyEscalationState.BLOCKED_BY_POLICY to null
        }

        val outcome = SgiGuardianRuntime.getCommunicationGateway().executeAuthorizedAction(
            CommunicationExecutionRequest(
                incidentId = proposal.incidentId,
                sessionId = proposal.sessionId,
                actionType = CommunicationActionType.SEND_TRUSTED_ALERT,
                authorizationBinding = auth,
                evidenceReferences = evidenceIds,
                expiryMs = auth.expiresAtMs,
                idempotencyKey = "${proposal.incidentId}:comm:alert",
                redactedSummary = "SuSagi Alert (${proposal.channel.name}): ${proposal.threatCategory} [score=${proposal.riskScore}%]",
                recipientOrRoomRef = proposal.recipientId
            )
        )
        val newState = if (outcome.smsDeliveryState in setOf(
                AlertDeliveryLifecycleState.SENT,
                AlertDeliveryLifecycleState.PROVIDER_ACCEPTED,
                AlertDeliveryLifecycleState.DELIVERED,
                AlertDeliveryLifecycleState.QUEUED,
                AlertDeliveryLifecycleState.PREPARED
            )
        ) {
            FamilyEscalationState.DISPATCHED
        } else {
            FamilyEscalationState.BLOCKED_BY_POLICY
        }
        return newState to outcome
    }

    fun buildFamilyAlertIntent(
        context: Context,
        proposal: FamilySafetyEscalationProposal,
        callerOrSource: String,
        snippet: String
    ): Intent = Intent(context, FamilyAlertDetailActivity::class.java).apply {
        flags = Intent.FLAG_ACTIVITY_NEW_TASK
        putExtra("protected_user", "Protected Owner")
        putExtra("risk_score", proposal.riskScore)
        putExtra("scam_type", proposal.threatCategory)
        putExtra("caller_number", callerOrSource.ifBlank { proposal.channel.name })
        putExtra("transcript_summary", snippet.take(400))
        putExtra("alert_type", "sgi_${proposal.channel.name.lowercase()}_escalation")
        putExtra("incident_id", proposal.incidentId)
        putExtra("session_id", proposal.sessionId)
        putStringArrayListExtra("evidence_items", ArrayList(proposal.evidenceItems.take(8)))
        putStringArrayListExtra("correlated_hints", ArrayList(proposal.correlatedHints.take(5)))
        putExtra("uncertainty_note", proposal.uncertaintyNote)
        putExtra("authorization_status", proposal.authorizationReason)
        putExtra("recipient_name", proposal.recipientDisplayName)
        putExtra("recipient_phone", proposal.recipientId)
    }
}
