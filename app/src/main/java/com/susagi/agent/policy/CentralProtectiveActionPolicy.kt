package com.susagi.agent.policy

import com.susagi.agent.contracts.RegisteredEvidence
import com.susagi.intelligence.CanonicalSecurityAssessment
import com.susagi.safety.Risk

/**
 * Exact central protective action vocabulary (Directive 017 Part 15).
 */
enum class CentralActionType {
    SHOW_WARNING,
    WARN_USER,
    HOLD_NAVIGATION,
    BLOCK_NAVIGATION,
    PAUSE_CALL,
    RESUME_CALL,
    END_CALL,
    SEND_TRUSTED_ALERT,
    PLACE_TRUSTED_CONTACT_CALL,
    PREPARE_INCIDENT_REPORT
}

/**
 * Exact navigation / destination enforcement states (Directive 018 Part 19).
 * Never collapses Risk.HIGH into BLOCK_CONFIRMED without verified executor confirmation.
 */
enum class DestinationActionState {
    PROTECTION_RECOMMENDED,
    BLOCK_AUTHORIZED,
    BLOCK_REQUESTED,
    BLOCK_CONFIRMED,
    HELD_FOR_REVIEW,
    ALLOWED,
    FAILED,
    NOT_EXECUTED
}

data class AuthorizationContext(
    val explicitOwnerConsent: Boolean = false,
    val userConfirmedAction: Boolean = false,
    val sessionActive: Boolean = true,
    val protectionSettingEnabled: Boolean = false,
    val strictTerminationOptIn: Boolean = false,
    val automatedOutboundCallOptIn: Boolean = false,
    val recipientVerified: Boolean = false,
    val inspectSubmittedContentAllowed: Boolean = false,
    val analyzeCallAudioAllowed: Boolean = false,
    val retainIncidentEvidenceAllowed: Boolean = false,
    val pauseInAppCallAllowed: Boolean = false,
    val remoteInferenceAllowed: Boolean = false,
    val revoked: Boolean = false,
    val researchModeExperimental: Boolean = false
)

data class CentralActionRequest(
    val requestId: String,
    val incidentId: String,
    val sessionId: String,
    val actionType: CentralActionType,
    val evidenceIds: List<String>,
    val destinationOrRecipientRef: String? = null,
    val riskBand: Risk,
    val authorizationContext: AuthorizationContext,
    val expiresAtMs: Long,
    val idempotencyKey: String
)

data class CentralActionAuthorization(
    val authorized: Boolean,
    val boundRequestId: String,
    val boundIncidentId: String,
    val boundActionType: CentralActionType,
    val boundDestinationOrRecipient: String? = null,
    val reason: String,
    val requiresUserConfirmation: Boolean = false,
    val expiresAtMs: Long = Long.MAX_VALUE
)

data class BlockExecutionOutcome(
    val confirmedBlocked: Boolean,
    val executorMechanism: String,
    val details: String
)

/**
 * Navigation enforcement hook wired to Android navigation / WebView / SafeBrowsing layers.
 */
interface NavigationActionExecutor {
    fun executeDestinationAction(
        canonicalDestination: String,
        actionType: CentralActionType,
        authorization: CentralActionAuthorization
    ): BlockExecutionOutcome
}

data class DestinationActionRecord(
    val canonicalDestination: String,
    val assessment: CanonicalSecurityAssessment,
    val state: DestinationActionState,
    val authorization: CentralActionAuthorization,
    val details: String
)

/**
 * Thread-safe, independent authorization gate for all protective SGI actions (Directive 017 Part 15).
 * Models propose actions; ONLY this policy authorizes execution, bound strictly to the exact request.
 */
class CentralProtectiveActionPolicy(
    private val registeredEvidenceProvider: () -> List<RegisteredEvidence> = { emptyList() },
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val rateWindowMs: Long = 60_000L,
    private val maxActionsPerWindow: Int = 8
) {
    private val processedIdempotency = mutableMapOf<String, CentralActionAuthorization>()
    private val recentAuthorizationsMs = mutableListOf<Long>()

    @Synchronized
    fun authorize(request: CentralActionRequest): CentralActionAuthorization {
        processedIdempotency[request.idempotencyKey]?.let { prev ->
            return prev
        }

        val now = clockMs()
        fun finish(auth: Boolean, reason: String, confirm: Boolean = false): CentralActionAuthorization {
            val res = CentralActionAuthorization(
                authorized = auth,
                boundRequestId = request.requestId,
                boundIncidentId = request.incidentId,
                boundActionType = request.actionType,
                boundDestinationOrRecipient = request.destinationOrRecipientRef,
                reason = reason,
                requiresUserConfirmation = confirm,
                expiresAtMs = request.expiresAtMs
            )
            processedIdempotency[request.idempotencyKey] = res
            if (auth) recentAuthorizationsMs.add(now)
            return res
        }

        if (now > request.expiresAtMs) {
            return finish(false, "ACTION_REQUEST_EXPIRED")
        }
        val ctx = request.authorizationContext
        if (ctx.revoked) {
            return finish(false, "PERMISSION_REVOKED")
        }
        if (!ctx.sessionActive) {
            return finish(false, "SESSION_INACTIVE_OR_CLOSED")
        }
        if (request.evidenceIds.isEmpty()) {
            return finish(false, "MISSING_REGISTERED_EVIDENCE_IDS")
        }
        val knownIds = registeredEvidenceProvider().map { it.evidenceId }.toSet()
        if (knownIds.isNotEmpty() && request.evidenceIds.none { it in knownIds }) {
            return finish(false, "UNREGISTERED_EVIDENCE_REFERENCES")
        }

        recentAuthorizationsMs.removeAll { (now - it) > rateWindowMs }
        if (recentAuthorizationsMs.size >= maxActionsPerWindow) {
            return finish(false, "ACTION_RATE_LIMIT_EXCEEDED")
        }

        return when (request.actionType) {
            CentralActionType.SHOW_WARNING, CentralActionType.WARN_USER ->
                finish(true, "LOW_PRIVILEGE_WARNING_ALLOWED")

            CentralActionType.PREPARE_INCIDENT_REPORT ->
                finish(true, "AUTHORIZED_PREPARE_REVIEWABLE_DRAFT", confirm = true)

            else -> if (ctx.researchModeExperimental) {
                finish(false, "RESEARCH_MODE_SENSITIVE_AUTO_ACTIONS_DISABLED", confirm = true)
            } else when (request.actionType) {
                CentralActionType.HOLD_NAVIGATION, CentralActionType.BLOCK_NAVIGATION -> {
                    if (!ctx.explicitOwnerConsent || !ctx.protectionSettingEnabled) {
                        finish(false, "EXPLICIT_PROTECTION_CONSENT_REQUIRED", confirm = true)
                    } else if (request.destinationOrRecipientRef.isNullOrBlank()) {
                        finish(false, "CANONICAL_DESTINATION_REQUIRED")
                    } else if (request.riskBand != Risk.HIGH && request.riskBand != Risk.UNKNOWN) {
                        finish(false, "RISK_SUFFICIENCY_NOT_MET:${request.riskBand.name}")
                    } else {
                        finish(true, "AUTHORIZED_${request.actionType.name}")
                    }
                }

                CentralActionType.PAUSE_CALL -> {
                    if (!ctx.explicitOwnerConsent || !ctx.protectionSettingEnabled) {
                        finish(false, "EXPLICIT_CALL_PAUSE_CONSENT_REQUIRED", confirm = true)
                    } else if (request.riskBand != Risk.HIGH) {
                        finish(false, "PAUSE_REQUIRES_HIGH_RISK")
                    } else {
                        finish(true, "AUTHORIZED_PAUSE_CALL")
                    }
                }

                CentralActionType.RESUME_CALL -> {
                    if (!ctx.userConfirmedAction) {
                        finish(false, "USER_CONFIRMATION_REQUIRED_TO_RESUME", confirm = true)
                    } else {
                        finish(true, "AUTHORIZED_RESUME_CALL")
                    }
                }

                CentralActionType.END_CALL -> {
                    if (!ctx.explicitOwnerConsent || !ctx.protectionSettingEnabled || !ctx.strictTerminationOptIn) {
                        finish(false, "STRICT_CALL_TERMINATION_OPT_IN_REQUIRED", confirm = true)
                    } else if (request.riskBand != Risk.HIGH || request.evidenceIds.size < 2) {
                        finish(false, "STRICT_END_REQUIRES_CORROBORATED_MULTI_EVIDENCE")
                    } else {
                        finish(true, "AUTHORIZED_END_CALL")
                    }
                }

                CentralActionType.SEND_TRUSTED_ALERT -> {
                    if (!ctx.explicitOwnerConsent || !ctx.protectionSettingEnabled || !ctx.recipientVerified) {
                        finish(false, "TRUSTED_CONTACT_OPT_IN_AND_VERIFICATION_REQUIRED", confirm = true)
                    } else if (request.destinationOrRecipientRef.isNullOrBlank()) {
                        finish(false, "VERIFIED_RECIPIENT_ID_REQUIRED")
                    } else if (request.riskBand != Risk.HIGH) {
                        finish(false, "ALERT_REQUIRES_HIGH_RISK")
                    } else {
                        finish(true, "AUTHORIZED_SEND_TRUSTED_ALERT")
                    }
                }

                CentralActionType.PLACE_TRUSTED_CONTACT_CALL -> {
                    if (!ctx.explicitOwnerConsent || !ctx.automatedOutboundCallOptIn || !ctx.recipientVerified) {
                        finish(false, "OUTBOUND_CALL_SEPARATE_OPT_IN_REQUIRED", confirm = true)
                    } else if (request.destinationOrRecipientRef.isNullOrBlank() || request.riskBand != Risk.HIGH) {
                        finish(false, "VERIFIED_RECIPIENT_AND_CRITICAL_RISK_REQUIRED")
                    } else {
                        finish(true, "AUTHORIZED_PLACE_TRUSTED_CONTACT_CALL")
                    }
                }

                CentralActionType.SHOW_WARNING, CentralActionType.WARN_USER, CentralActionType.PREPARE_INCIDENT_REPORT ->
                    finish(true, "LOW_PRIVILEGE_ACTION_ALLOWED")
            }
        }
    }
}
