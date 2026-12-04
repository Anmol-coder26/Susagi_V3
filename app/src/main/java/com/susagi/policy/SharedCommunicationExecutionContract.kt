package com.susagi.policy

import com.susagi.agent.policy.CentralActionAuthorization
import com.susagi.agent.policy.CentralActionType
import com.susagi.intelligence.RtcInterventionAckStatus
import com.susagi.intelligence.RtcInterventionBridge
import java.util.UUID

enum class CommunicationActionType {
    TRUSTED_CONTACT_SMS,
    PROTECTIVE_OUTBOUND_CALL,
    CALL_INTERVENTION_WARNING,
    CALL_SESSION_TERMINATE
}

/**
 * Shared Communication & RTC Execution Contract exported cleanly for downstream communication executors
 * (Harsh's VoiceCallManager / TrustedContactAlertSender) without altering Harsh-owned files (Directive 019 §15 / Directive 020 §§22-25).
 */
data class CommunicationExecutionRequest(
    val contractVersion: String = CONTRACT_VERSION,
    val actionId: String = "comm-${UUID.randomUUID().toString().take(8)}",
    val incidentId: String,
    val sessionId: String,
    val actionType: CommunicationActionType,
    val authorizationBinding: CentralActionAuthorization,
    val evidenceReferences: List<String>,
    val expiryMs: Long,
    val idempotencyKey: String,
    val redactedSummary: String,
    val recipientOrRoomRef: String
) {
    fun isValidForExecution(nowMs: Long = System.currentTimeMillis()): Boolean {
        if (!authorizationBinding.authorized) return false
        if (nowMs > expiryMs || nowMs > authorizationBinding.expiresAtMs) return false
        if (authorizationBinding.boundIncidentId != incidentId) return false
        if (evidenceReferences.isEmpty()) return false
        if (recipientOrRoomRef.isBlank() || idempotencyKey.isBlank()) return false
        if (authorizationBinding.boundDestinationOrRecipient != null &&
            authorizationBinding.boundDestinationOrRecipient != recipientOrRoomRef
        ) {
            return false
        }
        val expectedAction = when (actionType) {
            CommunicationActionType.TRUSTED_CONTACT_SMS -> CentralActionType.SEND_TRUSTED_ALERT
            CommunicationActionType.PROTECTIVE_OUTBOUND_CALL -> CentralActionType.PLACE_TRUSTED_CONTACT_CALL
            CommunicationActionType.CALL_INTERVENTION_WARNING -> CentralActionType.PAUSE_CALL
            CommunicationActionType.CALL_SESSION_TERMINATE -> CentralActionType.END_CALL
        }
        return authorizationBinding.boundActionType == expectedAction
    }

    companion object {
        const val CONTRACT_VERSION = "1.0.0"
    }
}

data class CommunicationExecutionOutcome(
    val actionId: String,
    val idempotencyKey: String,
    val state: AlertDeliveryLifecycleState,
    val providerReferenceId: String? = null,
    val failureReason: String? = null,
    val executedAtMs: Long = System.currentTimeMillis()
)

interface CommunicationExecutionGateway {
    suspend fun executeAuthorizedAction(request: CommunicationExecutionRequest): CommunicationExecutionOutcome
}

/**
 * Canonical bridge connecting [GuardianAgentOrchestrator] / [SgiGuardianRuntime] to Harsh's
 * [RtcInterventionBridge] and [TrustedContactAlertCoordinator] without modifying Harsh-owned files.
 * Revalidates expiry, consent, session, and destination bindings immediately before dispatch.
 */
class RtcAndAlertGatewayAdapter(
    private val rtcBridge: RtcInterventionBridge? = null,
    private val alertCoordinator: TrustedContactAlertCoordinator? = null,
    private val recipientLookup: ((String) -> ConsentedTrustedRecipient?)? = null,
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) : CommunicationExecutionGateway {

    override suspend fun executeAuthorizedAction(request: CommunicationExecutionRequest): CommunicationExecutionOutcome {
        val now = clockMs()
        if (!request.isValidForExecution(now)) {
            return CommunicationExecutionOutcome(
                actionId = request.actionId,
                idempotencyKey = request.idempotencyKey,
                state = AlertDeliveryLifecycleState.FAILED,
                failureReason = "CONTRACT_AUTHORIZATION_OR_EXPIRY_INVALID",
                executedAtMs = now
            )
        }

        return when (request.actionType) {
            CommunicationActionType.CALL_INTERVENTION_WARNING -> {
                val bridge = rtcBridge ?: return CommunicationExecutionOutcome(
                    actionId = request.actionId,
                    idempotencyKey = request.idempotencyKey,
                    state = AlertDeliveryLifecycleState.PROVIDER_UNCONFIGURED,
                    failureReason = "RTC_INTERVENTION_BRIDGE_NOT_ATTACHED",
                    executedAtMs = now
                )
                val ack = bridge.requestPause(request.incidentId, request.sessionId)
                val state = when (ack.status) {
                    RtcInterventionAckStatus.CONFIRMED_MEDIA_PAUSED -> AlertDeliveryLifecycleState.DELIVERED
                    RtcInterventionAckStatus.REQUESTED -> AlertDeliveryLifecycleState.QUEUED
                    else -> AlertDeliveryLifecycleState.FAILED
                }
                CommunicationExecutionOutcome(
                    actionId = request.actionId,
                    idempotencyKey = request.idempotencyKey,
                    state = state,
                    failureReason = ack.errorReason,
                    executedAtMs = clockMs()
                )
            }

            CommunicationActionType.CALL_SESSION_TERMINATE -> {
                val bridge = rtcBridge ?: return CommunicationExecutionOutcome(
                    actionId = request.actionId,
                    idempotencyKey = request.idempotencyKey,
                    state = AlertDeliveryLifecycleState.PROVIDER_UNCONFIGURED,
                    failureReason = "RTC_INTERVENTION_BRIDGE_NOT_ATTACHED",
                    executedAtMs = now
                )
                val ack = bridge.requestTerminate(request.incidentId, request.sessionId)
                val state = when (ack.status) {
                    RtcInterventionAckStatus.CONFIRMED_CALL_TERMINATED -> AlertDeliveryLifecycleState.DELIVERED
                    RtcInterventionAckStatus.REQUESTED -> AlertDeliveryLifecycleState.QUEUED
                    else -> AlertDeliveryLifecycleState.FAILED
                }
                CommunicationExecutionOutcome(
                    actionId = request.actionId,
                    idempotencyKey = request.idempotencyKey,
                    state = state,
                    failureReason = ack.errorReason,
                    executedAtMs = clockMs()
                )
            }

            CommunicationActionType.TRUSTED_CONTACT_SMS -> {
                val coord = alertCoordinator ?: return CommunicationExecutionOutcome(
                    actionId = request.actionId,
                    idempotencyKey = request.idempotencyKey,
                    state = AlertDeliveryLifecycleState.PROVIDER_UNCONFIGURED,
                    failureReason = "ALERT_COORDINATOR_NOT_ATTACHED",
                    executedAtMs = now
                )
                val recipient = recipientLookup?.invoke(request.recipientOrRoomRef)
                    ?: ConsentedTrustedRecipient(request.recipientOrRoomRef, "Trusted Contact", verifiedConsent = false)
                val managed = coord.dispatchProtectedAlert(
                    recipient = recipient,
                    threatCategory = "GUARDIAN_ALERT",
                    detectedSignals = request.evidenceReferences,
                    rawSummary = request.redactedSummary,
                    idempotencyKey = request.idempotencyKey
                )
                CommunicationExecutionOutcome(
                    actionId = request.actionId,
                    idempotencyKey = request.idempotencyKey,
                    state = managed.state,
                    providerReferenceId = managed.providerMessageId,
                    failureReason = managed.reason,
                    executedAtMs = clockMs()
                )
            }

            CommunicationActionType.PROTECTIVE_OUTBOUND_CALL -> CommunicationExecutionOutcome(
                actionId = request.actionId,
                idempotencyKey = request.idempotencyKey,
                state = AlertDeliveryLifecycleState.PROVIDER_UNCONFIGURED,
                failureReason = "HARSH_OUTBOUND_CALL_EXECUTOR_NOT_ATTACHED",
                executedAtMs = now
            )
        }
    }
}
