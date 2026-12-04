package com.susagi.policy

import com.susagi.agent.policy.CentralActionAuthorization
import com.susagi.agent.policy.CentralActionType
import java.util.UUID

enum class CommunicationActionType {
    TRUSTED_CONTACT_SMS,
    PROTECTIVE_OUTBOUND_CALL,
    CALL_INTERVENTION_WARNING,
    CALL_SESSION_TERMINATE
}

/**
 * Shared Communication & RTC Execution Contract exported cleanly for downstream communication executors
 * (Harsh's VoiceCallManager / TrustedContactAlertSender) without altering Harsh-owned files (Directive 019 §15).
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
