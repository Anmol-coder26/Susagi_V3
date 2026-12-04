package com.susagi.policy

import com.susagi.agent.policy.CentralActionAuthorization
import com.susagi.agent.policy.CentralActionType
import com.susagi.intelligence.RtcInterventionAckStatus
import com.susagi.intelligence.RtcInterventionBridge
import java.util.UUID

enum class CommunicationActionType {
    WARN_USER,
    PAUSE_CALL,
    RESUME_CALL,
    END_CALL,
    SEND_TRUSTED_ALERT,
    PLACE_TRUSTED_CONTACT_CALL
}

enum class RtcMediaExecutionStatus {
    NOT_APPLICABLE,
    REQUESTED,
    EXECUTING,
    CONFIRMED_PAUSED,
    CONFIRMED_RESUMED,
    CONFIRMED_TERMINATED,
    FAILED,
    PARTIAL_FAILURE,
    EXPIRED,
    CANCELLED,
    PROVIDER_UNCONFIGURED
}

enum class OutboundCallExecutionStatus {
    NOT_APPLICABLE,
    PROVIDER_UNCONFIGURED,
    DIAL_REQUESTED,
    CONNECTED,
    REJECTED_BY_POLICY,
    FAILED,
    CANCELLED
}

/**
 * Versioned Shared Communication & RTC Execution Contract (v2.0.0) shared between Anmol's SGI
 * orchestrator/policy layer and Harsh's RTC/Alert executors (Directive 021 §5-6).
 *
 * Requires explicit contract version, session ID, mandatory destination/recipient binding,
 * non-empty verified evidence IDs bound to the same incident, non-expired authorization, and idempotency.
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
    fun validationFailureReason(
        nowMs: Long = System.currentTimeMillis(),
        sessionActiveCheck: (String) -> Boolean = { it.isNotBlank() },
        revokedCheck: (incidentId: String, sessionId: String, target: String) -> Boolean = { _, _, _ -> false },
        evidenceVerifier: ((incidentId: String, sessionId: String, ids: List<String>) -> Boolean)? = null
    ): String? {
        if (contractVersion !in SUPPORTED_CONTRACT_VERSIONS) return "UNSUPPORTED_CONTRACT_VERSION:$contractVersion"
        if (sessionId.isBlank()) return "MISSING_SESSION_ID"
        if (!sessionActiveCheck(sessionId)) return "SESSION_INACTIVE_OR_UNKNOWN:$sessionId"
        if (incidentId.isBlank()) return "MISSING_INCIDENT_ID"
        if (recipientOrRoomRef.isBlank()) return "MISSING_DESTINATION_OR_RECIPIENT"
        if (idempotencyKey.isBlank()) return "MISSING_IDEMPOTENCY_KEY"
        if (revokedCheck(incidentId, sessionId, recipientOrRoomRef)) return "PERMISSION_OR_SESSION_REVOKED"
        if (!authorizationBinding.authorized) return "AUTHORIZATION_DENIED:${authorizationBinding.reason}"
        if (authorizationBinding.boundRequestId.isBlank()) return "MISSING_AUTHORIZATION_ID"
        if (nowMs > expiryMs || nowMs > authorizationBinding.expiresAtMs) return "AUTHORIZATION_OR_REQUEST_EXPIRED"
        if (authorizationBinding.boundIncidentId != incidentId) return "INCIDENT_BINDING_MISMATCH"
        if (authorizationBinding.boundDestinationOrRecipient.isNullOrBlank() ||
            authorizationBinding.boundDestinationOrRecipient != recipientOrRoomRef
        ) {
            return "DESTINATION_OR_RECIPIENT_BINDING_MISMATCH"
        }
        if (evidenceReferences.isEmpty()) return "MISSING_EVIDENCE_REFERENCES"
        if (evidenceVerifier != null && !evidenceVerifier(incidentId, sessionId, evidenceReferences)) {
            return "UNVERIFIED_OR_STALE_EVIDENCE_REFERENCES"
        }

        val expectedAction = when (actionType) {
            CommunicationActionType.WARN_USER -> CentralActionType.WARN_USER
            CommunicationActionType.PAUSE_CALL -> CentralActionType.PAUSE_CALL
            CommunicationActionType.RESUME_CALL -> CentralActionType.RESUME_CALL
            CommunicationActionType.END_CALL -> CentralActionType.END_CALL
            CommunicationActionType.SEND_TRUSTED_ALERT -> CentralActionType.SEND_TRUSTED_ALERT
            CommunicationActionType.PLACE_TRUSTED_CONTACT_CALL -> CentralActionType.PLACE_TRUSTED_CONTACT_CALL
        }
        if (authorizationBinding.boundActionType != expectedAction) {
            return "ACTION_BINDING_MISMATCH:${authorizationBinding.boundActionType.name}!=${expectedAction.name}"
        }
        return null
    }

    fun isValidForExecution(
        nowMs: Long = System.currentTimeMillis(),
        sessionActiveCheck: (String) -> Boolean = { it.isNotBlank() },
        revokedCheck: (incidentId: String, sessionId: String, target: String) -> Boolean = { _, _, _ -> false },
        evidenceVerifier: ((incidentId: String, sessionId: String, ids: List<String>) -> Boolean)? = null
    ): Boolean = validationFailureReason(nowMs, sessionActiveCheck, revokedCheck, evidenceVerifier) == null

    companion object {
        const val CONTRACT_VERSION = "2.0.0"
        val SUPPORTED_CONTRACT_VERSIONS = setOf("2.0.0")
    }
}

/**
 * Typed execution outcome cleanly separating RTC media status, SMS delivery status,
 * and outbound calling status (Directive 021 §5).
 */
data class CommunicationExecutionOutcome(
    val actionId: String,
    val idempotencyKey: String,
    val actionType: CommunicationActionType,
    val rtcMediaStatus: RtcMediaExecutionStatus = RtcMediaExecutionStatus.NOT_APPLICABLE,
    val smsDeliveryState: AlertDeliveryLifecycleState = AlertDeliveryLifecycleState.UNKNOWN,
    val outboundCallStatus: OutboundCallExecutionStatus = OutboundCallExecutionStatus.NOT_APPLICABLE,
    val executorAttached: Boolean = false,
    val replayedRejected: Boolean = false,
    val providerReferenceId: String? = null,
    val failureReason: String? = null,
    val executedAtMs: Long = System.currentTimeMillis()
)

interface CommunicationExecutionGateway {
    suspend fun executeAuthorizedAction(request: CommunicationExecutionRequest): CommunicationExecutionOutcome
}

interface OutboundProtectiveCallExecutor {
    suspend fun placeAuthorizedTrustedCall(request: CommunicationExecutionRequest): OutboundCallExecutionStatus
}

/**
 * Canonical bridge connecting [GuardianAgentOrchestrator] / [SgiGuardianRuntime] to Harsh's
 * [RtcInterventionBridge], [TrustedContactAlertCoordinator], and optional [OutboundProtectiveCallExecutor]
 * without modifying Harsh-owned files (Directive 021 §5-6).
 */
class RtcAndAlertGatewayAdapter(
    private val rtcBridge: RtcInterventionBridge? = null,
    private val alertCoordinator: TrustedContactAlertCoordinator? = null,
    private val outboundCallExecutor: OutboundProtectiveCallExecutor? = null,
    private val recipientLookup: ((String) -> ConsentedTrustedRecipient?)? = null,
    private val sessionActiveCheck: (String) -> Boolean = { it.isNotBlank() },
    private val revokedCheck: (incidentId: String, sessionId: String, target: String) -> Boolean = { _, _, _ -> false },
    private val evidenceVerifier: ((incidentId: String, sessionId: String, ids: List<String>) -> Boolean)? = null,
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) : CommunicationExecutionGateway {

    private val seenIdempotencyKeys = mutableSetOf<String>()

    @Synchronized
    private fun claimIdempotencyKey(key: String): Boolean = seenIdempotencyKeys.add(key)

    override suspend fun executeAuthorizedAction(request: CommunicationExecutionRequest): CommunicationExecutionOutcome {
        val now = clockMs()
        val failReason = request.validationFailureReason(now, sessionActiveCheck, revokedCheck, evidenceVerifier)
        if (failReason != null) {
            return failureOutcome(request, failReason, replayed = false, now = now)
        }
        if (!claimIdempotencyKey(request.idempotencyKey)) {
            return failureOutcome(request, "REPLAY_REJECTED_DUPLICATE_IDEMPOTENCY_KEY", replayed = true, now = now)
        }

        return when (request.actionType) {
            CommunicationActionType.WARN_USER -> CommunicationExecutionOutcome(
                actionId = request.actionId,
                idempotencyKey = request.idempotencyKey,
                actionType = request.actionType,
                rtcMediaStatus = RtcMediaExecutionStatus.NOT_APPLICABLE,
                executorAttached = true,
                failureReason = null,
                executedAtMs = now
            )

            CommunicationActionType.PAUSE_CALL,
            CommunicationActionType.RESUME_CALL,
            CommunicationActionType.END_CALL -> {
                val bridge = rtcBridge ?: return CommunicationExecutionOutcome(
                    actionId = request.actionId,
                    idempotencyKey = request.idempotencyKey,
                    actionType = request.actionType,
                    rtcMediaStatus = RtcMediaExecutionStatus.PROVIDER_UNCONFIGURED,
                    executorAttached = false,
                    failureReason = "RTC_INTERVENTION_EXECUTOR_NOT_ATTACHED",
                    executedAtMs = now
                )
                val ack = when (request.actionType) {
                    CommunicationActionType.PAUSE_CALL -> bridge.requestPause(request.incidentId, request.sessionId)
                    CommunicationActionType.RESUME_CALL -> bridge.requestResume(request.incidentId, request.sessionId)
                    CommunicationActionType.END_CALL -> bridge.requestTerminate(request.incidentId, request.sessionId)
                    else -> error("unreachable")
                }
                val rtcStatus = when (ack.status) {
                    RtcInterventionAckStatus.CONFIRMED_MEDIA_PAUSED -> RtcMediaExecutionStatus.CONFIRMED_PAUSED
                    RtcInterventionAckStatus.CONFIRMED_MEDIA_RESUMED -> RtcMediaExecutionStatus.CONFIRMED_RESUMED
                    RtcInterventionAckStatus.CONFIRMED_CALL_TERMINATED -> RtcMediaExecutionStatus.CONFIRMED_TERMINATED
                    RtcInterventionAckStatus.REQUESTED -> RtcMediaExecutionStatus.REQUESTED
                    RtcInterventionAckStatus.CANCELLED -> RtcMediaExecutionStatus.CANCELLED
                    RtcInterventionAckStatus.ACTION_FAILED -> RtcMediaExecutionStatus.FAILED
                }
                CommunicationExecutionOutcome(
                    actionId = request.actionId,
                    idempotencyKey = request.idempotencyKey,
                    actionType = request.actionType,
                    rtcMediaStatus = rtcStatus,
                    executorAttached = true,
                    failureReason = ack.errorReason,
                    executedAtMs = clockMs()
                )
            }

            CommunicationActionType.SEND_TRUSTED_ALERT -> {
                val coord = alertCoordinator ?: return CommunicationExecutionOutcome(
                    actionId = request.actionId,
                    idempotencyKey = request.idempotencyKey,
                    actionType = request.actionType,
                    smsDeliveryState = AlertDeliveryLifecycleState.PROVIDER_UNCONFIGURED,
                    executorAttached = false,
                    failureReason = "TRUSTED_ALERT_EXECUTOR_NOT_ATTACHED",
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
                    actionType = request.actionType,
                    smsDeliveryState = managed.state,
                    executorAttached = true,
                    providerReferenceId = managed.providerMessageId,
                    failureReason = managed.reason,
                    executedAtMs = clockMs()
                )
            }

            CommunicationActionType.PLACE_TRUSTED_CONTACT_CALL -> {
                val caller = outboundCallExecutor ?: return CommunicationExecutionOutcome(
                    actionId = request.actionId,
                    idempotencyKey = request.idempotencyKey,
                    actionType = request.actionType,
                    outboundCallStatus = OutboundCallExecutionStatus.PROVIDER_UNCONFIGURED,
                    executorAttached = false,
                    failureReason = "TRUSTED_OUTBOUND_CALL_EXECUTOR_NOT_ATTACHED",
                    executedAtMs = now
                )
                val callStatus = caller.placeAuthorizedTrustedCall(request)
                CommunicationExecutionOutcome(
                    actionId = request.actionId,
                    idempotencyKey = request.idempotencyKey,
                    actionType = request.actionType,
                    outboundCallStatus = callStatus,
                    executorAttached = true,
                    failureReason = if (callStatus == OutboundCallExecutionStatus.FAILED || callStatus == OutboundCallExecutionStatus.REJECTED_BY_POLICY) callStatus.name else null,
                    executedAtMs = clockMs()
                )
            }
        }
    }

    private fun failureOutcome(
        req: CommunicationExecutionRequest,
        reason: String,
        replayed: Boolean,
        now: Long
    ): CommunicationExecutionOutcome = CommunicationExecutionOutcome(
        actionId = req.actionId,
        idempotencyKey = req.idempotencyKey,
        actionType = req.actionType,
        rtcMediaStatus = if (req.actionType in setOf(CommunicationActionType.PAUSE_CALL, CommunicationActionType.RESUME_CALL, CommunicationActionType.END_CALL)) {
            if ("EXPIRED" in reason) RtcMediaExecutionStatus.EXPIRED else RtcMediaExecutionStatus.FAILED
        } else RtcMediaExecutionStatus.NOT_APPLICABLE,
        smsDeliveryState = if (req.actionType == CommunicationActionType.SEND_TRUSTED_ALERT) AlertDeliveryLifecycleState.FAILED else AlertDeliveryLifecycleState.UNKNOWN,
        outboundCallStatus = if (req.actionType == CommunicationActionType.PLACE_TRUSTED_CONTACT_CALL) OutboundCallExecutionStatus.REJECTED_BY_POLICY else OutboundCallExecutionStatus.NOT_APPLICABLE,
        executorAttached = false,
        replayedRejected = replayed,
        failureReason = reason,
        executedAtMs = now
    )
}
