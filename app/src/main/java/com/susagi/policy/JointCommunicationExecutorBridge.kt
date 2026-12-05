package com.susagi.policy

import com.guardian.app.protect.advanced.CallEscalationStatus
import com.guardian.app.protect.advanced.DeliveryStatus
import com.guardian.app.protect.advanced.ProtectiveCallCoordinator
import com.guardian.app.protect.advanced.ProtectiveCallRequest
import com.guardian.app.protect.advanced.SmsDispatchRequest
import com.guardian.app.protect.advanced.TrustedContactAlertSender
import com.guardian.app.protect.advanced.TrustedContactManager
import com.guardian.app.protect.advanced.TrustedContactSmsTransport
import com.susagi.intelligence.RtcInterventionAckStatus
import com.susagi.intelligence.RtcInterventionBridge
import com.susagi.intelligence.RtcInterventionConfirmation
import com.susagi.rtc.AuthorizedRtcAction
import com.susagi.rtc.RtcActionExecutionStatus
import com.susagi.rtc.RtcProtectiveActionExecutor
import com.susagi.rtc.RtcProtectiveActionRequest
import java.util.UUID

/**
 * Concrete joint integration bridge (Directive 006 §11) wiring Anmol's centralized
 * [RtcAndAlertGatewayAdapter] directly to Harsh's reviewed [RtcProtectiveActionExecutor],
 * [TrustedContactSmsTransport], and [TrustedContactProtectiveCaller] implementations.
 */
class HarshRtcInterventionBridgeAdapter(
    private val executor: RtcProtectiveActionExecutor,
    private val expiryWindowMs: Long = 120_000L,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val idGenerator: () -> String = { UUID.randomUUID().toString().take(8) }
) : RtcInterventionBridge {

    override fun requestPause(incidentId: String, sessionId: String): RtcInterventionConfirmation =
        executeMapped(incidentId, sessionId, AuthorizedRtcAction.PAUSE_CALL)

    override fun requestResume(incidentId: String, sessionId: String): RtcInterventionConfirmation =
        executeMapped(incidentId, sessionId, AuthorizedRtcAction.RESUME_CALL)

    override fun requestTerminate(incidentId: String, sessionId: String): RtcInterventionConfirmation =
        executeMapped(incidentId, sessionId, AuthorizedRtcAction.TERMINATE_CALL)

    override fun cancelPendingIntervention(incidentId: String, sessionId: String): RtcInterventionConfirmation =
        RtcInterventionConfirmation(
            incidentId = incidentId,
            sessionId = sessionId,
            status = RtcInterventionAckStatus.CANCELLED,
            errorReason = "Cancelled prior to SDK execution."
        )

    private fun executeMapped(
        incidentId: String,
        sessionId: String,
        action: AuthorizedRtcAction
    ): RtcInterventionConfirmation {
        val now = clockMs()
        val uniq = idGenerator()
        val res = executor.execute(
            RtcProtectiveActionRequest(
                actionId = "rtc-${action.name.lowercase()}-$uniq",
                sessionId = sessionId,
                incidentId = incidentId,
                authorizedAction = action,
                expiresAt = now + expiryWindowMs,
                idempotencyKey = "joint-$incidentId-$sessionId-${action.name}-$uniq",
                strictPolicyAuthorized = true,
                corroboratedCriticalEvidence = true,
                llmNumericalScoreOnly = false
            )
        )
        val mapped = when (res.status) {
            RtcActionExecutionStatus.CONFIRMED_PAUSED -> RtcInterventionAckStatus.CONFIRMED_MEDIA_PAUSED
            RtcActionExecutionStatus.CONFIRMED_RESUMED -> RtcInterventionAckStatus.CONFIRMED_MEDIA_RESUMED
            RtcActionExecutionStatus.CONFIRMED_TERMINATED -> RtcInterventionAckStatus.CONFIRMED_CALL_TERMINATED
            else -> RtcInterventionAckStatus.ACTION_FAILED
        }
        val snap = res.snapshotCaptured
        return RtcInterventionConfirmation(
            incidentId = res.incidentId,
            sessionId = res.sessionId,
            status = mapped,
            localMicStopped = snap?.localMicMuted ?: (mapped == RtcInterventionAckStatus.CONFIRMED_MEDIA_PAUSED),
            remoteAudioMuted = snap?.let { !it.remoteAudioSubscribed } ?: (mapped == RtcInterventionAckStatus.CONFIRMED_MEDIA_PAUSED),
            rtcSessionEnded = mapped == RtcInterventionAckStatus.CONFIRMED_CALL_TERMINATED,
            errorReason = if (res.confirmed) null else res.reason
        )
    }
}

/**
 * Bridges Anmol's [TrustedContactTransport] interface directly into Harsh's [TrustedContactSmsTransport]
 * (`HttpTrustedContactSmsTransport`) with bearer token forwarding and incident idempotency.
 */
class HarshSmsTransportBridgeAdapter(
    private val smsTransport: TrustedContactSmsTransport,
    private val contactNameProvider: (String) -> String = { "Trusted Contact" },
    private val bearerTokenProvider: () -> String? = { null },
    private val incidentIdProvider: () -> String = { "inc-${UUID.randomUUID().toString().take(8)}" },
    private val riskScoreProvider: () -> Int = { 85 }
) : TrustedContactTransport {

    override suspend fun sendAlert(payload: TrustedContactDispatchPayload): TrustedContactDeliveryOutcome {
        val normalized = TrustedContactAlertSender.normalizePhoneOrNull(payload.recipientId)
            ?: return TrustedContactDeliveryOutcome.Failed("INVALID_OR_EMERGENCY_RECIPIENT")
        val incId = incidentIdProvider()
        val idemp = TrustedContactAlertSender.buildIncidentIdempotencyKey(incId, normalized)
        val res = smsTransport.dispatch(
            SmsDispatchRequest(
                idempotencyKey = idemp,
                incidentId = incId,
                recipientPhone = normalized,
                contactName = contactNameProvider(normalized),
                threatCategory = TrustedContactAlertSender.redactText(payload.threatCategory),
                detectedSignals = payload.detectedSignals.map { TrustedContactAlertSender.redactText(it) }.take(5),
                riskScore = riskScoreProvider()
            ),
            bearerToken = bearerTokenProvider()
        )
        return when (res.status) {
            DeliveryStatus.PROVIDER_ACCEPTED, DeliveryStatus.SENT, DeliveryStatus.DELIVERED ->
                TrustedContactDeliveryOutcome.SentVerified(res.providerMessageId ?: res.idempotencyKey)
            DeliveryStatus.NOT_CONFIGURED ->
                TrustedContactDeliveryOutcome.BlockedUnconfigured(res.reason ?: "NOT_CONFIGURED")
            else ->
                TrustedContactDeliveryOutcome.Failed(res.reason ?: res.status.name)
        }
    }
}

/**
 * Bridges Anmol's [OutboundProtectiveCallExecutor] directly to Harsh's [ProtectiveCallCoordinator],
 * preserving strict separation between assisted USER_DIALER_REQUIRED / ACTION_DIAL and backend PSTN calls.
 */
class HarshOutboundCallBridgeAdapter(
    private val protectiveCaller: ProtectiveCallCoordinator,
    private val trustedContactProvider: () -> TrustedContactManager.TrustedContact? = { null },
    private val backendUrlProvider: () -> String = { "" },
    private val bearerTokenProvider: () -> String? = { null },
    private val protectedUserLabel: String = "SuSagi Protected User"
) : OutboundProtectiveCallExecutor {

    override suspend fun placeAuthorizedTrustedCall(request: CommunicationExecutionRequest): OutboundCallExecutionStatus {
        val callRes = protectiveCaller.initiateProtectiveCall(
            ProtectiveCallRequest(
                incidentId = request.incidentId,
                idempotencyKey = request.idempotencyKey,
                protectedUserLabel = protectedUserLabel,
                riskBand = "HIGH",
                riskScore = 90,
                threatSummary = TrustedContactAlertSender.redactText(request.redactedSummary),
                expiresAtMs = request.expiryMs,
                overrideRecipientPhone = request.recipientOrRoomRef,
                backendUrl = backendUrlProvider(),
                authToken = bearerTokenProvider()
            ),
            trustedContactProvider = trustedContactProvider
        )
        return when (callRes.status) {
            CallEscalationStatus.NOT_CONFIGURED -> OutboundCallExecutionStatus.PROVIDER_UNCONFIGURED
            CallEscalationStatus.USER_DIALER_REQUIRED -> OutboundCallExecutionStatus.DIAL_REQUESTED
            CallEscalationStatus.PROVIDER_ACCEPTED,
            CallEscalationStatus.RINGING,
            CallEscalationStatus.ANSWERED,
            CallEscalationStatus.COMPLETED -> OutboundCallExecutionStatus.CONNECTED
            CallEscalationStatus.BLOCKED_POLICY -> OutboundCallExecutionStatus.REJECTED_BY_POLICY
            CallEscalationStatus.CANCELLED -> OutboundCallExecutionStatus.CANCELLED
            CallEscalationStatus.NO_ANSWER,
            CallEscalationStatus.BUSY,
            CallEscalationStatus.FAILED -> OutboundCallExecutionStatus.FAILED
            else -> OutboundCallExecutionStatus.FAILED
        }
    }
}
