package com.susagi.policy

import android.content.Context
import com.guardian.app.protect.advanced.CallEscalationStatus
import com.guardian.app.protect.advanced.ConsentStatus
import com.guardian.app.protect.advanced.DeliveryStatus
import com.guardian.app.protect.advanced.ProtectiveCallCoordinator
import com.guardian.app.protect.advanced.ProtectiveCallRequest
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
 * Bridges Anmol's canonical [RtcInterventionBridge] directly onto Harsh's real
 * [RtcProtectiveActionExecutor] (Directive 023 §§2, 11).
 */
class HarshRtcInterventionBridge(
    private val executor: RtcProtectiveActionExecutor,
    private val strictTerminationOptIn: () -> Boolean = { false },
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) : RtcInterventionBridge {

    private fun dispatch(
        incidentId: String,
        sessionId: String,
        action: AuthorizedRtcAction
    ): RtcInterventionConfirmation {
        val now = clockMs()
        val req = RtcProtectiveActionRequest(
            actionId = "rtc-${UUID.randomUUID().toString().take(8)}",
            sessionId = sessionId,
            incidentId = incidentId,
            authorizedAction = action,
            expiresAt = now + 60_000L,
            idempotencyKey = "$incidentId:$sessionId:${action.name}:${now / 5_000L}",
            strictPolicyAuthorized = strictTerminationOptIn(),
            corroboratedCriticalEvidence = true,
            llmNumericalScoreOnly = false
        )
        val res = executor.execute(req)
        val ackStatus = when (res.status) {
            RtcActionExecutionStatus.CONFIRMED_PAUSED -> RtcInterventionAckStatus.CONFIRMED_MEDIA_PAUSED
            RtcActionExecutionStatus.CONFIRMED_RESUMED -> RtcInterventionAckStatus.CONFIRMED_MEDIA_RESUMED
            RtcActionExecutionStatus.CONFIRMED_TERMINATED -> RtcInterventionAckStatus.CONFIRMED_CALL_TERMINATED
            else -> RtcInterventionAckStatus.ACTION_FAILED
        }
        return RtcInterventionConfirmation(
            incidentId = incidentId,
            sessionId = sessionId,
            status = ackStatus,
            localMicStopped = res.mediaPausedVerified,
            remoteAudioMuted = res.mediaPausedVerified,
            rtcSessionEnded = res.status == RtcActionExecutionStatus.CONFIRMED_TERMINATED,
            errorReason = if (res.confirmed) null else "${res.status.name}: ${res.reason}"
        )
    }

    override fun requestPause(incidentId: String, sessionId: String): RtcInterventionConfirmation =
        dispatch(incidentId, sessionId, AuthorizedRtcAction.PAUSE_CALL)

    override fun requestResume(incidentId: String, sessionId: String): RtcInterventionConfirmation =
        dispatch(incidentId, sessionId, AuthorizedRtcAction.RESUME_CALL)

    override fun requestTerminate(incidentId: String, sessionId: String): RtcInterventionConfirmation =
        dispatch(incidentId, sessionId, AuthorizedRtcAction.TERMINATE_CALL)

    override fun cancelPendingIntervention(incidentId: String, sessionId: String): RtcInterventionConfirmation {
        executor.onConsentWithdrawn(sessionId)
        return RtcInterventionConfirmation(
            incidentId = incidentId,
            sessionId = sessionId,
            status = RtcInterventionAckStatus.CANCELLED
        )
    }
}

/**
 * Bridges Anmol's [TrustedContactTransport] directly onto Harsh's real
 * [TrustedContactAlertSender] & [TrustedContactManager] (Directive 023 §§2, 11).
 */
class HarshTrustedContactTransport(
    private val context: Context,
    private val backendUrlProvider: () -> String,
    private val bearerTokenProvider: suspend () -> String? = { null },
    private val transportOverride: TrustedContactSmsTransport? = null,
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) : TrustedContactTransport {

    fun loadVerifiedRecipient(): ConsentedTrustedRecipient? {
        val tc = TrustedContactManager.load(context) ?: return null
        return ConsentedTrustedRecipient(
            recipientId = tc.phone,
            displayName = tc.name.ifBlank { "Trusted Contact" },
            verifiedConsent = tc.enabled && tc.ownerOptIn && tc.consentStatus == ConsentStatus.VERIFIED,
            revoked = !tc.enabled || tc.consentStatus == ConsentStatus.REVOKED
        )
    }

    override suspend fun sendAlert(payload: TrustedContactDispatchPayload): TrustedContactDeliveryOutcome {
        val res = TrustedContactAlertSender.sendAlertDetailed(
            context = context,
            callerNumber = "Protected Session",
            riskScore = 90,
            topSignals = payload.detectedSignals.ifEmpty { listOf(payload.threatCategory) },
            backendUrl = backendUrlProvider().trim(),
            incidentId = "inc-${UUID.nameUUIDFromBytes(payload.safeSummary.toByteArray()).toString().take(8)}",
            threatCategory = payload.threatCategory,
            transportOverride = transportOverride,
            clockMs = clockMs,
            bearerToken = bearerTokenProvider()
        )
        return when (res.status) {
            DeliveryStatus.NOT_CONFIGURED -> TrustedContactDeliveryOutcome.BlockedUnconfigured(res.reason.ifBlank { "BACKEND_UNCONFIGURED" })
            DeliveryStatus.PROVIDER_ACCEPTED,
            DeliveryStatus.SENT,
            DeliveryStatus.DELIVERED -> TrustedContactDeliveryOutcome.SentVerified(
                providerMessageId = res.providerMessageId?.takeIf { it.isNotBlank() } ?: res.idempotencyKey
            )
            else -> TrustedContactDeliveryOutcome.Failed(res.reason.ifBlank { res.status.name })
        }
    }
}

/**
 * Bridges Anmol's [OutboundProtectiveCallExecutor] directly onto Harsh's real
 * [ProtectiveCallCoordinator] (Directive 023 §§2, 11).
 */
class HarshOutboundCallExecutor(
    private val context: Context,
    private val coordinator: ProtectiveCallCoordinator,
    private val backendUrlProvider: () -> String,
    private val bearerTokenProvider: suspend () -> String? = { null }
) : OutboundProtectiveCallExecutor {

    override suspend fun placeAuthorizedTrustedCall(request: CommunicationExecutionRequest): OutboundCallExecutionStatus {
        val backend = backendUrlProvider().trim()
        val token = bearerTokenProvider()
        val req = ProtectiveCallRequest(
            incidentId = request.incidentId,
            idempotencyKey = request.idempotencyKey,
            protectedUserLabel = "SuSagi Protected User",
            riskBand = "HIGH",
            riskScore = 90,
            threatSummary = request.redactedSummary,
            expiresAtMs = request.expiryMs,
            overrideRecipientPhone = request.recipientOrRoomRef,
            backendUrl = backend,
            authToken = token
        )
        val result = coordinator.initiateProtectiveCall(
            request = req,
            trustedContactProvider = { TrustedContactManager.load(context) }
        )
        return when (result.status) {
            CallEscalationStatus.NOT_CONFIGURED -> OutboundCallExecutionStatus.PROVIDER_UNCONFIGURED
            CallEscalationStatus.BLOCKED_POLICY -> OutboundCallExecutionStatus.REJECTED_BY_POLICY
            CallEscalationStatus.CANCELLED -> OutboundCallExecutionStatus.CANCELLED
            CallEscalationStatus.PROVIDER_ACCEPTED,
            CallEscalationStatus.RINGING,
            CallEscalationStatus.USER_DIALER_REQUIRED -> OutboundCallExecutionStatus.DIAL_REQUESTED
            CallEscalationStatus.ANSWERED,
            CallEscalationStatus.COMPLETED -> OutboundCallExecutionStatus.CONNECTED
            CallEscalationStatus.NO_ANSWER,
            CallEscalationStatus.BUSY,
            CallEscalationStatus.FAILED -> OutboundCallExecutionStatus.FAILED
        }
    }
}
