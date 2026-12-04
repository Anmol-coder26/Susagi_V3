package com.susagi.policy

import com.susagi.correlation.CorrelatedIncident
import java.util.UUID

/**
 * Exact 7-state delivery lifecycle required for real Trusted Contact messaging (Directive 014 Sec 12).
 * Prevents reporting transport success solely on unverified stubs or HTTP 200 without provider acceptance.
 */
enum class AlertDeliveryLifecycleState {
    PREPARED,
    QUEUED,
    PROVIDER_ACCEPTED,
    SENT,
    DELIVERED,
    FAILED,
    UNKNOWN
}

data class ConsentedTrustedRecipient(
    val recipientId: String,
    val displayName: String,
    val verifiedConsent: Boolean,
    val revoked: Boolean = false
)

data class AlertPolicyConfig(
    val ownerOptInEnabled: Boolean = false,
    val cooldownMs: Long = 300_000L, // 5 min duplicate suppression cooldown per recipient
    val maxAlertsPerHour: Int = 3
)

data class ManagedAlertRecord(
    val idempotencyKey: String,
    val recipientId: String,
    val state: AlertDeliveryLifecycleState,
    val providerMessageId: String? = null,
    val redactedSummary: String,
    val reason: String? = null
)

/**
 * Coordinated Trusted Contact alert coordinator (does not modify Harsh-owned transport modules).
 * Enforces opt-in, verified consent, revocation, idempotency, cooldown/rate limits, and PII redaction.
 */
class TrustedContactAlertCoordinator(
    private val config: AlertPolicyConfig = AlertPolicyConfig(),
    private val transport: TrustedContactTransport? = null,
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) {
    private val historyByRecipient = mutableMapOf<String, MutableList<Long>>()
    private val processedIdempotencyKeys = mutableMapOf<String, ManagedAlertRecord>()

    fun redactSummary(rawText: String): String {
        return rawText
            .replace(Regex("""\b\d{4,8}\b"""), "[CODE_REDACTED]")
            .replace(Regex("""(?:\+?91[- ]?)?[6-9]\d{9}"""), "[PHONE_REDACTED]")
            .take(220)
    }

    suspend fun dispatchProtectedAlert(
        recipient: ConsentedTrustedRecipient,
        threatCategory: String,
        detectedSignals: List<String>,
        rawSummary: String,
        idempotencyKey: String = UUID.randomUUID().toString()
    ): ManagedAlertRecord {
        processedIdempotencyKeys[idempotencyKey]?.let { return it }

        if (!config.ownerOptInEnabled) {
            return record(idempotencyKey, recipient.recipientId, AlertDeliveryLifecycleState.FAILED, null, rawSummary, "OWNER_OPT_IN_DISABLED")
        }
        if (recipient.revoked || !recipient.verifiedConsent) {
            return record(idempotencyKey, recipient.recipientId, AlertDeliveryLifecycleState.FAILED, null, rawSummary, "RECIPIENT_NOT_CONSENTED_OR_REVOKED")
        }

        val now = clockMs()
        val recent = historyByRecipient.getOrPut(recipient.recipientId) { mutableListOf() }
        recent.removeAll { (now - it) > 3_600_000L }
        if (recent.any { (now - it) < config.cooldownMs }) {
            return record(idempotencyKey, recipient.recipientId, AlertDeliveryLifecycleState.FAILED, null, rawSummary, "DUPLICATE_COOLDOWN_ACTIVE")
        }
        if (recent.size >= config.maxAlertsPerHour) {
            return record(idempotencyKey, recipient.recipientId, AlertDeliveryLifecycleState.FAILED, null, rawSummary, "HOURLY_RATE_LIMIT_EXCEEDED")
        }

        val redacted = redactSummary(rawSummary)
        val t = transport ?: return record(
            idempotencyKey, recipient.recipientId, AlertDeliveryLifecycleState.UNKNOWN, null, redacted, "TRANSPORT_UNCONFIGURED"
        )

        val payload = TrustedContactDispatchPayload(
            recipientId = recipient.recipientId,
            threatCategory = threatCategory,
            detectedSignals = detectedSignals.take(5),
            safeSummary = redacted
        )
        return when (val outcome = t.sendAlert(payload)) {
            is TrustedContactDeliveryOutcome.SentVerified -> {
                recent.add(now)
                record(idempotencyKey, recipient.recipientId, AlertDeliveryLifecycleState.PROVIDER_ACCEPTED, outcome.providerMessageId, redacted, "PROVIDER_ACCEPTED")
            }
            is TrustedContactDeliveryOutcome.BlockedUnconfigured ->
                record(idempotencyKey, recipient.recipientId, AlertDeliveryLifecycleState.UNKNOWN, null, redacted, outcome.reason)
            is TrustedContactDeliveryOutcome.Failed ->
                record(idempotencyKey, recipient.recipientId, AlertDeliveryLifecycleState.FAILED, null, redacted, outcome.reason)
        }
    }

    private fun record(
        idempotencyKey: String,
        recipientId: String,
        state: AlertDeliveryLifecycleState,
        providerId: String?,
        summary: String,
        reason: String
    ): ManagedAlertRecord {
        val rec = ManagedAlertRecord(idempotencyKey, recipientId, state, providerId, redactSummary(summary), reason)
        processedIdempotencyKeys[idempotencyKey] = rec
        return rec
    }
}

data class ProtectiveCallConfig(
    val allowAutomatedProtectiveCall: Boolean = false,
    val cooldownMs: Long = 600_000L, // 10 min anti-nuisance cooldown
    val maxCallsPerDay: Int = 2
)

data class ProtectiveCallDecision(
    val authorized: Boolean,
    val reason: String,
    val preferManualDialerFallback: Boolean = true
)

/**
 * Separate strictly opt-in escalation policy for calling a verified trusted contact (Directive 014 Sec 13).
 * Never dials arbitrary numbers, never impersonates police/officials, never dials emergency 100/112/1930 silently.
 */
class ProtectiveOutboundCallPolicy(
    private val config: ProtectiveCallConfig = ProtectiveCallConfig(),
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) {
    private val callTimestamps = mutableListOf<Long>()
    private val emergencyDigits = setOf("100", "101", "102", "108", "112", "181", "1098", "1930", "911", "999")

    fun evaluateEscalation(
        recipient: ConsentedTrustedRecipient,
        policyState: ProtectionPolicyState,
        cancelledByUser: Boolean,
        targetNumberDigits: String = ""
    ): ProtectiveCallDecision {
        if (cancelledByUser) return ProtectiveCallDecision(false, "CANCELLED_BY_USER")
        if (!config.allowAutomatedProtectiveCall) return ProtectiveCallDecision(false, "AUTO_PROTECTIVE_CALL_DISABLED")
        if (recipient.revoked || !recipient.verifiedConsent) return ProtectiveCallDecision(false, "RECIPIENT_UNVERIFIED_OR_REVOKED")
        if (targetNumberDigits.filter { it.isDigit() } in emergencyDigits) {
            return ProtectiveCallDecision(false, "EMERGENCY_NUMBERS_REQUIRE_USER_ACTION")
        }
        if (policyState != ProtectionPolicyState.PAUSED_FOR_SAFETY && policyState != ProtectionPolicyState.TERMINATED_BY_POLICY) {
            return ProtectiveCallDecision(false, "REQUIRES_CRITICAL_VALIDATED_POLICY_STATE")
        }
        val now = clockMs()
        callTimestamps.removeAll { (now - it) > 86_400_000L }
        if (callTimestamps.any { (now - it) < config.cooldownMs }) {
            return ProtectiveCallDecision(false, "NUISANCE_COOLDOWN_ACTIVE")
        }
        if (callTimestamps.size >= config.maxCallsPerDay) {
            return ProtectiveCallDecision(false, "DAILY_CALL_CAP_REACHED")
        }
        callTimestamps.add(now)
        return ProtectiveCallDecision(true, "AUTHORIZED_VERIFIED_TRUSTED_CONTACT_ESCALATION", preferManualDialerFallback = false)
    }
}

data class CybercrimeIncidentReport(
    val incidentId: String,
    val timestampMs: Long,
    val threatCategory: String,
    val approvedEvidence: List<String>,
    val suspiciousDestinations: List<String>,
    val protectiveActionsTaken: List<String>,
    val summaryForUserReview: String,
    val redactedFields: List<String>,
    val assistedPortalUrl: String = "https://cybercrime.gov.in/",
    val financialFraudHelpline: String = "1930",
    val reviewedByUser: Boolean = false,
    val autoSubmitSupported: Boolean = false
)

/**
 * Assisted cybercrime incident report generator with user review and PII redaction controls (Directive 014 Sec 14).
 * Never auto-files complaints or bypasses portal authentication.
 */
object CybercrimeIncidentReportManager {
    fun buildDraft(
        threatCategory: String,
        evidence: List<String>,
        destinations: List<String>,
        protectiveActionsTaken: List<String>,
        rawSummary: String,
        maskPhoneNumbers: Boolean = true,
        maskVpas: Boolean = false,
        correlatedIncident: CorrelatedIncident? = null
    ): CybercrimeIncidentReport {
        val redacted = mutableListOf<String>()
        var summary = rawSummary.trim()
        val destOut = destinations.toMutableList()
        if (maskPhoneNumbers) {
            val phoneRe = Regex("""(?:\+?91[- ]?)?[6-9]\d{9}""")
            if (phoneRe.containsMatchIn(summary)) redacted.add("phone_numbers")
            summary = phoneRe.replace(summary, "[PHONE_REDACTED]")
        }
        if (maskVpas) {
            val vpaRe = Regex("""\b[A-Za-z0-9._-]+@[A-Za-z0-9.-]+\b""")
            if (vpaRe.containsMatchIn(summary) || destOut.any { vpaRe.containsMatchIn(it) }) redacted.add("upi_vpa")
            summary = vpaRe.replace(summary, "[VPA_REDACTED]")
            for (i in destOut.indices) destOut[i] = vpaRe.replace(destOut[i], "[VPA_REDACTED]")
        }
        if (correlatedIncident != null) {
            summary += " Linked cross-channel events: ${correlatedIncident.events.size} across ${correlatedIncident.participatingChannels.joinToString(", ")}."
        }
        return CybercrimeIncidentReport(
            incidentId = correlatedIncident?.incidentId ?: ("SG-RPT-" + UUID.randomUUID().toString().take(8).uppercase()),
            timestampMs = System.currentTimeMillis(),
            threatCategory = threatCategory,
            approvedEvidence = evidence.distinct(),
            suspiciousDestinations = destOut.distinct(),
            protectiveActionsTaken = protectiveActionsTaken.distinct(),
            summaryForUserReview = summary,
            redactedFields = redacted.distinct(),
            reviewedByUser = false,
            autoSubmitSupported = false
        )
    }

    fun approveForAssistedSharing(report: CybercrimeIncidentReport): CybercrimeIncidentReport {
        return report.copy(reviewedByUser = true)
    }
}
