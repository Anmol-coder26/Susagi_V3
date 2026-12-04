package com.susagi.policy

import com.susagi.correlation.CorrelatedIncident
import java.util.UUID

/**
 * Exact 9-state delivery & authorization lifecycle required for real Trusted Contact messaging (Directive 017 Part 19).
 * Prevents reporting transport success solely on unverified stubs or HTTP 200 without provider acceptance.
 */
enum class AlertDeliveryLifecycleState {
    ALERT_RECOMMENDED,
    ALERT_AUTHORIZED,
    PROVIDER_UNCONFIGURED,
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
 * Thread-safe Trusted Contact alert coordinator (does not modify Harsh-owned transport modules).
 * Enforces opt-in, verified consent, revocation, idempotency, cooldown/rate limits, and redaction
 * across BOTH summary text and detectedSignals.
 */
class TrustedContactAlertCoordinator(
    private val config: AlertPolicyConfig = AlertPolicyConfig(),
    private val transport: TrustedContactTransport? = null,
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) {
    private val lock = Any()
    private val historyByRecipient = mutableMapOf<String, MutableList<Long>>()
    private val processedIdempotencyKeys = mutableMapOf<String, ManagedAlertRecord>()

    fun redactSummary(rawText: String): String {
        return rawText
            .replace(Regex("""\b\d{4,8}\b"""), "[CODE_REDACTED]")
            .replace(Regex("""(?:\+?91[- ]?)?[6-9]\d{9}"""), "[PHONE_REDACTED]")
            .replace(Regex("""\b[A-Za-z0-9._-]+@[A-Za-z0-9.-]+\b"""), "[VPA_REDACTED]")
            .take(220)
    }

    fun sanitizeSignals(signals: List<String>): List<String> {
        return signals
            .map { redactSummary(it).trim() }
            .filter { it.isNotBlank() && it.length <= 64 }
            .distinct()
            .take(5)
    }

    suspend fun dispatchProtectedAlert(
        recipient: ConsentedTrustedRecipient,
        threatCategory: String,
        detectedSignals: List<String>,
        rawSummary: String,
        idempotencyKey: String = UUID.randomUUID().toString()
    ): ManagedAlertRecord {
        val sanitizedSignals = sanitizeSignals(detectedSignals)
        val redacted = redactSummary(rawSummary)

        val activeTransport = transport
        synchronized(lock) {
            processedIdempotencyKeys[idempotencyKey]?.let { return it }

            if (!config.ownerOptInEnabled) {
                return recordLocked(idempotencyKey, recipient.recipientId, AlertDeliveryLifecycleState.FAILED, null, redacted, "OWNER_OPT_IN_DISABLED")
            }
            if (recipient.revoked || !recipient.verifiedConsent) {
                return recordLocked(idempotencyKey, recipient.recipientId, AlertDeliveryLifecycleState.FAILED, null, redacted, "RECIPIENT_NOT_CONSENTED_OR_REVOKED")
            }

            val now = clockMs()
            val recent = historyByRecipient.getOrPut(recipient.recipientId) { mutableListOf() }
            recent.removeAll { (now - it) > 3_600_000L }
            if (recent.any { (now - it) < config.cooldownMs }) {
                return recordLocked(idempotencyKey, recipient.recipientId, AlertDeliveryLifecycleState.FAILED, null, redacted, "DUPLICATE_COOLDOWN_ACTIVE")
            }
            if (recent.size >= config.maxAlertsPerHour) {
                return recordLocked(idempotencyKey, recipient.recipientId, AlertDeliveryLifecycleState.FAILED, null, redacted, "HOURLY_RATE_LIMIT_EXCEEDED")
            }
            if (activeTransport == null) {
                return recordLocked(idempotencyKey, recipient.recipientId, AlertDeliveryLifecycleState.PROVIDER_UNCONFIGURED, null, redacted, "TRANSPORT_UNCONFIGURED")
            }
            // Reserve slot atomically before suspending network call to prevent concurrent duplicate send race
            recent.add(now)
        }

        val payload = TrustedContactDispatchPayload(
            recipientId = recipient.recipientId,
            threatCategory = redactSummary(threatCategory),
            detectedSignals = sanitizedSignals,
            safeSummary = redacted
        )
        val outcome = try {
            activeTransport?.sendAlert(payload)
                ?: TrustedContactDeliveryOutcome.BlockedUnconfigured("TRANSPORT_UNCONFIGURED")
        } catch (e: Exception) {
            TrustedContactDeliveryOutcome.Failed("TRANSPORT_EXCEPTION:${e.message ?: "error"}")
        }

        return synchronized(lock) {
            when (outcome) {
                is TrustedContactDeliveryOutcome.SentVerified -> {
                    val providerId = outcome.providerMessageId.trim()
                    if (providerId.isBlank() || providerId.equals("console-stub", ignoreCase = true)) {
                        recordLocked(idempotencyKey, recipient.recipientId, AlertDeliveryLifecycleState.PROVIDER_UNCONFIGURED, null, redacted, "CONSOLE_STUB_OR_MISSING_PROVIDER_ID")
                    } else {
                        recordLocked(idempotencyKey, recipient.recipientId, AlertDeliveryLifecycleState.PROVIDER_ACCEPTED, providerId, redacted, "PROVIDER_ACCEPTED")
                    }
                }
                is TrustedContactDeliveryOutcome.BlockedUnconfigured ->
                    recordLocked(idempotencyKey, recipient.recipientId, AlertDeliveryLifecycleState.PROVIDER_UNCONFIGURED, null, redacted, outcome.reason)
                is TrustedContactDeliveryOutcome.Failed ->
                    recordLocked(idempotencyKey, recipient.recipientId, AlertDeliveryLifecycleState.FAILED, null, redacted, outcome.reason)
            }
        }
    }

    private fun recordLocked(
        idempotencyKey: String,
        recipientId: String,
        state: AlertDeliveryLifecycleState,
        providerId: String?,
        summary: String,
        reason: String
    ): ManagedAlertRecord {
        val rec = ManagedAlertRecord(idempotencyKey, recipientId, state, providerId, summary, reason)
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
