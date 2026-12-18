package com.susagi.trustledger

import org.json.JSONArray
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Locale
import java.util.UUID

enum class TrustLedgerEventType {
    CALL_STARTED,
    TRANSCRIPT_CAPTURED,
    AI_ASSESSMENT,
    TOOL_EXECUTED,
    WARNING_PRESENTED,
    ACTION_AUTHORIZED,
    ACTION_EXECUTED,
    NOTIFICATION_DISPATCHED,
    CALL_ENDED
}

/**
 * Wire verification status aligned strictly with `trustledger_event_v1.schema.json`.
 * [VERIFIED] is reserved exclusively for authenticated backend checkpoints.
 */
enum class TrustLedgerVerificationStatus {
    VERIFIED,
    PENDING_VERIFICATION,
    PENDING_SYNC,
    INTEGRITY_VIOLATION,
    UNAVAILABLE
}

/**
 * Fine-grained honesty classification distinguishing local hash-chain checks,
 * development adapter sync, authoritative backend verification, and incomplete history.
 */
enum class TrustLedgerIntegrityLevel {
    AUTHENTICATED_BACKEND_VERIFIED,
    LOCALLY_VERIFIED_HASH_CHAIN,
    PENDING_BACKEND_VERIFICATION,
    INTEGRITY_VIOLATION,
    INCOMPLETE_AUDIT_HISTORY,
    VERIFICATION_UNAVAILABLE
}

enum class TrustLedgerSyncState {
    LOCAL_ONLY,
    PENDING_SYNC,
    SYNCED,
    CONFLICT,
    FAILED
}

data class TrustLedgerEvent(
    val eventId: String = "tl-" + UUID.randomUUID().toString().replace("-", "").take(16),
    val incidentId: String,
    val sessionId: String,
    val sequenceNumber: Long,
    val eventType: TrustLedgerEventType,
    val timestampMs: Long = System.currentTimeMillis(),
    val actor: String,
    val modelIdentity: String = "",
    val riskBand: String = "UNKNOWN",
    val summary: String,
    val evidenceRefs: List<String> = emptyList(),
    val prevHash: String,
    val eventHash: String,
    val syncState: TrustLedgerSyncState = TrustLedgerSyncState.PENDING_SYNC,
    val verificationStatus: TrustLedgerVerificationStatus = TrustLedgerVerificationStatus.PENDING_VERIFICATION,
    val isDemoRecord: Boolean = false
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("schemaVersion", TrustLedgerCanonicalizer.SCHEMA_VERSION)
        put("eventId", eventId)
        put("incidentId", incidentId)
        put("sessionId", sessionId)
        put("sequenceNumber", sequenceNumber)
        put("eventType", eventType.name)
        put("timestampMs", timestampMs)
        put("actor", actor)
        put("modelIdentity", modelIdentity)
        put("riskBand", TrustLedgerCanonicalizer.normalizeRiskBand(riskBand))
        put("summary", summary)
        put("evidenceRefs", JSONArray(evidenceRefs))
        put("prevHash", prevHash)
        put("eventHash", eventHash)
        put("syncState", syncState.name)
        put("verificationStatus", verificationStatus.name)
        put("isDemoRecord", isDemoRecord)
    }
}

data class TrustLedgerCheckpoint(
    val checkpointId: String,
    val incidentId: String,
    val lastSequenceNumber: Long,
    val rootHash: String,
    val verifiedAtMs: Long,
    val providerLabel: String,
    val isProductionBackend: Boolean,
    val checkpointSignature: String? = null,
    val checkpointKeyMode: String = "",
    val schemaVersion: String = TrustLedgerCanonicalizer.SCHEMA_VERSION
)

data class TrustLedgerIncidentHealth(
    val incidentId: String,
    val missedCount: Int = 0,
    val failedWriteCount: Int = 0,
    val lastErrorReason: String? = null
) {
    val totalLossCount: Int get() = missedCount + failedWriteCount
}

data class TrustLedgerIncidentSummary(
    val incidentId: String,
    val sessionId: String,
    val eventCount: Int,
    val latestRiskBand: String,
    val latestTimestampMs: Long,
    val modelIdentity: String,
    val verificationStatus: TrustLedgerVerificationStatus,
    val integrityLevel: TrustLedgerIntegrityLevel,
    val pendingSyncCount: Int,
    val violationCount: Int,
    val missedOrFailedCount: Int = 0,
    val anchoredSequence: Long = 0L,
    val isDemoRecord: Boolean = false
)

/**
 * Deterministic canonical serializer + SHA-256 hash-chain builder + privacy minimizer
 * aligned byte-for-byte with Harsh's `trustledger_v1_test_vectors.json` & shared contract.
 */
object TrustLedgerCanonicalizer {
    const val SCHEMA_VERSION: String = "trustledger-v1"
    const val GENESIS_HASH: String = "0000000000000000000000000000000000000000000000000000000000000000"

    private val digitRunRegex = Regex("""\b\d{4,12}\b""")
    private val longDigitsRegex = Regex("""\b\d{4,19}\b""")
    private val urlRegex = Regex("""(?i)\bhttps?://\S+|\bwww\.\S+""")
    private val upiOrEmailRegex = Regex("""\b[A-Za-z0-9._%+\-]{2,}@[A-Za-z0-9.\-]{2,}\b""")
    private val phoneRegex = Regex("""(?<!\w)\+?\d[\d\s\-]{7,16}\d(?!\w)""")
    private val secretWordRegex = Regex("""(?i)\b(?:otp|pin|cvv|password|passcode|mpin|upi\s*pin)\s*[:=#]?\s*\S+""")

    fun normalizeRiskBand(raw: String): String = when (raw.trim().uppercase(Locale.ROOT)) {
        "HIGH" -> "HIGH"
        "LOW", "SAFE" -> "LOW"
        "MEDIUM", "REVIEW", "MODERATE" -> "MEDIUM"
        "CRITICAL", "SEVERE" -> "CRITICAL"
        else -> "UNKNOWN"
    }

    /**
     * Strict V1 wire redaction matching Harsh's contract (`\b\d{4,12}\b -> [REDACTED_DIGITS]`).
     */
    fun sanitizeSummary(raw: String, maxLen: Int = 220): String {
        val redacted = digitRunRegex.replace(raw.trim()) { "[REDACTED_DIGITS]" }
        return redacted.replace('\n', ' ').take(maxLen)
    }

    /**
     * Extended privacy minimizer applied to runtime SuSagi summaries before persistence and hashing
     * so URLs, UPI handles, emails, phones, OTP/PIN/password tokens, and `|` delimiters never enter the ledger.
     */
    fun redactSensitiveText(raw: String, maxLen: Int = 220): String {
        var s = raw.trim()
        s = secretWordRegex.replace(s) { "[REDACTED_CREDENTIAL]" }
        s = urlRegex.replace(s) { "[REDACTED_URL]" }
        s = upiOrEmailRegex.replace(s) { "[REDACTED_HANDLE]" }
        s = phoneRegex.replace(s) { "[REDACTED_PHONE]" }
        s = longDigitsRegex.replace(s) { "[REDACTED_DIGITS]" }
        s = s.replace('|', '/').replace('\n', ' ').replace('\r', ' ')
        return s.take(maxLen)
    }

    fun sanitizeFreeField(raw: String, maxLen: Int = 128): String =
        raw.trim().replace('|', '/').replace('\n', ' ').replace('\r', ' ').take(maxLen)

    fun sanitizeEvidenceRefs(refs: List<String>): List<String> =
        refs.mapNotNull { r ->
            val cleaned = r.trim().replace('|', '/').replace(',', ';').replace('\n', ' ').take(256)
            cleaned.takeIf { it.isNotEmpty() }
        }

    fun sha256Prefix(raw: String, hexChars: Int = 10): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(raw.toByteArray(StandardCharsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }.take(hexChars)
    }

    fun canonicalPayload(
        incidentId: String,
        sessionId: String,
        sequenceNumber: Long,
        eventType: TrustLedgerEventType,
        timestampMs: Long,
        actor: String,
        modelIdentity: String,
        riskBand: String,
        summary: String,
        evidenceRefs: List<String>,
        prevHash: String
    ): String {
        val refs = evidenceRefs.sorted().joinToString(",")
        return listOf(
            "v1",
            prevHash,
            incidentId,
            sessionId,
            sequenceNumber.toString(),
            eventType.name,
            timestampMs.toString(),
            actor,
            modelIdentity,
            riskBand,
            summary,
            refs
        ).joinToString("|")
    }

    fun computeEventHash(
        incidentId: String,
        sessionId: String,
        sequenceNumber: Long,
        eventType: TrustLedgerEventType,
        timestampMs: Long,
        actor: String,
        modelIdentity: String,
        riskBand: String,
        summary: String,
        evidenceRefs: List<String>,
        prevHash: String
    ): String {
        val canonical = canonicalPayload(
            incidentId = incidentId,
            sessionId = sessionId,
            sequenceNumber = sequenceNumber,
            eventType = eventType,
            timestampMs = timestampMs,
            actor = actor,
            modelIdentity = modelIdentity,
            riskBand = riskBand,
            summary = summary,
            evidenceRefs = evidenceRefs,
            prevHash = prevHash
        )
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(canonical.toByteArray(StandardCharsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun computeEventHash(event: TrustLedgerEvent): String = computeEventHash(
        incidentId = event.incidentId,
        sessionId = event.sessionId,
        sequenceNumber = event.sequenceNumber,
        eventType = event.eventType,
        timestampMs = event.timestampMs,
        actor = event.actor,
        modelIdentity = event.modelIdentity,
        riskBand = event.riskBand,
        summary = event.summary,
        evidenceRefs = event.evidenceRefs,
        prevHash = event.prevHash
    )
}
