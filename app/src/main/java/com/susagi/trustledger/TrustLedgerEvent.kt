package com.susagi.trustledger

import org.json.JSONArray
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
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

enum class TrustLedgerVerificationStatus {
    VERIFIED,
    PENDING_VERIFICATION,
    PENDING_SYNC,
    INTEGRITY_VIOLATION,
    UNAVAILABLE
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
        put("eventId", eventId)
        put("incidentId", incidentId)
        put("sessionId", sessionId)
        put("sequenceNumber", sequenceNumber)
        put("eventType", eventType.name)
        put("timestampMs", timestampMs)
        put("actor", actor)
        put("modelIdentity", modelIdentity)
        put("riskBand", riskBand)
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
    val isProductionBackend: Boolean
)

data class TrustLedgerIncidentSummary(
    val incidentId: String,
    val sessionId: String,
    val eventCount: Int,
    val latestRiskBand: String,
    val latestTimestampMs: Long,
    val modelIdentity: String,
    val verificationStatus: TrustLedgerVerificationStatus,
    val pendingSyncCount: Int,
    val violationCount: Int,
    val isDemoRecord: Boolean
)

/**
 * Deterministic canonical serializer + SHA-256 hash-chain builder for TrustLedger events.
 * Compatible with Harsh's shared contract until final cryptographic vector handover.
 */
object TrustLedgerCanonicalizer {
    const val GENESIS_HASH: String = "0000000000000000000000000000000000000000000000000000000000000000"

    private val digitRunRegex = Regex("""\b\d{4,12}\b""")

    fun sanitizeSummary(raw: String, maxLen: Int = 220): String {
        val redacted = digitRunRegex.replace(raw.trim()) { "[REDACTED_DIGITS]" }
        return redacted.replace('\n', ' ').take(maxLen)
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
