package com.susagi.agent.evidence

import com.susagi.agent.contracts.ThreatRelevance
import com.susagi.safety.Risk

/**
 * Authoritative source categories tracked in [EvidenceRegistry] (Directive 018 Part 9).
 */
enum class EvidenceSourceType {
    DIRECT_OBSERVATION,
    DETERMINISTIC_FINDING,
    RAG_KNOWLEDGE,
    MEMORY_RECORD,
    LIVE_TRANSCRIPT,
    GRAPH_CORRELATION,
    INFERENCE_HYPOTHESIS
}

enum class EvidenceVerificationStatus {
    VERIFIED_LOCAL,
    VERIFIED_REMOTE,
    SUSPECTED,
    UNVERIFIED,
    FAILED,
    STALE_OR_EXPIRED
}

enum class EvidenceSensitivity {
    PUBLIC_SAFE,
    METADATA_ONLY,
    REDACTED_SUMMARY,
    SENSITIVE_LOCAL_ONLY
}

/**
 * Authoritative evidence record tracked by [EvidenceRegistry] (Directive 018 Part 9 / Directive 019 §6).
 */
data class EvidenceRecord(
    val evidenceId: String,
    val incidentId: String,
    val sessionId: String,
    val observationId: String,
    val sourceType: EvidenceSourceType,
    val toolIdentifier: String,
    val timestampMs: Long,
    val finding: String,
    val verificationStatus: EvidenceVerificationStatus,
    val confidenceLimitations: String,
    val canonicalDestination: String? = null,
    val sensitivity: EvidenceSensitivity = EvidenceSensitivity.METADATA_ONLY,
    val expiresAtMs: Long = timestampMs + 3_600_000L, // 1h strict validity window unless renewed
    val threatRelevance: ThreatRelevance = ThreatRelevance.UNCERTAIN,
    val observedRisk: Risk = Risk.LOW,
    val findingCategory: String = "UNSPECIFIED",
    val isCorroborated: Boolean = false,
    val canonicalAction: String? = null
) {
    fun semanticDedupKey(): String =
        "${canonicalDestination.orEmpty().lowercase()}|${findingCategory.lowercase()}|${finding.trim().lowercase()}"

    fun isActionableDangerFloor(): Boolean =
        threatRelevance == ThreatRelevance.DANGEROUS_THREAT_FLOOR &&
            verificationStatus != EvidenceVerificationStatus.FAILED &&
            verificationStatus != EvidenceVerificationStatus.UNVERIFIED &&
            verificationStatus != EvidenceVerificationStatus.STALE_OR_EXPIRED
}

data class EvidenceValidationResult(
    val validRecords: List<EvidenceRecord>,
    val rejectedIds: List<String>,
    val rejectionReasons: Map<String, String> = emptyMap(),
    val corroboratingGroupCount: Int = 0
)

/**
 * Incident-scoped registry binding every [EvidenceRecord] to an authoritative non-forgeable ID (`ev-<seq>-<hash>`).
 * Models CANNOT invent evidence IDs or cite stale, cross-incident, cross-session, failed, or destination-mismatched references.
 */
class EvidenceRegistry(private val clockMs: () -> Long = { System.currentTimeMillis() }) {
    private val lock = Any()
    private val records = linkedMapOf<String, EvidenceRecord>()
    private var counter = 0

    fun registerToolFinding(
        incidentId: String,
        sessionId: String,
        observationId: String,
        sourceType: EvidenceSourceType,
        toolIdentifier: String,
        finding: String,
        verificationStatus: EvidenceVerificationStatus,
        confidenceLimitations: String,
        canonicalDestination: String? = null,
        sensitivity: EvidenceSensitivity = EvidenceSensitivity.METADATA_ONLY,
        ttlMs: Long = 3_600_000L,
        threatRelevance: ThreatRelevance = ThreatRelevance.UNCERTAIN,
        observedRisk: Risk = Risk.LOW,
        findingCategory: String = "UNSPECIFIED",
        isCorroborated: Boolean = false,
        canonicalAction: String? = null
    ): EvidenceRecord = synchronized(lock) {
        counter++
        val now = clockMs()
        val id = "ev-$counter-${Integer.toHexString((incidentId + toolIdentifier + counter).hashCode()).take(4)}"
        val rec = EvidenceRecord(
            evidenceId = id,
            incidentId = incidentId,
            sessionId = sessionId,
            observationId = observationId,
            sourceType = sourceType,
            toolIdentifier = toolIdentifier,
            timestampMs = now,
            finding = finding,
            verificationStatus = verificationStatus,
            confidenceLimitations = confidenceLimitations,
            canonicalDestination = canonicalDestination,
            sensitivity = sensitivity,
            expiresAtMs = now + ttlMs,
            threatRelevance = threatRelevance,
            observedRisk = observedRisk,
            findingCategory = findingCategory,
            isCorroborated = isCorroborated,
            canonicalAction = canonicalAction
        )
        records[id] = rec
        rec
    }

    fun validateReferences(incidentId: String, candidateIds: List<String>): Pair<List<EvidenceRecord>, List<String>> {
        val detail = validateReferencesDetailed(incidentId, candidateIds)
        return detail.validRecords to detail.rejectedIds
    }

    fun validateReferencesDetailed(
        incidentId: String,
        candidateIds: List<String>,
        sessionId: String? = null,
        targetDestination: String? = null,
        targetAction: String? = null
    ): EvidenceValidationResult = synchronized(lock) {
        val now = clockMs()
        val valid = mutableListOf<EvidenceRecord>()
        val rejected = mutableListOf<String>()
        val reasons = linkedMapOf<String, String>()

        for (rawId in candidateIds.distinct()) {
            val id = rawId.trim()
            val rec = records[id]
            val rejectReason = when {
                rec == null -> "NOT_REGISTERED"
                rec.incidentId != incidentId -> "WRONG_INCIDENT"
                sessionId != null && rec.sessionId != sessionId -> "WRONG_SESSION"
                now > rec.expiresAtMs || rec.verificationStatus == EvidenceVerificationStatus.STALE_OR_EXPIRED -> "EXPIRED"
                rec.verificationStatus == EvidenceVerificationStatus.FAILED -> "FAILED_TOOL_OUTPUT_CANNOT_SUPPORT_CLAIM"
                targetDestination != null &&
                    !rec.canonicalDestination.isNullOrBlank() &&
                    !rec.canonicalDestination.equals(targetDestination, ignoreCase = true) -> "DESTINATION_MISMATCH"
                targetAction != null &&
                    !rec.canonicalAction.isNullOrBlank() &&
                    !rec.canonicalAction.equals(targetAction, ignoreCase = true) -> "ACTION_MISMATCH"
                else -> null
            }
            if (rejectReason != null) {
                rejected.add(id)
                reasons[id] = rejectReason
            } else if (rec != null) {
                valid.add(rec)
            }
        }
        val corroboratingGroups = valid
            .filter {
                it.verificationStatus != EvidenceVerificationStatus.FAILED &&
                    it.verificationStatus != EvidenceVerificationStatus.UNVERIFIED
            }
            .distinctBy { it.semanticDedupKey() }
            .size
        EvidenceValidationResult(
            validRecords = valid,
            rejectedIds = rejected,
            rejectionReasons = reasons,
            corroboratingGroupCount = corroboratingGroups
        )
    }

    fun getAllForIncident(incidentId: String, sessionId: String? = null): List<EvidenceRecord> = synchronized(lock) {
        val now = clockMs()
        records.values.filter {
            it.incidentId == incidentId &&
                (sessionId == null || it.sessionId == sessionId) &&
                now <= it.expiresAtMs
        }
    }

    fun countDistinctActiveHighDangerFindings(incidentId: String, sessionId: String? = null): Int = synchronized(lock) {
        getAllForIncident(incidentId, sessionId)
            .filter { it.isActionableDangerFloor() }
            .distinctBy { it.semanticDedupKey() }
            .size
    }
}
