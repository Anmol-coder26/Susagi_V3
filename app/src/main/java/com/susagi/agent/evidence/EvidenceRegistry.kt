package com.susagi.agent.evidence

import java.util.UUID

enum class EvidenceSourceType {
    DIRECT_OBSERVATION,
    DETERMINISTIC_FINDING,
    RETRIEVED_GUIDANCE,
    MODEL_INTERPRETATION,
    UNVERIFIED_SUSPICION,
    UNKNOWN_INFO,
    FAILED_INSPECTION
}

enum class EvidenceVerificationStatus {
    VERIFIED_LOCAL,
    SUSPECTED,
    UNVERIFIED,
    EXPIRED_OR_INVALID,
    FAILED
}

enum class EvidenceSensitivity {
    PUBLIC_GUIDANCE,
    METADATA_ONLY,
    SANITIZED_SNIPPET,
    RESTRICTED_DO_NOT_LOG
}

/**
 * Authoritative evidence record tracked by [EvidenceRegistry] (Directive 018 Part 9).
 * Prevents LLM hallucination or cross-incident/expired evidence forgery.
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
    val relatedEvidenceIds: List<String> = emptyList(),
    val sensitivityClassification: EvidenceSensitivity = EvidenceSensitivity.METADATA_ONLY,
    val canonicalDestination: String? = null,
    val expiresAtMs: Long = timestampMs + 3_600_000L
)

class EvidenceRegistry(private val clockMs: () -> Long = { System.currentTimeMillis() }) {
    private val records = linkedMapOf<String, EvidenceRecord>()

    @Synchronized
    fun register(record: EvidenceRecord): EvidenceRecord {
        records[record.evidenceId] = record
        return record
    }

    @Synchronized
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
        relatedIds: List<String> = emptyList()
    ): EvidenceRecord {
        val now = clockMs()
        val id = "ev-${records.size + 1}-${UUID.randomUUID().toString().take(6)}"
        val validRelated = relatedIds.filter { it in records }
        return register(
            EvidenceRecord(
                evidenceId = id,
                incidentId = incidentId,
                sessionId = sessionId,
                observationId = observationId,
                sourceType = sourceType,
                toolIdentifier = toolIdentifier,
                timestampMs = now,
                finding = finding.take(320),
                verificationStatus = verificationStatus,
                confidenceLimitations = confidenceLimitations,
                relatedEvidenceIds = validRelated,
                sensitivityClassification = sensitivity,
                canonicalDestination = canonicalDestination
            )
        )
    }

    @Synchronized
    fun validateReferences(
        incidentId: String,
        claimedIds: List<String>
    ): Pair<List<EvidenceRecord>, List<String>> {
        val now = clockMs()
        val valid = mutableListOf<EvidenceRecord>()
        val rejected = mutableListOf<String>()
        for (id in claimedIds.distinct()) {
            val rec = records[id]
            if (rec == null || rec.incidentId != incidentId || now > rec.expiresAtMs ||
                rec.verificationStatus == EvidenceVerificationStatus.EXPIRED_OR_INVALID
            ) {
                rejected.add(id)
            } else {
                valid.add(rec)
            }
        }
        return valid to rejected
    }

    @Synchronized
    fun getAllForIncident(incidentId: String): List<EvidenceRecord> {
        val now = clockMs()
        return records.values.filter { it.incidentId == incidentId && now <= it.expiresAtMs }
    }
}
