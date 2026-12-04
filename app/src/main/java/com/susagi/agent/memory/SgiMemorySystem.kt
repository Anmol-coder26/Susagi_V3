package com.susagi.agent.memory

import com.susagi.agent.contracts.ToolResult
import com.susagi.agent.evidence.EvidenceRecord
import java.util.UUID

enum class PreferredLanguageCode { EN, HI, HINGLISH }

data class VerifiedUserPreferences(
    val preferredLanguage: PreferredLanguageCode = PreferredLanguageCode.EN,
    val realTimeCallProtectionEnabled: Boolean = false,
    val strictAutoTerminationOptIn: Boolean = false,
    val trustedContactAlertsEnabled: Boolean = false,
    val automatedOutboundCallOptIn: Boolean = false,
    val explicitRemoteAiConsent: Boolean = false,
    val remoteAiActiveDisclaimerAccepted: Boolean = false
)

data class IncidentMemoryEntry(
    val incidentId: String,
    val createdAtMs: Long,
    val threatCategory: String,
    val entities: Set<String>, // Normalized domains, VPAs, phone tokens — never OTPs or raw audio
    val confirmedFindings: List<String>,
    val protectiveActionsTaken: List<String>,
    val resolutionStatus: String,
    val expiresAtMs: Long = createdAtMs + 7 * 86_400_000L
)

data class SessionTurnMemory(
    val sessionId: String,
    val speaker: String,
    val redactedUtterance: String,
    val timestampMs: Long,
    val observedRiskBand: String
)

/**
 * 4-Tier Privacy-Conscious SGI Memory System (Directive 018 Part 10):
 * 1. Working memory: scoped strictly to the active investigation.
 * 2. Session memory: active call/conversation turns & intervention count; wiped on close/consent withdrawal.
 * 3. Incident memory: bounded entity & finding retention with TTL expiry and deletion controls (no OTPs / raw audio).
 * 4. User preference memory: verified user settings only — models CANNOT mutate preferences.
 */
class SgiMemorySystem(
    private val maxIncidentEntries: Int = 100,
    private val maxSessionTurns: Int = 24,
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) {
    // 1. Working Memory (transient investigation context)
    private val workingToolResults = mutableListOf<ToolResult>()
    private val workingEvidence = mutableListOf<EvidenceRecord>()

    // 2. Session Memory (bounded speaker-attributed context)
    private var currentSessionId: String? = null
    private val sessionTurns = mutableListOf<SessionTurnMemory>()
    private val sessionRequestedActions = mutableSetOf<String>()
    private val sessionInterventions = mutableListOf<String>()

    // 3. Incident Memory (minimal entity/finding memory with retention cap)
    private val incidentRecords = mutableListOf<IncidentMemoryEntry>()

    // 4. Verified User Preference Memory (never writable by LLM output)
    @Volatile
    private var verifiedPreferences: VerifiedUserPreferences = VerifiedUserPreferences()

    @Synchronized
    fun beginWorkingInvestigation(sessionId: String) {
        workingToolResults.clear()
        workingEvidence.clear()
        if (currentSessionId != sessionId) {
            currentSessionId = sessionId
            sessionTurns.clear()
            sessionRequestedActions.clear()
            sessionInterventions.clear()
        }
    }

    @Synchronized
    fun addWorkingResult(result: ToolResult, evidence: List<EvidenceRecord>) {
        workingToolResults.add(result)
        workingEvidence.addAll(evidence)
    }

    @Synchronized
    fun clearWorkingMemory() {
        workingToolResults.clear()
        workingEvidence.clear()
    }

    @Synchronized
    fun appendSessionTurn(turn: SessionTurnMemory, requestedActions: List<String> = emptyList()) {
        if (turn.sessionId != currentSessionId) {
            currentSessionId = turn.sessionId
            sessionTurns.clear()
            sessionRequestedActions.clear()
            sessionInterventions.clear()
        }
        val safeTurn = turn.copy(redactedUtterance = redactSensitive(turn.redactedUtterance).take(200))
        sessionTurns.add(safeTurn)
        if (sessionTurns.size > maxSessionTurns) sessionTurns.removeAt(0)
        sessionRequestedActions.addAll(requestedActions)
    }

    @Synchronized
    fun recordSessionIntervention(actionSummary: String) {
        sessionInterventions.add(actionSummary)
    }

    @Synchronized
    fun closeSessionAndPurge() {
        currentSessionId = null
        sessionTurns.clear()
        sessionRequestedActions.clear()
        sessionInterventions.clear()
        clearWorkingMemory()
    }

    @Synchronized
    fun recordIncident(entry: IncidentMemoryEntry) {
        val now = clockMs()
        incidentRecords.removeAll { now > it.expiresAtMs }
        val sanitized = entry.copy(
            confirmedFindings = entry.confirmedFindings.map { redactSensitive(it) },
            entities = entry.entities.map { it.trim().lowercase() }.filter { it.isNotBlank() }.toSet()
        )
        incidentRecords.add(0, sanitized)
        if (incidentRecords.size > maxIncidentEntries) {
            incidentRecords.subList(maxIncidentEntries, incidentRecords.size).clear()
        }
    }

    @Synchronized
    fun retrieveAuthorizedRelatedIncidents(queryEntities: Set<String>, queryCategory: String): List<IncidentMemoryEntry> {
        val now = clockMs()
        val normEntities = queryEntities.map { it.trim().lowercase() }.filter { it.isNotBlank() }.toSet()
        return incidentRecords
            .filter { now <= it.expiresAtMs }
            .filter { rec ->
                (normEntities.isNotEmpty() && (rec.entities intersect normEntities).isNotEmpty()) ||
                    (queryCategory.isNotBlank() && rec.threatCategory.equals(queryCategory, ignoreCase = true))
            }
            .take(5)
    }

    @Synchronized
    fun deleteIncident(incidentId: String): Boolean = incidentRecords.removeAll { it.incidentId == incidentId }

    @Synchronized
    fun wipeAllIncidents() {
        incidentRecords.clear()
    }

    fun getVerifiedPreferences(): VerifiedUserPreferences = verifiedPreferences

    /** Only explicit owner/UI configuration callers may update verified preferences. */
    fun updateVerifiedPreferences(prefs: VerifiedUserPreferences) {
        verifiedPreferences = prefs
    }

    @Synchronized
    fun snapshotSessionSummary(): List<String> =
        sessionTurns.takeLast(8).map { "[${it.speaker}]: ${it.redactedUtterance}" }

    @Synchronized
    fun incidentCount(): Int = incidentRecords.size

    private fun redactSensitive(text: String): String {
        return text
            .replace(Regex("""\b\d{4,8}\b"""), "[CODE_REDACTED]")
            .replace(Regex("""(?:\+?91[- ]?)?[6-9]\d{9}"""), "[PHONE_REDACTED]")
    }
}
