package com.susagi.agent.memory

import com.susagi.agent.contracts.ToolResult
import com.susagi.agent.evidence.EvidenceRecord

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
    val expiresAtMs: Long = createdAtMs + 7 * 86_400_000L,
    val sessionId: String? = null
)

data class SessionTurnMemory(
    val sessionId: String,
    val speaker: String,
    val redactedUtterance: String,
    val timestampMs: Long,
    val observedRiskBand: String
)

private data class WorkingInvestigationBucket(
    val toolResults: MutableList<ToolResult> = mutableListOf(),
    val evidence: MutableList<EvidenceRecord> = mutableListOf()
)

private data class SessionBucket(
    val turns: MutableList<SessionTurnMemory> = mutableListOf(),
    val requestedActions: MutableSet<String> = mutableSetOf(),
    val interventions: MutableList<String> = mutableListOf()
)

data class BoundedMemoryHintsResult(
    val hints: List<String>,
    val sourceIncidentIds: List<String>,
    val usedChars: Int
)

/**
 * 4-Tier Privacy-Conscious SGI Memory System (Directive 018 Part 10 / Directive 019 §4):
 * 1. Working memory: scoped cleanly per concurrent session/investigation so parallel runs stay isolated.
 * 2. Session memory: isolated per sessionId; turns & intervention counts wiped on close/consent withdrawal.
 * 3. Incident memory: bounded entity & finding retention with TTL expiry and deletion controls (no OTPs / raw audio).
 * 4. User preference memory: verified user settings only — models CANNOT mutate preferences.
 */
class SgiMemorySystem(
    private val maxIncidentEntries: Int = 100,
    private val maxSessionTurns: Int = 24,
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) {
    // 1. Working Memory (keyed per sessionId so concurrent investigations never clobber each other)
    private val workingBySession = linkedMapOf<String, WorkingInvestigationBucket>()

    // 2. Session Memory (keyed per sessionId so concurrent sessions stay isolated)
    private var activeSessionId: String? = null
    private val sessionsById = linkedMapOf<String, SessionBucket>()

    // 3. Incident Memory (minimal entity/finding memory with retention cap)
    private val incidentRecords = mutableListOf<IncidentMemoryEntry>()

    // 4. Verified User Preference Memory (never writable by LLM output)
    @Volatile
    private var verifiedPreferences: VerifiedUserPreferences = VerifiedUserPreferences()

    @Synchronized
    fun beginWorkingInvestigation(sessionId: String) {
        workingBySession[sessionId] = WorkingInvestigationBucket()
        activeSessionId = sessionId
        if (workingBySession.size > 32) {
            val oldestKey = workingBySession.keys.firstOrNull { it != sessionId }
            if (oldestKey != null) workingBySession.remove(oldestKey)
        }
    }

    @Synchronized
    fun addWorkingResult(result: ToolResult, evidence: List<EvidenceRecord>, sessionId: String? = activeSessionId) {
        val key = sessionId ?: activeSessionId ?: return
        val bucket = workingBySession.getOrPut(key) { WorkingInvestigationBucket() }
        bucket.toolResults.add(result)
        bucket.evidence.addAll(evidence)
    }

    @Synchronized
    fun clearWorkingMemory(sessionId: String? = null) {
        if (sessionId == null) {
            workingBySession.clear()
        } else {
            workingBySession.remove(sessionId)
        }
    }

    @Synchronized
    fun appendSessionTurn(turn: SessionTurnMemory, requestedActions: List<String> = emptyList()) {
        activeSessionId = turn.sessionId
        val bucket = sessionsById.getOrPut(turn.sessionId) { SessionBucket() }
        val safeTurn = turn.copy(redactedUtterance = redactSensitive(turn.redactedUtterance).take(200))
        bucket.turns.add(safeTurn)
        if (bucket.turns.size > maxSessionTurns) bucket.turns.removeAt(0)
        bucket.requestedActions.addAll(requestedActions)
        if (sessionsById.size > 16) {
            val oldest = sessionsById.keys.firstOrNull { it != turn.sessionId }
            if (oldest != null) sessionsById.remove(oldest)
        }
    }

    @Synchronized
    fun recordSessionIntervention(actionSummary: String, sessionId: String? = activeSessionId) {
        val key = sessionId ?: activeSessionId ?: return
        val bucket = sessionsById.getOrPut(key) { SessionBucket() }
        bucket.interventions.add(redactSensitive(actionSummary).take(160))
    }

    @Synchronized
    fun closeSessionAndPurge(sessionId: String? = null) {
        if (sessionId == null) {
            activeSessionId = null
            sessionsById.clear()
            workingBySession.clear()
        } else {
            sessionsById.remove(sessionId)
            workingBySession.remove(sessionId)
            if (activeSessionId == sessionId) {
                activeSessionId = sessionsById.keys.lastOrNull()
            }
        }
    }

    @Synchronized
    fun recordIncident(entry: IncidentMemoryEntry) {
        val now = clockMs()
        incidentRecords.removeAll { now > it.expiresAtMs }
        val sanitized = entry.copy(
            confirmedFindings = entry.confirmedFindings.map { redactSensitive(it) },
            entities = entry.entities.map { it.trim().lowercase() }.filter { it.isNotBlank() }.toSet()
        )
        incidentRecords.removeAll { it.incidentId == sanitized.incidentId }
        incidentRecords.add(0, sanitized)
        if (incidentRecords.size > maxIncidentEntries) {
            incidentRecords.subList(maxIncidentEntries, incidentRecords.size).clear()
        }
    }

    @Synchronized
    fun retrieveAuthorizedRelatedIncidents(
        queryEntities: Set<String>,
        queryCategory: String,
        currentSessionId: String? = null,
        includeCrossSessionSharedIncidents: Boolean = true
    ): List<IncidentMemoryEntry> {
        val now = clockMs()
        incidentRecords.removeAll { now > it.expiresAtMs }
        val normEntities = queryEntities.map { it.trim().lowercase() }.filter { it.isNotBlank() }.toSet()
        return incidentRecords
            .filter { now <= it.expiresAtMs }
            .filter { rec ->
                if (!includeCrossSessionSharedIncidents && rec.sessionId != null && currentSessionId != null && rec.sessionId != currentSessionId) {
                    false
                } else {
                    val entityMatch = normEntities.isNotEmpty() && (
                        (rec.entities intersect normEntities).isNotEmpty() ||
                            rec.entities.any { ent ->
                                normEntities.any { q ->
                                    q.length >= 5 && (ent.contains(q) || q.contains(ent))
                                }
                            }
                        )
                    val categoryMatch = queryCategory.isNotBlank() && (
                        rec.threatCategory.equals(queryCategory, ignoreCase = true) ||
                            (queryCategory.length >= 4 && (
                                rec.threatCategory.contains(queryCategory, ignoreCase = true) ||
                                    queryCategory.contains(rec.threatCategory, ignoreCase = true)
                                ))
                        )
                    entityMatch || categoryMatch
                }
            }
            .take(5)
    }

    /**
     * Retrieves sanitized, token/character-budgeted incident hints plus optional session-local turn hints
     * for injection into [com.susagi.agent.contracts.AgentModelRequest.incidentMemoryHints].
     */
    @Synchronized
    fun buildBoundedContextHints(
        queryEntities: Set<String>,
        queryCategory: String,
        sessionId: String?,
        maxBudgetChars: Int = 900,
        includeSessionTurns: Boolean = false
    ): BoundedMemoryHintsResult {
        val budget = maxBudgetChars.coerceIn(120, 4096)
        val related = retrieveAuthorizedRelatedIncidents(
            queryEntities = queryEntities,
            queryCategory = queryCategory,
            currentSessionId = sessionId,
            includeCrossSessionSharedIncidents = true
        )
        val hints = mutableListOf<String>()
        val sourceIds = mutableListOf<String>()
        var used = 0

        for (inc in related) {
            val topEntities = inc.entities.take(3).joinToString(",")
            val topFinding = inc.confirmedFindings.firstOrNull()?.take(80).orEmpty()
            val candidate = redactSensitive(
                "[PRIOR_INCIDENT id=${inc.incidentId} cat=${inc.threatCategory} entities=$topEntities status=${inc.resolutionStatus} finding=$topFinding]"
            ).take(220)
            if (used + candidate.length <= budget) {
                hints.add(candidate)
                sourceIds.add(inc.incidentId)
                used += candidate.length
            } else {
                break
            }
        }

        if (includeSessionTurns && sessionId != null) {
            val turns = sessionsById[sessionId]?.turns.orEmpty().takeLast(3)
            for (t in turns) {
                val candidate = redactSensitive("[SESSION_TURN ${t.speaker}]: ${t.redactedUtterance}").take(140)
                if (used + candidate.length <= budget) {
                    hints.add(candidate)
                    used += candidate.length
                } else {
                    break
                }
            }
        }

        return BoundedMemoryHintsResult(
            hints = hints,
            sourceIncidentIds = sourceIds,
            usedChars = used
        )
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
    fun snapshotSessionSummary(sessionId: String? = activeSessionId): List<String> {
        val id = sessionId ?: return emptyList()
        return sessionsById[id]?.turns?.takeLast(8)?.map { "[${it.speaker}]: ${it.redactedUtterance}" }.orEmpty()
    }

    @Synchronized
    fun sessionInterventionCount(sessionId: String? = activeSessionId): Int {
        val id = sessionId ?: return 0
        return sessionsById[id]?.interventions?.size ?: 0
    }

    private fun redactSensitive(text: String): String =
        text.replace(Regex("""\b\d{4,8}\b"""), "[CODE_REDACTED]")
            .replace(Regex("""(?:\+?91[- ]?)?[6-9]\d{9}"""), "[PHONE_REDACTED]")
            .replace(Regex("""\b[A-Za-z0-9._-]+@[A-Za-z0-9.-]+\b"""), "[VPA_REDACTED]")

    companion object {
        private val entityUrlRegex = Regex("""https?://[^\s<>"'\)]+""", RegexOption.IGNORE_CASE)
        private val entityVpaRegex = Regex("""\b[A-Za-z0-9._-]{2,}@[A-Za-z0-9]{2,}\b""")
        private val entityPhoneRegex = Regex("""(?:\+?91[- ]?)?[6-9]\d{9}""")
        private val redirectKeys = setOf("redirect", "next", "url", "dest", "destination", "target", "continue", "return_url")

        fun extractCorrelationEntities(
            rawText: String,
            explicitUrls: List<String> = emptyList(),
            callerOrSender: String? = null
        ): Set<String> {
            val entities = linkedSetOf<String>()
            val allUrls = (explicitUrls + entityUrlRegex.findAll(rawText).map { it.value }.toList()).distinct()
            for (u in allUrls) {
                val uri = runCatching { java.net.URI(u.trim()) }.getOrNull()
                uri?.host?.lowercase()?.takeIf { it.isNotBlank() }?.let { entities.add(it) }
                uri?.rawQuery?.split('&')?.forEach { pair ->
                    val parts = pair.split('=', limit = 2)
                    if (parts.size == 2 && parts[0].lowercase() in redirectKeys) {
                        val decoded = runCatching { java.net.URLDecoder.decode(parts[1], "UTF-8") }.getOrDefault(parts[1])
                        runCatching { java.net.URI(decoded.trim()).host?.lowercase() }.getOrNull()
                            ?.takeIf { it.isNotBlank() }
                            ?.let { entities.add(it) }
                    }
                }
            }
            entityVpaRegex.findAll(rawText).forEach { entities.add(it.value.lowercase()) }
            entityPhoneRegex.findAll(rawText).forEach {
                val digits = it.value.filter { ch -> ch.isDigit() }.takeLast(10)
                if (digits.length == 10) entities.add(digits)
            }
            callerOrSender?.trim()?.lowercase()?.takeIf { it.isNotBlank() && it !in setOf("unknown", "user_manual_scan") }?.let {
                val digits = it.filter { ch -> ch.isDigit() }.takeLast(10)
                entities.add(if (digits.length == 10) digits else it)
            }
            return entities
        }
    }

    @Synchronized
    fun correlateFastObservation(
        sessionId: String,
        channel: String,
        rawText: String,
        explicitUrls: List<String> = emptyList(),
        callerOrSender: String? = null,
        observedRiskBand: String,
        threatCategory: String,
        findingSummary: String,
        threatGraph: com.susagi.correlation.LightweightThreatGraph? = null
    ): BoundedMemoryHintsResult {
        val entities = extractCorrelationEntities(rawText, explicitUrls, callerOrSender)
        val prior = buildBoundedContextHints(
            queryEntities = entities,
            queryCategory = if (observedRiskBand == "LOW") "" else threatCategory,
            sessionId = sessionId,
            includeSessionTurns = true
        )
        if (entities.isNotEmpty() || observedRiskBand == "HIGH" || observedRiskBand == "REVIEW") {
            val now = clockMs()
            val fastId = "fast-${channel.lowercase()}-${sessionId.take(12)}-${now % 100000}"
            recordIncident(
                IncidentMemoryEntry(
                    incidentId = fastId,
                    createdAtMs = now,
                    threatCategory = threatCategory,
                    entities = entities,
                    confirmedFindings = listOf("[$channel/$observedRiskBand] $findingSummary".take(160)),
                    protectiveActionsTaken = emptyList(),
                    resolutionStatus = observedRiskBand,
                    sessionId = sessionId
                )
            )
            if (threatGraph != null && entities.isNotEmpty()) {
                val chanType = when (channel.uppercase()) {
                    "URL", "LINK" -> com.susagi.correlation.ThreatNodeType.URL
                    "QR_PAYLOAD", "UPI_PAYMENT" -> com.susagi.correlation.ThreatNodeType.QR_PAYLOAD
                    "CALL", "CALL_TRANSCRIPT" -> com.susagi.correlation.ThreatNodeType.CALL_SESSION
                    else -> com.susagi.correlation.ThreatNodeType.MESSAGE
                }
                val firstDomain = entities.firstOrNull { "." in it && "@" !in it }
                val firstVpa = entities.firstOrNull { "@" in it }
                threatGraph.linkObservation(
                    sourceChannelType = chanType,
                    sourceId = fastId,
                    extractedUrl = explicitUrls.firstOrNull(),
                    extractedDomain = firstDomain,
                    extractedVpa = firstVpa,
                    requestedAction = threatCategory,
                    timestampMs = now
                )
            }
        }
        return prior
    }
}
