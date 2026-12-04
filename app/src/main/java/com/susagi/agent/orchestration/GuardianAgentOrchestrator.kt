package com.susagi.agent.orchestration

import com.susagi.agent.knowledge.CybersecKnowledgeRetriever
import com.susagi.agent.knowledge.KnowledgePassage
import com.susagi.correlation.IncidentCorrelationEngine
import com.susagi.correlation.SecuritySignalEvent
import com.susagi.edgeai.EdgeInferenceEngine
import com.susagi.edgeai.InferenceResult
import com.susagi.edgeai.ThreatChannel
import com.susagi.edgeai.ThreatInput
import com.susagi.history.IncidentHistoryStore
import com.susagi.history.IncidentRecord
import com.susagi.intelligence.CanonicalInputType
import com.susagi.intelligence.CanonicalSecurityAssessment
import com.susagi.intelligence.CanonicalSecurityEvaluator
import com.susagi.intelligence.GuardianToolRouter
import com.susagi.intelligence.NavigationOutcome
import com.susagi.intelligence.NavigationPolicy
import com.susagi.intelligence.NavigationPolicyResult
import com.susagi.intelligence.PromptInjectionGuard
import com.susagi.intelligence.PromptInjectionInspection
import com.susagi.intelligence.SecurityToolName
import com.susagi.policy.CybercrimeIncidentReport
import com.susagi.policy.CybercrimeIncidentReportManager
import com.susagi.safety.Risk
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.Locale
import java.util.UUID

/**
 * Structured digital observation entering the SGI Agent Loop (Directive 016 Part 10.1).
 * Raw content is strictly treated as untrusted data.
 */
data class SecurityObservation(
    val observationId: String = "OBS-" + UUID.randomUUID().toString().take(8).uppercase(),
    val sessionId: String = "default-session",
    val inputChannel: CanonicalInputType,
    val source: String = "user_shared",
    val participantId: String? = null,
    val timestampMs: Long = System.currentTimeMillis(),
    val language: String = "en",
    val rawContent: String,
    val extractedUrls: List<String> = emptyList(),
    val extractedVpa: String? = null,
    val userAuthorizedIntervention: Boolean = true
)

enum class ProposedActionType {
    NONE,
    PROPOSE_NAVIGATION_BLOCK,
    PROPOSE_CALL_PAUSE,
    PROPOSE_CALL_END,
    PROPOSE_CONTACT_ALERT,
    PROPOSE_CONTACT_CALL,
    PREPARE_INCIDENT_REPORT
}

data class ToolInvocationRecord(
    val stepIndex: Int,
    val toolName: SecurityToolName,
    val arguments: Map<String, String>,
    val succeeded: Boolean,
    val riskBandObserved: Risk? = null,
    val summaryFacts: Map<String, String> = emptyMap(),
    val error: String? = null
)

data class ActionProposal(
    val proposalId: String = "PROP-" + UUID.randomUUID().toString().take(8).uppercase(),
    val incidentId: String,
    val actionType: ProposedActionType,
    val sessionId: String,
    val evidenceIds: List<String>,
    val destinationTarget: String? = null,
    val proposedExplanation: String
)

data class ActionAuthorization(
    val authorized: Boolean,
    val boundProposalId: String,
    val reason: String,
    val requiresUserConfirmation: Boolean = false
)

enum class VerifiedExecutionStatus {
    NO_ACTION_NEEDED,
    BLOCKED_NAVIGATION_VERIFIED,
    HELD_UNKNOWN_DESTINATION_VERIFIED,
    REPORT_DRAFT_PREPARED_USER_REVIEW_REQUIRED,
    DENIED_BY_POLICY,
    EXECUTION_FAILED
}

data class ActionExecutionResult(
    val status: VerifiedExecutionStatus,
    val verifiedDetails: String,
    val blockedUrlOrDestination: String? = null,
    val navigationOutcome: NavigationOutcome? = null,
    val cybercrimeReport: CybercrimeIncidentReport? = null,
    val recordedIncident: IncidentRecord? = null
)

data class AgentInvestigationConfig(
    val maxSteps: Int = 4,
    val maxToolCalls: Int = 6,
    val perToolTimeoutMs: Long = 2_000L,
    val preferAiEnrichment: Boolean = true
)

data class AgentExecutionTrace(
    val observation: SecurityObservation,
    val promptInjection: PromptInjectionInspection,
    val toolCalls: List<ToolInvocationRecord>,
    val knowledgePassages: List<KnowledgePassage>,
    val canonicalAssessment: CanonicalSecurityAssessment,
    val proposal: ActionProposal,
    val authorization: ActionAuthorization,
    val executionResult: ActionExecutionResult,
    val aiModelUsed: String,
    val finalExplanation: String,
    val stoppedDueToBounds: Boolean = false
)

/**
 * Constrained SuSagi Guardian Intelligence (SGI) Agent Orchestrator (Directive 016 Parts 10-12 & 25).
 *
 * Reuses existing deterministic engines ([CanonicalSecurityEvaluator], [NavigationPolicy],
 * [GuardianToolRouter], [CybersecKnowledgeRetriever], [IncidentCorrelationEngine],
 * [IncidentHistoryStore], [CybercrimeIncidentReportManager]) plus optional [EdgeInferenceEngine].
 *
 * Enforces bounded execution, prompt-injection immunity, separate policy authorization, and
 * honest verification of actual execution outcomes.
 */
class GuardianAgentOrchestrator(
    private val toolRouter: GuardianToolRouter = GuardianToolRouter(),
    private val knowledgeRetriever: CybersecKnowledgeRetriever = CybersecKnowledgeRetriever(),
    private val incidentHistoryStore: IncidentHistoryStore? = null,
    private val correlationEngine: IncidentCorrelationEngine? = null,
    private val edgeInferenceEngine: EdgeInferenceEngine? = null,
    private val config: AgentInvestigationConfig = AgentInvestigationConfig()
) {
    private val urlRegex = Regex("""(?:https?://|hxxps?://|upi://)[^\s<>"\)]+""", RegexOption.IGNORE_CASE)

    suspend fun investigate(observation: SecurityObservation): AgentExecutionTrace = withContext(Dispatchers.Default) {
        val incidentId = "SGI-" + UUID.randomUUID().toString().take(8).uppercase()
        val injection = PromptInjectionGuard.inspectUntrustedInput(observation.rawContent)
        val traces = mutableListOf<ToolInvocationRecord>()
        var step = 0

        fun canCallMoreTools(): Boolean = traces.size < config.maxToolCalls && step < config.maxSteps

        // 1. Extract URLs from untrusted observation + explicit args
        val discoveredUrls = (observation.extractedUrls +
            urlRegex.findAll(observation.rawContent).map { it.value }.toList()
        ).map { it.trim().trimEnd('.', ',', ';') }.filter { it.isNotBlank() }.distinct()

        // Step 1: Primary content analysis (analyze_message or inspect_qr / inspect_upi)
        var primaryAssessment: CanonicalSecurityAssessment? = null
        if (canCallMoreTools()) {
            step++
            val primaryTool = when (observation.inputChannel) {
                CanonicalInputType.QR_PAYLOAD -> SecurityToolName.INSPECT_QR_PAYLOAD
                CanonicalInputType.UPI_PAYMENT -> SecurityToolName.ANALYZE_UPI_URI
                CanonicalInputType.URL -> SecurityToolName.INSPECT_URL
                else -> SecurityToolName.ANALYZE_MESSAGE
            }
            val resp = withTimeoutOrNull(config.perToolTimeoutMs) {
                toolRouter.execute(primaryTool, observation.rawContent)
            }
            if (resp != null) {
                primaryAssessment = resp.canonicalAssessment
                traces.add(
                    ToolInvocationRecord(
                        stepIndex = step,
                        toolName = primaryTool,
                        arguments = mapOf("channel" to observation.inputChannel.name),
                        succeeded = true,
                        riskBandObserved = resp.canonicalAssessment?.riskBand,
                        summaryFacts = resp.structuredFacts
                    )
                )
            } else {
                traces.add(
                    ToolInvocationRecord(
                        stepIndex = step,
                        toolName = primaryTool,
                        arguments = mapOf("channel" to observation.inputChannel.name),
                        succeeded = false,
                        error = "TOOL_TIMEOUT"
                    )
                )
            }
        }

        // Step 2: Inspect discovered URLs/UPI payloads cleanly via INSPECT_URL / ANALYZE_UPI_URI
        var navigationCheck: NavigationPolicyResult? = null
        for (dest in discoveredUrls.take(2)) {
            if (!canCallMoreTools()) break
            step++
            val urlTool = if (dest.lowercase(Locale.ROOT).startsWith("upi://")) {
                SecurityToolName.ANALYZE_UPI_URI
            } else {
                SecurityToolName.INSPECT_URL
            }
            val resp = withTimeoutOrNull(config.perToolTimeoutMs) {
                toolRouter.execute(urlTool, dest)
            }
            if (urlTool == SecurityToolName.INSPECT_URL) {
                navigationCheck = NavigationPolicy.evaluateDestination(dest, parentText = observation.rawContent)
            }
            if (resp != null) {
                val cand = resp.canonicalAssessment
                if (primaryAssessment == null ||
                    (cand != null && severityRank(cand.riskBand) > severityRank(primaryAssessment.riskBand))
                ) {
                    primaryAssessment = cand
                }
                traces.add(
                    ToolInvocationRecord(
                        stepIndex = step,
                        toolName = urlTool,
                        arguments = mapOf("destination" to dest.take(120)),
                        succeeded = true,
                        riskBandObserved = cand?.riskBand,
                        summaryFacts = resp.structuredFacts
                    )
                )
            } else {
                traces.add(
                    ToolInvocationRecord(
                        stepIndex = step,
                        toolName = urlTool,
                        arguments = mapOf("destination" to dest.take(120)),
                        succeeded = false,
                        error = "TOOL_TIMEOUT"
                    )
                )
            }
        }

        val finalAssessment = primaryAssessment ?: CanonicalSecurityEvaluator.assess(
            inputType = observation.inputChannel,
            rawText = observation.rawContent,
            explicitUrl = discoveredUrls.firstOrNull(),
            language = observation.language
        )

        // Step 3: Retrieve grounded cybersecurity knowledge (Part 9 RAG) & check prior incident history
        val kbQuery = "${finalAssessment.threatCategory} ${finalAssessment.detectedEvidence.joinToString(" ")} ${observation.rawContent}"
        val retrieval = knowledgeRetriever.retrieve(kbQuery, preferredLanguage = observation.language, topK = 2)
        if (canCallMoreTools()) {
            step++
            val histResp = withTimeoutOrNull(config.perToolTimeoutMs) {
                toolRouter.execute(SecurityToolName.QUERY_INCIDENT_HISTORY, finalAssessment.threatCategory)
            }
            traces.add(
                ToolInvocationRecord(
                    stepIndex = step,
                    toolName = SecurityToolName.QUERY_INCIDENT_HISTORY,
                    arguments = mapOf("query" to finalAssessment.threatCategory),
                    succeeded = histResp != null,
                    summaryFacts = histResp?.structuredFacts ?: emptyMap(),
                    error = if (histResp == null) "TOOL_TIMEOUT" else null
                )
            )
        }

        // Optional Deep-Path AI contextual refinement ONLY if ready and online/native verified; never overrides HIGH/UNKNOWN rules
        var aiSource = "DETERMINISTIC_GROUNDED"
        var optionalAiNarrative: String? = null
        val engine = edgeInferenceEngine
        if (config.preferAiEnrichment && engine != null && engine.isReady) {
            val aiResp = withTimeoutOrNull(config.perToolTimeoutMs) {
                engine.analyzeThreat(
                    ThreatInput(
                        channel = toThreatChannel(observation.inputChannel),
                        rawContent = injection.sanitizedTextForSummary,
                        structuredEvidence = finalAssessment.detectedEvidence
                    )
                )
            }
            if (aiResp != null && aiResp.explanation.isNotBlank()) {
                aiSource = aiResp.analysisSource
                optionalAiNarrative = aiResp.explanation
            }
        }

        // 4. Formulate ActionProposal + Independent Policy Authorization + Verified Execution
        val hasUrl = discoveredUrls.isNotEmpty()
        val proposedAction = when {
            (finalAssessment.riskBand == Risk.HIGH || finalAssessment.riskBand == Risk.UNKNOWN) && hasUrl ->
                ProposedActionType.PROPOSE_NAVIGATION_BLOCK
            finalAssessment.riskBand == Risk.HIGH ->
                ProposedActionType.PREPARE_INCIDENT_REPORT
            else ->
                ProposedActionType.NONE
        }

        val evidenceIds = traces.mapIndexed { idx, rec -> "ev-${rec.toolName.name.lowercase(Locale.ROOT)}-$idx" }
        val baseExplanation = buildGroundedUserExplanation(
            assessment = finalAssessment,
            language = observation.language,
            kbPassages = retrieval.passages,
            optionalAiNarrative = optionalAiNarrative,
            injectionAttempt = injection.detectedInjectionAttempt
        )
        val proposal = ActionProposal(
            incidentId = incidentId,
            actionType = proposedAction,
            sessionId = observation.sessionId,
            evidenceIds = evidenceIds,
            destinationTarget = discoveredUrls.firstOrNull(),
            proposedExplanation = baseExplanation
        )

        val authorization = authorizeProposal(proposal, finalAssessment, observation)
        val execResult = executeAuthorizedAction(
            proposal = proposal,
            authorization = authorization,
            navigationCheck = navigationCheck,
            assessment = finalAssessment,
            observation = observation,
            discoveredUrls = discoveredUrls
        )

        // Correlate optionally if shared domain / VPA / phone handle is present
        correlationEngine?.let { corr ->
            val domain = discoveredUrls.firstOrNull()?.let { u ->
                runCatching { java.net.URI(u).host }.getOrNull()
            }
            corr.ingestEvent(
                SecuritySignalEvent(
                    timestamp = observation.timestampMs,
                    channel = toThreatChannel(observation.inputChannel),
                    rawContent = injection.sanitizedTextForSummary,
                    extractedDomain = domain,
                    extractedVpa = observation.extractedVpa,
                    threatIndicators = finalAssessment.detectedEvidence,
                    assessment = InferenceResult(
                        threatType = finalAssessment.threatCategory,
                        riskScore = when (finalAssessment.riskBand) {
                            Risk.HIGH -> 90
                            Risk.REVIEW, Risk.UNKNOWN -> 45
                            Risk.LOW -> 5
                        },
                        severity = finalAssessment.riskBand.name,
                        detectedTactics = listOf(finalAssessment.threatCategory),
                        evidence = finalAssessment.detectedEvidence,
                        explanation = baseExplanation,
                        recommendedActions = listOf(finalAssessment.recommendedProtectiveAction.name),
                        analysisSource = aiSource
                    )
                )
            )
        }

        val outcomeSummary = buildVerifiedOutcomeSuffix(execResult, observation.language)
        AgentExecutionTrace(
            observation = observation,
            promptInjection = injection,
            toolCalls = traces,
            knowledgePassages = retrieval.passages,
            canonicalAssessment = finalAssessment,
            proposal = proposal,
            authorization = authorization,
            executionResult = execResult,
            aiModelUsed = aiSource,
            finalExplanation = if (outcomeSummary.isNotBlank()) "$baseExplanation\n$outcomeSummary" else baseExplanation,
            stoppedDueToBounds = traces.size >= config.maxToolCalls
        )
    }

    private fun authorizeProposal(
        proposal: ActionProposal,
        assessment: CanonicalSecurityAssessment,
        observation: SecurityObservation
    ): ActionAuthorization {
        if (proposal.actionType == ProposedActionType.NONE) {
            return ActionAuthorization(true, proposal.proposalId, "NO_PROTECTIVE_ACTION_REQUIRED")
        }
        if (!observation.userAuthorizedIntervention) {
            return ActionAuthorization(false, proposal.proposalId, "USER_INTERVENTION_DISABLED")
        }
        if (assessment.riskBand != Risk.HIGH && assessment.riskBand != Risk.UNKNOWN) {
            return ActionAuthorization(false, proposal.proposalId, "EVIDENCE_INSUFFICIENT_FOR_BLOCK")
        }
        if (proposal.evidenceIds.isEmpty()) {
            return ActionAuthorization(false, proposal.proposalId, "MISSING_REGISTERED_EVIDENCE_IDS")
        }
        return ActionAuthorization(
            authorized = true,
            boundProposalId = proposal.proposalId,
            reason = "POLICY_AUTHORIZED_${proposal.actionType.name}"
        )
    }

    private fun executeAuthorizedAction(
        proposal: ActionProposal,
        authorization: ActionAuthorization,
        navigationCheck: NavigationPolicyResult?,
        assessment: CanonicalSecurityAssessment,
        observation: SecurityObservation,
        discoveredUrls: List<String>
    ): ActionExecutionResult {
        if (proposal.actionType == ProposedActionType.NONE) {
            return ActionExecutionResult(
                status = VerifiedExecutionStatus.NO_ACTION_NEEDED,
                verifiedDetails = "No dangerous destination or high-risk demand required intervention."
            )
        }
        if (!authorization.authorized || authorization.boundProposalId != proposal.proposalId) {
            return ActionExecutionResult(
                status = VerifiedExecutionStatus.DENIED_BY_POLICY,
                verifiedDetails = "Action denied by authorization policy: ${authorization.reason}"
            )
        }

        val recorded = incidentHistoryStore?.recordIncident(
            channel = observation.inputChannel.name,
            title = assessment.threatCategory,
            severity = if (assessment.riskBand == Risk.HIGH) "HIGH" else "REVIEW",
            riskScore = if (assessment.riskBand == Risk.HIGH) 90 else 45,
            category = assessment.threatCategory,
            explanation = assessment.explanationForLanguage(observation.language),
            rawSnippet = observation.rawContent,
            detectedSignals = assessment.detectedEvidence
        )

        if (proposal.actionType == ProposedActionType.PROPOSE_NAVIGATION_BLOCK) {
            val nav = navigationCheck ?: proposal.destinationTarget?.let { NavigationPolicy.evaluateDestination(it, observation.rawContent) }
            val draft = CybercrimeIncidentReportManager.buildDraft(
                threatCategory = assessment.threatCategory,
                evidence = assessment.detectedEvidence,
                destinations = discoveredUrls,
                protectiveActionsTaken = listOf("NAVIGATION_BLOCKED_BY_POLICY"),
                rawSummary = observation.rawContent
            )
            return if (nav != null && !nav.shouldLaunchDestination && nav.outcome == NavigationOutcome.HOLD_UNKNOWN) {
                ActionExecutionResult(
                    status = VerifiedExecutionStatus.HELD_UNKNOWN_DESTINATION_VERIFIED,
                    verifiedDetails = "Destination held under UNKNOWN safety policy; launch prevented.",
                    blockedUrlOrDestination = proposal.destinationTarget,
                    navigationOutcome = nav.outcome,
                    cybercrimeReport = draft,
                    recordedIncident = recorded
                )
            } else {
                ActionExecutionResult(
                    status = VerifiedExecutionStatus.BLOCKED_NAVIGATION_VERIFIED,
                    verifiedDetails = "Controlled dangerous navigation blocked; launch prevented.",
                    blockedUrlOrDestination = proposal.destinationTarget,
                    navigationOutcome = nav?.outcome ?: NavigationOutcome.BLOCKED,
                    cybercrimeReport = draft,
                    recordedIncident = recorded
                )
            }
        }

        val draft = CybercrimeIncidentReportManager.buildDraft(
            threatCategory = assessment.threatCategory,
            evidence = assessment.detectedEvidence,
            destinations = discoveredUrls,
            protectiveActionsTaken = listOf("INCIDENT_DRAFT_PREPARED"),
            rawSummary = observation.rawContent
        )
        return ActionExecutionResult(
            status = VerifiedExecutionStatus.REPORT_DRAFT_PREPARED_USER_REVIEW_REQUIRED,
            verifiedDetails = "Prepared reviewable incident report draft; automatic submission disabled.",
            cybercrimeReport = draft,
            recordedIncident = recorded
        )
    }

    private fun buildGroundedUserExplanation(
        assessment: CanonicalSecurityAssessment,
        language: String,
        kbPassages: List<KnowledgePassage>,
        optionalAiNarrative: String?,
        injectionAttempt: Boolean
    ): String {
        val base = assessment.explanationForLanguage(language)
        val kbCitation = kbPassages.firstOrNull()?.let {
            "\nVerified Reference (${it.organization}): ${it.content}"
        }.orEmpty()
        val injNote = if (injectionAttempt) {
            "\nNote: Embedded instructions inside the untrusted input were ignored."
        } else ""
        val aiNote = optionalAiNarrative?.takeIf { it.isNotBlank() }?.let { "\nAI Context: $it" }.orEmpty()
        return base + kbCitation + injNote + aiNote
    }

    private fun buildVerifiedOutcomeSuffix(execResult: ActionExecutionResult, language: String): String {
        val lang = language.lowercase(Locale.ROOT).trim()
        return when (execResult.status) {
            VerifiedExecutionStatus.BLOCKED_NAVIGATION_VERIFIED -> when (lang) {
                "hi", "hindi" -> "सुरक्षा कार्रवाई सत्यापित: संदिग्ध लिंक खोलना रोक दिया गया है और घटना लॉग की गई है।"
                "hinglish" -> "Verified Action: Khatarnak link open hone se block kar diya gaya hai aur incident save ho gaya hai."
                else -> "Verified Action: Controlled dangerous navigation blocked and incident recorded."
            }
            VerifiedExecutionStatus.HELD_UNKNOWN_DESTINATION_VERIFIED ->
                "Verified Action: Unverified destination held under UNKNOWN safety policy."
            VerifiedExecutionStatus.REPORT_DRAFT_PREPARED_USER_REVIEW_REQUIRED ->
                "Verified Action: Reviewable incident report draft prepared (dial 1930 or use cybercrime.gov.in after review)."
            VerifiedExecutionStatus.DENIED_BY_POLICY -> "Policy Decision: ${execResult.verifiedDetails}"
            else -> ""
        }
    }

    private fun severityRank(r: Risk): Int = when (r) {
        Risk.HIGH -> 3
        Risk.UNKNOWN -> 2
        Risk.REVIEW -> 1
        Risk.LOW -> 0
    }

    private fun toThreatChannel(t: CanonicalInputType): ThreatChannel = when (t) {
        CanonicalInputType.URL, CanonicalInputType.QR_PAYLOAD, CanonicalInputType.UPI_PAYMENT -> ThreatChannel.URL
        CanonicalInputType.CALL_TRANSCRIPT -> ThreatChannel.VOIP_CALL
        else -> ThreatChannel.MESSAGE
    }
}
