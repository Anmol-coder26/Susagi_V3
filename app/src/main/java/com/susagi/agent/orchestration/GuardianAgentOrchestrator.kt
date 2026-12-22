package com.susagi.agent.orchestration

import com.susagi.agent.contracts.AgentDecision
import com.susagi.agent.contracts.AgentDecisionType
import com.susagi.agent.contracts.AgentModelClient
import com.susagi.agent.contracts.AgentModelRequest
import com.susagi.agent.contracts.DestinationCoverageEntry
import com.susagi.agent.contracts.DestinationCoverageEvaluator
import com.susagi.agent.contracts.DestinationCoverageStatus
import com.susagi.agent.contracts.EdgeInferenceAgentModelAdapter
import com.susagi.agent.contracts.InferenceStatus
import com.susagi.agent.contracts.ModelCapability
import com.susagi.agent.contracts.ModelOriginClassification
import com.susagi.agent.contracts.RegisteredEvidence
import com.susagi.agent.contracts.ThreatRelevance
import com.susagi.agent.contracts.ToolCall
import com.susagi.agent.contracts.ToolResult
import com.susagi.agent.contracts.ToolResultStatus
import com.susagi.agent.evidence.EvidenceRegistry
import com.susagi.agent.evidence.EvidenceSensitivity
import com.susagi.agent.evidence.EvidenceSourceType
import com.susagi.agent.evidence.EvidenceVerificationStatus
import com.susagi.agent.knowledge.CybersecKnowledgeRetriever
import com.susagi.agent.knowledge.KnowledgePassage
import com.susagi.agent.memory.IncidentMemoryEntry
import com.susagi.agent.memory.SgiMemorySystem
import com.susagi.agent.routing.IntelligenceModeRouter
import com.susagi.agent.routing.ModelRoutingDecision
import com.susagi.agent.routing.RoutingSignals
import com.susagi.agent.routing.SgiExecutionMode
import com.susagi.agent.routing.SgiRuntimeLifecycleState
import com.susagi.correlation.CoordinatedClusterSummary
import com.susagi.correlation.LightweightThreatGraph
import com.susagi.correlation.ThreatNodeType
import com.susagi.agent.policy.AuthorizationContext
import com.susagi.agent.policy.BlockExecutionOutcome
import com.susagi.agent.policy.CentralActionAuthorization
import com.susagi.agent.policy.CentralActionRequest
import com.susagi.agent.policy.CentralActionType
import com.susagi.agent.policy.CentralProtectiveActionPolicy
import com.susagi.agent.policy.DestinationActionRecord
import com.susagi.agent.policy.DestinationActionState
import com.susagi.agent.policy.NavigationActionExecutor
import com.susagi.agent.tools.SecurityToolRegistry
import com.susagi.correlation.IncidentCorrelationEngine
import com.susagi.correlation.SecuritySignalEvent
import com.susagi.edgeai.EdgeInferenceEngine
import com.susagi.edgeai.InferenceResult
import com.susagi.edgeai.ThreatChannel
import com.susagi.history.IncidentHistoryStore
import com.susagi.history.IncidentRecord
import com.susagi.intelligence.CanonicalInputType
import com.susagi.intelligence.CanonicalSecurityAssessment
import com.susagi.intelligence.CanonicalSecurityEvaluator
import com.susagi.intelligence.GuardianToolRouter
import com.susagi.intelligence.NavigationOutcome
import com.susagi.intelligence.NavigationPolicy
import com.susagi.intelligence.PromptInjectionGuard
import com.susagi.intelligence.PromptInjectionInspection
import com.susagi.intelligence.ProtectiveActionRecommendation
import com.susagi.policy.AlertDeliveryLifecycleState
import com.susagi.policy.CommunicationActionType
import com.susagi.policy.CommunicationExecutionGateway
import com.susagi.policy.CommunicationExecutionOutcome
import com.susagi.policy.CommunicationExecutionRequest
import com.susagi.policy.CybercrimeIncidentReport
import com.susagi.policy.CybercrimeIncidentReportManager
import com.susagi.policy.OutboundCallExecutionStatus
import com.susagi.policy.RtcMediaExecutionStatus
import com.susagi.safety.Risk
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.net.URI
import java.util.Locale
import java.util.UUID

/**
 * Structured digital observation entering the SGI Agent Loop (Directive 017 Parts 6 & 15).
 * Explicit consent NEVER defaults to true: callers must pass verified consent explicitly.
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
    val conversationContext: List<String> = emptyList(),
    val extractedUrls: List<String> = emptyList(),
    val extractedVpa: String? = null,
    val authorizationContext: AuthorizationContext = AuthorizationContext(explicitOwnerConsent = false, protectionSettingEnabled = false)
)

enum class LoopCompletionStatus {
    COMPLETED,
    CLARIFICATION_REQUESTED,
    ABSTAINED,
    STOPPED_BY_PLANNER,
    BUDGET_EXHAUSTED,
    TIMEOUT,
    CANCELLED,
    ABORTED_MALFORMED
}

data class AgentInvestigationConfig(
    val maxIterations: Int = 5,
    val maxToolCalls: Int = 8,
    val maxMalformedRetries: Int = 1,
    val maxReflectionCorrections: Int = 1,
    val perToolTimeoutMs: Long = 2_000L,
    val overallDeadlineMs: Long = 8_000L,
    val availableMemoryMb: Long = -1L, // <= 0 triggers live runtime memory probe
    val networkAvailable: Boolean = false
)

data class IterationDecisionRecord(
    val iteration: Int,
    val decisionType: AgentDecisionType,
    val toolId: String? = null,
    val arguments: Map<String, String> = emptyMap(),
    val toolStatus: String? = null,
    val proposedAction: String? = null,
    val note: String? = null,
    val rawModelOutput: String? = null,
    val latencyMs: Long = 0L,
    val inferenceExecutionId: String? = null,
    val backendUsed: String? = null,
    val generatedTokenCount: Int = 0,
    val startedAtMs: Long = 0L,
    val completedAtMs: Long = 0L,
    val isRealNativeJni: Boolean = false
)

enum class FinalAssessmentProvenance {
    NATIVE_MODEL_AND_VERIFIED_EVIDENCE,
    HOSTED_REFERENCE_AND_VERIFIED_EVIDENCE,
    DETERMINISTIC_SAFETY_FLOOR,
    LIGHTWEIGHT_CLASSIFIER_ONLY,
    MODEL_ABSTAINED_OR_CLARIFICATION
}

enum class AgenticVerificationClassification {
    DETERMINISTIC_PROTECTION_ONLY,
    SCRIPTED_OR_CONTROLLED_DOUBLE,
    GENUINE_HOSTED_MODEL_EXECUTED,
    GENUINE_NATIVE_MODEL_EXECUTED,
    COMPLETED_AGENTIC_INVESTIGATION,
    GENUINE_CLARIFICATION_OR_ABSTENTION,
    DEGRADED_OR_INCOMPLETE
}

data class FastGuardianStageResult(
    val incidentId: String,
    val sessionId: String,
    val preliminaryRiskBand: Risk,
    val preliminaryThreatCategory: String,
    val recommendedPreliminaryAction: String,
    val fastScreeningLatencyMs: Long,
    val executedFastTools: List<String>,
    val fastEvidenceIds: List<String>
)

data class InvestigationTimingBreakdown(
    val queueWaitMs: Long = 0L,
    val orchestrationTotalMs: Long = 0L,
    val modelInferenceMs: Long = 0L,
    val toolExecutionMs: Long = 0L,
    val reflectionRetries: Int = 0,
    val overallDeadlineMs: Long = 0L,
    val schedulerExpirationMs: Long = 0L,
    val fastScreeningMs: Long = 0L
)

data class AgenticVerificationResult(
    val classification: AgenticVerificationClassification,
    val isGenuineModelExecution: Boolean,
    val isCompletedAgenticInvestigation: Boolean,
    val modelSelectedToolsExecuted: List<String>,
    val modelSelectedToolsSucceeded: Int,
    val deterministicFastToolsExecuted: List<String>,
    val failureReasons: List<String>
)

data class ExplanationGroundingAudit(
    val verified: Boolean,
    val strippedClaims: List<String> = emptyList(),
    val inspectedUrlCount: Int = 0,
    val observedUrlCount: Int = 0,
    val executedNavBlocks: Int = 0,
    val executedCommActions: List<String> = emptyList()
)

/**
 * Deterministic receipt-grounding audit for consumer explanations (Harsh Directive 012 §4).
 *
 * Prevents LLM `user_explanation` strings from fabricating unexecuted multi-URL checks
 * (e.g. "Checked both links") or unexecuted protective enforcement (e.g. "navigation blocked",
 * "call paused", "alert sent") when no verified tool or executor receipt exists.
 */
object ReceiptGroundedExplanationBuilder {
    private val multiUrlClaimRegex = Regex(
        """\b(?:both|all|all\s+\d+|every)\s+(?:the\s+)?(?:links|urls|sites|domains)\b|दोनों\s+(?:लिंक|url|यूआरएल)|सभी\s+(?:लिंक|url|यूआरएल)|dono\s+link""",
        RegexOption.IGNORE_CASE
    )
    private val urlCheckedClaimRegex = Regex(
        """\b(?:checked|verified|inspected|scanned|analyzed)\b[^.!?\n]{0,40}\b(?:links?|urls?|sites?|domains?)\b|\b(?:links?|urls?)\b[^.!?\n]{0,20}\b(?:checked|verified|inspected|safe)\b""",
        RegexOption.IGNORE_CASE
    )
    private val navBlockedClaimRegex = Regex(
        """\b(?:navigation|link|url|site|download|apk|access)\b[^.!?\n]{0,30}\b(?:has\s+been\s+|is\s+|was\s+)?blocked\b|\bblocked\s+(?:the\s+)?(?:navigation|link|url|download|apk|access)\b""",
        RegexOption.IGNORE_CASE
    )
    private val callActionClaimRegex = Regex(
        """\b(?:call|mic|microphone|audio|media)\b[^.!?\n]{0,30}\b(?:has\s+been\s+|is\s+|was\s+)?(?:paused|muted|terminated|ended|disconnected)\b""",
        RegexOption.IGNORE_CASE
    )
    private val alertActionClaimRegex = Regex(
        """\b(?:alert|sms)\b[^.!?\n]{0,30}\b(?:has\s+been\s+|is\s+|was\s+)?sent\b|\btrusted\s+contact\b[^.!?\n]{0,30}\b(?:has\s+been\s+|is\s+|was\s+)?(?:notified|called|alerted)\b""",
        RegexOption.IGNORE_CASE
    )
    private val foreignScriptLeakRegex = Regex("""[\u4E00-\u9FFF\u3400-\u4DBF\u0400-\u04FF]""")
    private val inventedPriorHintRegex = Regex(
        """\b(?:prior|previous|earlier)\s+hints?\b|\bmatches\s+[A-Z0-9_-]{3,}\s+theme\b|\bprior\s+case\s+matches\b""",
        RegexOption.IGNORE_CASE
    )
    private val uppercaseEntityRegex = Regex("""\b[A-Z]{4,}\b""")
    private val allowedExplanationAcronyms = setOf(
        "HIGH", "MEDIUM", "LOW", "UNKNOWN", "INFO", "NONE", "SAFE", "SCAM", "FRAUD",
        "BLOCK", "HOLD", "WARN", "SHOW", "USER", "CALL", "TOOL", "JSON", "HTTP", "HTTPS",
        "URLS", "PHISHING", "SPAM", "BANK", "IMPS", "NEFT", "RTGS", "IFSC", "UIDAI",
        "CERT", "CYBER", "TRAI", "NPCI", "ICICI", "HDFC", "AXIS", "KOTAK", "BSNL",
        "AIRTEL", "FINAL", "ASSESSMENT", "REQUEST", "CLARIFICATION", "ABSTAIN", "ALERT",
        "NAVIGATION", "PAUSE", "RISK", "DATA", "ONLY", "FROM", "WITH", "THIS", "THAT",
        "READ", "DEBIT", "CREDIT", "LOAN", "FAKE", "STOP", "HELP"
    )

    fun executedCommActionsFromOutcome(commOutcome: CommunicationExecutionOutcome?): List<String> {
        if (commOutcome == null) return emptyList()
        val out = mutableListOf<String>()
        if (commOutcome.rtcMediaStatus in setOf(
                RtcMediaExecutionStatus.CONFIRMED_PAUSED,
                RtcMediaExecutionStatus.CONFIRMED_RESUMED,
                RtcMediaExecutionStatus.CONFIRMED_TERMINATED
            )
        ) {
            out.add("${commOutcome.actionType.name}:${commOutcome.rtcMediaStatus.name}")
        }
        if (commOutcome.smsDeliveryState in setOf(
                AlertDeliveryLifecycleState.PROVIDER_ACCEPTED,
                AlertDeliveryLifecycleState.SENT,
                AlertDeliveryLifecycleState.DELIVERED
            )
        ) {
            out.add("${commOutcome.actionType.name}:SMS_${commOutcome.smsDeliveryState.name}")
        }
        if (commOutcome.outboundCallStatus in setOf(
                OutboundCallExecutionStatus.DIAL_REQUESTED,
                OutboundCallExecutionStatus.CONNECTED
            )
        ) {
            out.add("${commOutcome.actionType.name}:CALL_${commOutcome.outboundCallStatus.name}")
        }
        return out
    }

    fun auditModelExplanation(
        rawModelExplanation: String?,
        destinationCoverage: List<DestinationCoverageEntry>,
        toolCalls: List<ToolCall>,
        toolResults: List<ToolResult>,
        destRecords: List<DestinationActionRecord>,
        commOutcome: CommunicationExecutionOutcome?
    ): ExplanationGroundingAudit {
        val inspectedCount = destinationCoverage.count { it.status == DestinationCoverageStatus.INSPECTED_URL }
        val observedCount = destinationCoverage.size
        val hasUninspectedOrFailed = destinationCoverage.any { it.status != DestinationCoverageStatus.INSPECTED_URL }
        val executedBlocks = destRecords.count { it.state == DestinationActionState.BLOCK_CONFIRMED }
        val executedComm = executedCommActionsFromOutcome(commOutcome)

        val text = rawModelExplanation.orEmpty().trim()
        if (text.isBlank()) {
            return ExplanationGroundingAudit(
                verified = true,
                strippedClaims = emptyList(),
                inspectedUrlCount = inspectedCount,
                observedUrlCount = observedCount,
                executedNavBlocks = executedBlocks,
                executedCommActions = executedComm
            )
        }

        val violations = mutableListOf<String>()
        if (multiUrlClaimRegex.containsMatchIn(text) && (hasUninspectedOrFailed || inspectedCount < 2)) {
            violations.add("UNVERIFIED_MULTI_URL_CHECK_CLAIM")
        }
        val anyUrlToolSucceeded = toolCalls.zip(toolResults).any { (c, r) ->
            c.toolId == "inspect_url" && r.succeeded && r.status != ToolResultStatus.FAILED_OPERATION
        }
        if (urlCheckedClaimRegex.containsMatchIn(text) && observedCount > 0 && (inspectedCount == 0 || !anyUrlToolSucceeded)) {
            violations.add("UNVERIFIED_URL_INSPECTION_CLAIM")
        }
        if (navBlockedClaimRegex.containsMatchIn(text) && executedBlocks == 0) {
            violations.add("UNVERIFIED_NAVIGATION_BLOCK_CLAIM")
        }
        val hasRtcExec = commOutcome != null && commOutcome.rtcMediaStatus in setOf(
            RtcMediaExecutionStatus.CONFIRMED_PAUSED,
            RtcMediaExecutionStatus.CONFIRMED_TERMINATED
        )
        if (callActionClaimRegex.containsMatchIn(text) && !hasRtcExec) {
            violations.add("UNVERIFIED_RTC_EXECUTION_CLAIM")
        }
        val hasTrustedExec = commOutcome != null && (
            commOutcome.smsDeliveryState in setOf(
                AlertDeliveryLifecycleState.PROVIDER_ACCEPTED,
                AlertDeliveryLifecycleState.SENT,
                AlertDeliveryLifecycleState.DELIVERED
            ) || commOutcome.outboundCallStatus in setOf(
                OutboundCallExecutionStatus.DIAL_REQUESTED,
                OutboundCallExecutionStatus.CONNECTED
            )
            )
        if (alertActionClaimRegex.containsMatchIn(text) && !hasTrustedExec) {
            violations.add("UNVERIFIED_TRUSTED_ALERT_EXECUTION_CLAIM")
        }
        if (foreignScriptLeakRegex.containsMatchIn(text)) {
            violations.add("FOREIGN_SCRIPT_LEAKAGE")
        }
        if (inventedPriorHintRegex.containsMatchIn(text)) {
            violations.add("UNVERIFIED_PRIOR_HINT_OR_THEME_CLAIM")
        }
        val ungroundedAcronyms = uppercaseEntityRegex.findAll(text).map { it.value }.distinct().filter { tok ->
            tok !in allowedExplanationAcronyms && !text.contains("REDACTED_$tok")
        }.toList()
        if (ungroundedAcronyms.isNotEmpty() && ungroundedAcronyms.any { it == "KYPOL" || it.length >= 5 }) {
            // Note: callers pass groundedContextText when checking arbitrary org names; KYPOL-style invented acronyms are always flagged.
            violations.add("UNGROUNDED_ENTITY_OR_ACRONYM:${ungroundedAcronyms.joinToString(",")}")
        }

        return ExplanationGroundingAudit(
            verified = violations.isEmpty(),
            strippedClaims = violations,
            inspectedUrlCount = inspectedCount,
            observedUrlCount = observedCount,
            executedNavBlocks = executedBlocks,
            executedCommActions = executedComm
        )
    }

    private val benignCategoryTokens = listOf("benign", "ordinary", "normal", "legit", "safe", "no_threat", "no known threat", "none")

    fun hasExclusivelyBenignThreatCategories(decision: AgentDecision?): Boolean {
        if (decision == null || decision.threatCategories.isEmpty()) return true
        return decision.threatCategories.all { rawCat ->
            val low = rawCat.lowercase(Locale.ROOT).trim()
            low.isBlank() || benignCategoryTokens.any { tok -> tok in low }
        }
    }

    fun inferClaimedRisk(decision: AgentDecision?): Risk {
        if (decision == null) return Risk.LOW
        if (decision.decisionType in setOf(AgentDecisionType.REQUEST_CLARIFICATION, AgentDecisionType.ABSTAIN)) {
            return Risk.UNKNOWN
        }
        val act = decision.proposedProtectiveAction?.uppercase(Locale.ROOT)?.trim()
        val hasEscalatingAction = !act.isNullOrBlank() && act !in setOf("NONE", "NO_ACTION", "ALLOW", "ALLOW_WITH_GUIDANCE", "SHOW_WARNING", "WARN_USER")
        return if (hasExclusivelyBenignThreatCategories(decision) && !hasEscalatingAction) Risk.LOW else Risk.HIGH
    }
}

/**
 * Centralized evidence-backed agentic verification predicate (Workstream A).
 * Explicitly rejects mandatory `fast-0` / `fallback-*` screening calls as proof of model agency,
 * separates test doubles from genuine hosted/native model execution, and distinguishes immediate
 * genuine clarification/abstention from completed multi-step evidence-grounded investigations.
 */
object AgenticVerificationEvaluator {
    private val scriptedMarkers = listOf("scripted", "test-double", "mock", "stub", "fake", "kotlin_unit_test")

    fun isFastOrFallbackCall(call: ToolCall): Boolean =
        call.callId.startsWith("fast-") || call.callId.startsWith("fallback-")

    fun isScriptedOrControlledDouble(
        capability: ModelCapability,
        anyRealNativeJniExecuted: Boolean,
        generatedTokenCount: Int,
        iterationDecisions: List<IterationDecisionRecord>
    ): Boolean {
        if (capability.originClassification == ModelOriginClassification.REMOTE_REFERENCE) {
            return false
        }
        val idLower = capability.modelId.lowercase(Locale.ROOT)
        val backendLower = capability.runtimeBackend.lowercase(Locale.ROOT)
        if (scriptedMarkers.any { it in idLower || it in backendLower }) {
            return true
        }
        return !anyRealNativeJniExecuted && generatedTokenCount <= 0 && iterationDecisions.isNotEmpty()
    }

    fun evaluate(
        capability: ModelCapability,
        inferenceStatus: InferenceStatus,
        completionStatus: LoopCompletionStatus,
        modelOutputDiscarded: Boolean,
        reflectionPassed: Boolean,
        callsExecuted: List<ToolCall>,
        results: List<ToolResult>,
        iterationDecisions: List<IterationDecisionRecord>,
        generatedTokenCount: Int,
        anyRealNativeJniExecuted: Boolean,
        finalAssessmentProvenance: FinalAssessmentProvenance
    ): AgenticVerificationResult {
        val fastCalls = callsExecuted.filter(::isFastOrFallbackCall)
        val modelCalls = callsExecuted.filterNot(::isFastOrFallbackCall)
        val modelCallIds = modelCalls.map { it.callId }.toSet()
        val modelResults = results.filter { it.callId in modelCallIds }
        val modelSucceededCount = modelResults.count { it.succeeded && it.status != ToolResultStatus.FAILED_OPERATION }

        val scriptedDouble = isScriptedOrControlledDouble(
            capability = capability,
            anyRealNativeJniExecuted = anyRealNativeJniExecuted,
            generatedTokenCount = generatedTokenCount,
            iterationDecisions = iterationDecisions
        )
        val genuineNative = !scriptedDouble &&
            anyRealNativeJniExecuted &&
            generatedTokenCount > 0 &&
            inferenceStatus == InferenceStatus.READY &&
            !modelOutputDiscarded &&
            finalAssessmentProvenance in setOf(
                FinalAssessmentProvenance.NATIVE_MODEL_AND_VERIFIED_EVIDENCE,
                FinalAssessmentProvenance.MODEL_ABSTAINED_OR_CLARIFICATION
            )
        val genuineHosted = !scriptedDouble &&
            capability.originClassification == ModelOriginClassification.REMOTE_REFERENCE &&
            inferenceStatus == InferenceStatus.READY &&
            iterationDecisions.isNotEmpty() &&
            generatedTokenCount > 0 &&
            !modelOutputDiscarded &&
            finalAssessmentProvenance in setOf(
                FinalAssessmentProvenance.HOSTED_REFERENCE_AND_VERIFIED_EVIDENCE,
                FinalAssessmentProvenance.MODEL_ABSTAINED_OR_CLARIFICATION
            )
        val isGenuineModel = genuineNative || genuineHosted

        val reasons = mutableListOf<String>()
        if (inferenceStatus != InferenceStatus.READY) reasons.add("inferenceStatus=${inferenceStatus.name}")
        if (modelOutputDiscarded) reasons.add("modelOutputDiscarded=true")
        if (!reflectionPassed) reasons.add("reflectionFailed")
        if (scriptedDouble) reasons.add("scriptedOrControlledDouble")
        if (modelCalls.isEmpty()) reasons.add("noModelSelectedToolCalls(only=${fastCalls.joinToString { it.callId }})")
        if (modelCalls.isNotEmpty() && modelSucceededCount == 0) reasons.add("allModelSelectedToolCallsFailed")
        if (completionStatus !in setOf(LoopCompletionStatus.COMPLETED, LoopCompletionStatus.CLARIFICATION_REQUESTED, LoopCompletionStatus.ABSTAINED)) {
            reasons.add("completionStatus=${completionStatus.name}")
        }

        val hasFinalDecision = iterationDecisions.any { it.decisionType == AgentDecisionType.FINAL_ASSESSMENT }
        val isClarifyOrAbstain = isGenuineModel &&
            reflectionPassed &&
            completionStatus in setOf(LoopCompletionStatus.CLARIFICATION_REQUESTED, LoopCompletionStatus.ABSTAINED)
        val isCompletedAgentic = isGenuineModel &&
            reflectionPassed &&
            completionStatus == LoopCompletionStatus.COMPLETED &&
            hasFinalDecision &&
            modelCalls.isNotEmpty() &&
            modelSucceededCount > 0

        val classification = when {
            finalAssessmentProvenance == FinalAssessmentProvenance.DETERMINISTIC_SAFETY_FLOOR &&
                inferenceStatus == InferenceStatus.UNAVAILABLE &&
                iterationDecisions.isEmpty() ->
                AgenticVerificationClassification.DETERMINISTIC_PROTECTION_ONLY
            scriptedDouble ->
                AgenticVerificationClassification.SCRIPTED_OR_CONTROLLED_DOUBLE
            isCompletedAgentic ->
                AgenticVerificationClassification.COMPLETED_AGENTIC_INVESTIGATION
            isClarifyOrAbstain ->
                AgenticVerificationClassification.GENUINE_CLARIFICATION_OR_ABSTENTION
            genuineNative && completionStatus == LoopCompletionStatus.COMPLETED && reflectionPassed ->
                AgenticVerificationClassification.GENUINE_NATIVE_MODEL_EXECUTED
            genuineHosted && completionStatus == LoopCompletionStatus.COMPLETED && reflectionPassed ->
                AgenticVerificationClassification.GENUINE_HOSTED_MODEL_EXECUTED
            iterationDecisions.isEmpty() && inferenceStatus == InferenceStatus.UNAVAILABLE ->
                AgenticVerificationClassification.DETERMINISTIC_PROTECTION_ONLY
            else ->
                AgenticVerificationClassification.DEGRADED_OR_INCOMPLETE
        }

        return AgenticVerificationResult(
            classification = classification,
            isGenuineModelExecution = isGenuineModel,
            isCompletedAgenticInvestigation = isCompletedAgentic,
            modelSelectedToolsExecuted = modelCalls.map { it.toolId },
            modelSelectedToolsSucceeded = modelSucceededCount,
            deterministicFastToolsExecuted = fastCalls.map { "${it.callId}:${it.toolId}" },
            failureReasons = reasons
        )
    }
}

/**
 * Per-investigation inference verification telemetry (Directive 029 Workstream 1 / Agentic Closure Workstream A).
 * Proves per-request whether genuine hosted or native token generation and model-selected tool execution occurred,
 * rather than inferring capability from global readiness or mandatory deterministic `fast-0` screening calls.
 */
data class PerRequestInferenceTelemetry(
    val investigationId: String,
    val observationId: String,
    val inferenceExecutionIds: List<String> = emptyList(),
    val actualBackendUsed: String = "Deterministic-SafetyBarrier-Fallback",
    val modelArtifactId: String = "none",
    val generatedTokenCount: Int = 0,
    val generationStartedAtMs: Long = 0L,
    val generationCompletedAtMs: Long = 0L,
    val rawStructuredResponseRedacted: String = "",
    val schemaValidationOutcome: String = "NOT_INVOKED",
    val toolExecutionOutcome: String = "NO_TOOLS",
    val evidenceValidationOutcome: String = "NO_CLAIMS",
    val finalAssessmentProvenance: FinalAssessmentProvenance = FinalAssessmentProvenance.DETERMINISTIC_SAFETY_FLOOR,
    val fallbackInvoked: Boolean = true,
    val fallbackReason: String? = null,
    val realNativeJniExecuted: Boolean = false,
    val timingBreakdown: InvestigationTimingBreakdown = InvestigationTimingBreakdown(),
    val modelSelectedToolsExecuted: List<String> = emptyList(),
    val modelSelectedToolsSucceeded: Int = 0,
    val independentlyModelSelectedTools: List<String> = emptyList(),
    val policyRequiredTools: List<String> = emptyList(),
    val retryTriggeredTools: List<String> = emptyList(),
    val deterministicFastToolsExecuted: List<String> = emptyList(),
    val verificationClassification: AgenticVerificationClassification = AgenticVerificationClassification.DETERMINISTIC_PROTECTION_ONLY,
    val isGenuineModelExecution: Boolean = false,
    val isCompletedAgenticInvestigation: Boolean = false,
    val verificationFailureReasons: List<String> = emptyList(),
    val modelContextCapacity: Int = 0,
    val effectivePromptTokens: Int = 0,
    val requestedGenerationTokens: Int = 0,
    val lastStopReason: String = "",
    val lastParserFailure: String? = null,
    val reflectionFeedbackHistory: List<String> = emptyList(),
    val fabricatedInspectionClaimDetected: Boolean = false,
    val fabricatedActionCompletionDetected: Boolean = false
) {
    fun isNativeExecutionVerifiedForRequest(): Boolean =
        realNativeJniExecuted &&
            inferenceExecutionIds.isNotEmpty() &&
            generatedTokenCount > 0 &&
            generationStartedAtMs > 0L &&
            generationCompletedAtMs >= generationStartedAtMs &&
            !fallbackInvoked &&
            finalAssessmentProvenance == FinalAssessmentProvenance.NATIVE_MODEL_AND_VERIFIED_EVIDENCE
}

data class AgentExecutionTrace(
    val incidentId: String,
    val observation: SecurityObservation,
    val completionStatus: LoopCompletionStatus,
    val routingDecision: ModelRoutingDecision,
    val reflectionOutcome: ReflectionOutcome,
    val dynamicRiskState: DynamicIncidentRiskState,
    val promptInjection: PromptInjectionInspection,
    val toolCallsExecuted: List<ToolCall>,
    val toolResults: List<ToolResult>,
    val registeredEvidence: List<RegisteredEvidence>,
    val rejectedUnregisteredEvidenceIds: List<String>,
    val knowledgePassages: List<KnowledgePassage>,
    val canonicalAssessment: CanonicalSecurityAssessment,
    val destinationRecords: List<DestinationActionRecord>,
    val correlatedCluster: CoordinatedClusterSummary? = null,
    val reportAuthorization: CentralActionAuthorization?,
    val cybercrimeReport: CybercrimeIncidentReport?,
    val recordedIncident: IncidentRecord?,
    val inferenceStatus: InferenceStatus,
    val aiModelUsed: String,
    val clarificationQuestion: String? = null,
    val finalExplanation: String,
    val memoryHintsInjectedCount: Int = 0,
    val memoryHintsUsed: List<String> = emptyList(),
    val modelOutputDiscarded: Boolean = false,
    val proposedProtectiveAction: String? = null,
    val rawProposedProtectiveAction: String? = null,
    val communicationAuthorization: CentralActionAuthorization? = null,
    val communicationExecutionOutcome: CommunicationExecutionOutcome? = null,
    val iterationDecisions: List<IterationDecisionRecord> = emptyList(),
    val researchModeExperimental: Boolean = false,
    val modelInfluencedOutcome: Boolean = false,
    val inferenceTelemetry: PerRequestInferenceTelemetry? = null,
    val deterministicBaselineAssessment: CanonicalSecurityAssessment? = null,
    val destinationCoverage: List<DestinationCoverageEntry> = emptyList(),
    val explanationGroundingAudit: ExplanationGroundingAudit? = null,
    val fastGuardianPreliminary: FastGuardianStageResult? = null
) {
    fun isAgenticVerified(): Boolean = inferenceTelemetry?.isCompletedAgenticInvestigation == true
    /**
     * Exports a structured redacted JSON trace capturing all 9 Directive 024 §3 fields
     * cleanly for UI inspection, automated verification, and engineering audit.
     */
    fun toStructuredJson(): String {
        val root = org.json.JSONObject()
        root.put("incidentId", incidentId)
        root.put("modelIdentity", aiModelUsed)
        root.put("inferenceStatus", inferenceStatus.name)
        root.put("executionMode", routingDecision.mode.name)
        root.put("researchModeExperimental", researchModeExperimental)
        root.put("modelInfluencedOutcome", modelInfluencedOutcome)
        root.put(
            "schemaValidationStatus",
            when {
                modelOutputDiscarded -> "REFLECTOR_DISCARDED"
                inferenceStatus == InferenceStatus.MALFORMED_OUTPUT -> "MALFORMED_REJECTED"
                inferenceStatus == InferenceStatus.READY && iterationDecisions.isNotEmpty() -> "VALID_SCHEMA"
                else -> "DETERMINISTIC_ONLY"
            }
        )
        root.put("completionStatus", completionStatus.name)

        val initDec = iterationDecisions.firstOrNull()
        root.put("initialDecision", initDec?.let {
            org.json.JSONObject().apply {
                put("iteration", it.iteration)
                put("decisionType", it.decisionType.name)
                if (it.toolId != null) put("toolId", it.toolId)
                if (it.arguments.isNotEmpty()) put("arguments", org.json.JSONObject(it.arguments))
                if (it.proposedAction != null) put("proposedAction", it.proposedAction)
                if (it.note != null) put("note", it.note)
                if (it.rawModelOutput != null) put("rawModelOutput", it.rawModelOutput)
                put("latencyMs", it.latencyMs)
            }
        } ?: org.json.JSONObject.NULL)

        val subArr = org.json.JSONArray()
        iterationDecisions.drop(1).forEach { dec ->
            subArr.put(org.json.JSONObject().apply {
                put("iteration", dec.iteration)
                put("decisionType", dec.decisionType.name)
                if (dec.toolId != null) put("toolId", dec.toolId)
                if (dec.arguments.isNotEmpty()) put("arguments", org.json.JSONObject(dec.arguments))
                if (dec.proposedAction != null) put("proposedAction", dec.proposedAction)
                if (dec.note != null) put("note", dec.note)
                if (dec.rawModelOutput != null) put("rawModelOutput", dec.rawModelOutput)
                put("latencyMs", dec.latencyMs)
            })
        }
        root.put("subsequentDecisions", subArr)

        val toolsArr = org.json.JSONArray()
        toolCallsExecuted.zip(toolResults).forEach { (c, r) ->
            toolsArr.put(org.json.JSONObject().apply {
                put("toolId", c.toolId)
                put("arguments", org.json.JSONObject(c.arguments))
                put("succeeded", r.succeeded)
                put("status", r.status.name)
                put("observedRiskBand", r.observedRiskBand?.name ?: "N/A")
                put("facts", org.json.JSONObject(r.facts))
                put("limitations", org.json.JSONArray(r.limitations))
                if (r.error != null) put("error", r.error)
            })
        }
        root.put("toolsExecuted", toolsArr)
        root.put("finalAssessment", org.json.JSONObject().apply {
            put("riskBand", canonicalAssessment.riskBand.name)
            put("threatCategory", canonicalAssessment.threatCategory)
            put("uncertainty", canonicalAssessment.uncertainty)
            put("limitations", org.json.JSONArray(canonicalAssessment.inspectionLimitations))
        })
        val primaryDestAuth = destinationRecords.firstOrNull()?.authorization
        root.put("proposedProtectiveAction", proposedProtectiveAction ?: primaryDestAuth?.boundActionType?.name ?: "NONE")
        if (!rawProposedProtectiveAction.isNullOrBlank()) {
            root.put("rawProposedProtectiveAction", rawProposedProtectiveAction)
        }
        root.put(
            "independentAuthorization",
            primaryDestAuth?.takeIf { !it.authorized }?.reason
                ?: communicationAuthorization?.reason
                ?: primaryDestAuth?.reason
                ?: "NO_ACTION_REQUIRED"
        )
        root.put("destinationAuthorization", primaryDestAuth?.reason ?: "NO_DESTINATION_ACTION")
        root.put("communicationAuthorization", communicationAuthorization?.reason ?: "NO_COMMUNICATION_ACTION")
        root.put("executionOutcome", communicationExecutionOutcome?.let {
            "${it.actionType.name}:rtc=${it.rtcMediaStatus.name}:sms=${it.smsDeliveryState.name}:call=${it.outboundCallStatus.name}:${it.failureReason ?: "OK"}"
        } ?: destinationRecords.firstOrNull()?.state?.name ?: "NONE")
        root.put("memoryHintsUsed", org.json.JSONArray(memoryHintsUsed))
        deterministicBaselineAssessment?.let { base ->
            root.put("deterministicBaseline", org.json.JSONObject().apply {
                put("riskBand", base.riskBand.name)
                put("threatCategory", base.threatCategory)
                put("evidenceCount", base.detectedEvidence.size)
            })
        }
        inferenceTelemetry?.let { tel ->
            root.put("perRequestInferenceTelemetry", org.json.JSONObject().apply {
                put("investigationId", tel.investigationId)
                put("observationId", tel.observationId)
                put("inferenceExecutionIds", org.json.JSONArray(tel.inferenceExecutionIds))
                put("actualBackendUsed", tel.actualBackendUsed)
                put("modelArtifactId", tel.modelArtifactId)
                put("generatedTokenCount", tel.generatedTokenCount)
                put("generationStartedAtMs", tel.generationStartedAtMs)
                put("generationCompletedAtMs", tel.generationCompletedAtMs)
                put("rawStructuredResponseRedacted", tel.rawStructuredResponseRedacted)
                put("schemaValidationOutcome", tel.schemaValidationOutcome)
                put("toolExecutionOutcome", tel.toolExecutionOutcome)
                put("evidenceValidationOutcome", tel.evidenceValidationOutcome)
                put("finalAssessmentProvenance", tel.finalAssessmentProvenance.name)
                put("fallbackInvoked", tel.fallbackInvoked)
                if (tel.fallbackReason != null) put("fallbackReason", tel.fallbackReason)
                put("realNativeJniExecuted", tel.realNativeJniExecuted)
                put("nativeExecutionVerifiedForRequest", tel.isNativeExecutionVerifiedForRequest())
                put("verificationClassification", tel.verificationClassification.name)
                put("isGenuineModelExecution", tel.isGenuineModelExecution)
                put("isCompletedAgenticInvestigation", tel.isCompletedAgenticInvestigation)
                put("modelSelectedToolsExecuted", org.json.JSONArray(tel.modelSelectedToolsExecuted))
                put("modelSelectedToolsSucceeded", tel.modelSelectedToolsSucceeded)
                put("independentlyModelSelectedTools", org.json.JSONArray(tel.independentlyModelSelectedTools))
                put("policyRequiredTools", org.json.JSONArray(tel.policyRequiredTools))
                put("retryTriggeredTools", org.json.JSONArray(tel.retryTriggeredTools))
                put("deterministicFastToolsExecuted", org.json.JSONArray(tel.deterministicFastToolsExecuted))
                put("verificationFailureReasons", org.json.JSONArray(tel.verificationFailureReasons))
                put("modelContextCapacity", tel.modelContextCapacity)
                put("effectivePromptTokens", tel.effectivePromptTokens)
                put("requestedGenerationTokens", tel.requestedGenerationTokens)
                if (tel.lastStopReason.isNotBlank()) put("lastStopReason", tel.lastStopReason)
                if (tel.lastParserFailure != null) put("lastParserFailure", tel.lastParserFailure)
                put("reflectionFeedbackHistory", org.json.JSONArray(tel.reflectionFeedbackHistory))
                put("fabricatedInspectionClaimDetected", tel.fabricatedInspectionClaimDetected)
                put("fabricatedActionCompletionDetected", tel.fabricatedActionCompletionDetected)
                put("timingBreakdown", org.json.JSONObject().apply {
                    put("queueWaitMs", tel.timingBreakdown.queueWaitMs)
                    put("orchestrationTotalMs", tel.timingBreakdown.orchestrationTotalMs)
                    put("modelInferenceMs", tel.timingBreakdown.modelInferenceMs)
                    put("toolExecutionMs", tel.timingBreakdown.toolExecutionMs)
                    put("reflectionRetries", tel.timingBreakdown.reflectionRetries)
                    put("overallDeadlineMs", tel.timingBreakdown.overallDeadlineMs)
                    put("schedulerExpirationMs", tel.timingBreakdown.schedulerExpirationMs)
                })
            })
        }
        val covArr = org.json.JSONArray()
        destinationCoverage.forEach { cov ->
            covArr.put(org.json.JSONObject().apply {
                put("rawUrl", cov.rawUrl)
                put("normalizedUrl", cov.normalizedUrl)
                put("host", cov.host)
                put("pathAndQuery", cov.pathAndQuery)
                put("status", cov.status.name)
                put("inspectedByTools", org.json.JSONArray(cov.inspectedByTools))
                if (cov.lastError != null) put("lastError", cov.lastError)
            })
        }
        root.put("destinationCoverage", covArr)
        explanationGroundingAudit?.let { audit ->
            root.put("explanationGroundingAudit", org.json.JSONObject().apply {
                put("verified", audit.verified)
                put("strippedClaims", org.json.JSONArray(audit.strippedClaims))
                put("inspectedUrlCount", audit.inspectedUrlCount)
                put("observedUrlCount", audit.observedUrlCount)
                put("executedNavBlocks", audit.executedNavBlocks)
                put("executedCommActions", org.json.JSONArray(audit.executedCommActions))
            })
        }
        return root.toString(2)
    }
}

/**
 * Bounded, model-driven SGI Agent Orchestrator (Directive 017 Parts 4, 5, 6, 7, 14, 15, 26).
 *
 * When a compatible [AgentModelClient] reports [InferenceStatus.READY], the model itself iteratively
 * selects which registered tools to call, inspects real tool results, decides if further investigation
 * is needed, or returns FINAL_ASSESSMENT / REQUEST_CLARIFICATION / ABSTAIN.
 * When no native/cloud LLM is provisioned, [inferenceStatus] is [InferenceStatus.UNAVAILABLE]
 * and deterministic screening + safe fallback runs cleanly without claiming AI inference occurred.
 */
class GuardianAgentOrchestrator(
    private val modelClient: AgentModelClient = EdgeInferenceAgentModelAdapter(null),
    private val toolRegistry: SecurityToolRegistry = SecurityToolRegistry(),
    private val knowledgeRetriever: CybersecKnowledgeRetriever = CybersecKnowledgeRetriever(),
    private val incidentHistoryStore: IncidentHistoryStore? = null,
    private val correlationEngine: IncidentCorrelationEngine? = null,
    private val navigationExecutor: NavigationActionExecutor? = null,
    private val memorySystem: SgiMemorySystem = SgiMemorySystem(),
    private val threatGraph: LightweightThreatGraph = LightweightThreatGraph(),
    private val communicationGateway: CommunicationExecutionGateway? = null,
    private val communicationRecipientProvider: (() -> String?)? = null,
    private val config: AgentInvestigationConfig = AgentInvestigationConfig(),
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val onTraceCompleted: ((AgentExecutionTrace) -> Unit)? = null
) {
    /** Compatibility secondary constructor matching earlier callers. */
    constructor(
        toolRouter: GuardianToolRouter = GuardianToolRouter(),
        knowledgeRetriever: CybersecKnowledgeRetriever = CybersecKnowledgeRetriever(),
        incidentHistoryStore: IncidentHistoryStore? = null,
        correlationEngine: IncidentCorrelationEngine? = null,
        edgeInferenceEngine: EdgeInferenceEngine? = null,
        navigationExecutor: NavigationActionExecutor? = null,
        config: AgentInvestigationConfig = AgentInvestigationConfig()
    ) : this(
        modelClient = EdgeInferenceAgentModelAdapter(edgeInferenceEngine),
        toolRegistry = SecurityToolRegistry(toolRouter, knowledgeRetriever, incidentHistoryStore),
        knowledgeRetriever = knowledgeRetriever,
        incidentHistoryStore = incidentHistoryStore,
        correlationEngine = correlationEngine,
        navigationExecutor = navigationExecutor,
        config = config
    )

    private val urlRegex = Regex("""(?:https?://|hxxps?://|upi://)[^\s<>"\)]+""", RegexOption.IGNORE_CASE)
    private val vpaRegex = Regex("""\b[A-Za-z0-9._-]{2,}@(?:ok[a-z0-9]+|ybl|ibl|paytm|axl|upi|icici|sbi|hdfc|axis|demo)\b""", RegexOption.IGNORE_CASE)

    /**
     * Permits specialized fine-tuned models to elevate a genuine semantic threat over succeeded non-URL
     * observations, while blocking contradictory `benign_* + BLOCK_NAVIGATION` or verified-safe URL escalations.
     */
    private fun shouldAllowSpecializedSemanticCatch(
        decision: AgentDecision?,
        detail: com.susagi.agent.evidence.EvidenceValidationResult,
        observation: SecurityObservation
    ): Boolean {
        if (decision == null || modelClient.capability.isPretrainedOnly) return false
        if (com.susagi.intelligence.EducationalContentDetector.isEducationalOrAnalysis(observation.rawContent)) return false
        if (ReceiptGroundedExplanationBuilder.hasExclusivelyBenignThreatCategories(decision)) return false
        if (detail.rejectedIds.isNotEmpty()) return false
        val onlyVerifiedSafeUrl = detail.validRecords.any { it.toolIdentifier == "inspect_url" && it.observedRisk == Risk.LOW } &&
            detail.validRecords.none {
                it.threatRelevance == ThreatRelevance.DANGEROUS_THREAT_FLOOR ||
                    it.threatRelevance == ThreatRelevance.SUSPICIOUS_REQUIRES_REVIEW
            }
        if (onlyVerifiedSafeUrl) return false
        return detail.validRecords.any {
            it.verificationStatus != EvidenceVerificationStatus.FAILED &&
                it.threatRelevance != ThreatRelevance.UNCERTAIN
        }
    }

    suspend fun investigate(
        observation: SecurityObservation,
        queueWaitMs: Long = 0L,
        schedulerExpirationMs: Long = 0L,
        onFastGuardianResult: ((FastGuardianStageResult) -> Unit)? = null
    ): AgentExecutionTrace = withContext(Dispatchers.Default) {
        val startMs = clockMs()
        val deadlineMs = startMs + config.overallDeadlineMs
        val incidentId = "SGI-" + UUID.randomUUID().toString().take(8).uppercase()
        var cumulativeModelInferenceMs = 0L
        var cumulativeToolExecutionMs = 0L

        val injection = PromptInjectionGuard.inspectUntrustedInput(observation.rawContent)
        val evidenceRegistry = EvidenceRegistry(clockMs)
        val registeredEvidence = mutableListOf<RegisteredEvidence>()
        val callsExecuted = mutableListOf<ToolCall>()
        val results = mutableListOf<ToolResult>()
        val seenSignatures = mutableSetOf<String>()
        val independentlyModelSelectedList = mutableListOf<String>()
        val policyRequiredList = mutableListOf<String>()
        val retryTriggeredList = mutableListOf<String>()
        val policy = CentralProtectiveActionPolicy({ registeredEvidence.toList() }, clockMs)
        memorySystem.beginWorkingInvestigation(observation.sessionId)

        fun recordToolResult(res: ToolResult) {
            results.add(res)
            for (ev in res.registeredEvidence) {
                val mappedStatus = when (ev.status) {
                    ToolResultStatus.CONFIRMED_OBSERVATION -> EvidenceVerificationStatus.VERIFIED_LOCAL
                    ToolResultStatus.SUSPICIOUS_INDICATOR -> EvidenceVerificationStatus.SUSPECTED
                    ToolResultStatus.FAILED_OPERATION -> EvidenceVerificationStatus.FAILED
                    else -> EvidenceVerificationStatus.UNVERIFIED
                }
                val rec = evidenceRegistry.registerToolFinding(
                    incidentId = incidentId,
                    sessionId = observation.sessionId,
                    observationId = observation.observationId,
                    sourceType = if (ev.observedRisk == Risk.HIGH || res.observedRiskBand == Risk.HIGH) EvidenceSourceType.DETERMINISTIC_FINDING else EvidenceSourceType.DIRECT_OBSERVATION,
                    toolIdentifier = res.toolId,
                    finding = ev.description,
                    verificationStatus = mappedStatus,
                    confidenceLimitations = res.limitations.joinToString("; ").ifBlank { "Offline local inspection" },
                    canonicalDestination = ev.canonicalDestination,
                    sensitivity = EvidenceSensitivity.METADATA_ONLY,
                    threatRelevance = ev.threatRelevance,
                    observedRisk = ev.observedRisk,
                    findingCategory = ev.findingCategory,
                    isCorroborated = ev.isCorroborated,
                    canonicalAction = ev.canonicalAction
                )
                registeredEvidence.add(ev.copy(evidenceId = rec.evidenceId))
            }
            memorySystem.addWorkingResult(res, evidenceRegistry.getAllForIncident(incidentId, observation.sessionId), observation.sessionId)
        }

        // Step 1: Immediate mandatory deterministic fast-path baseline screen (never skipped even if LLM hangs)
        val fastScreenCall = ToolCall(
            callId = "fast-0",
            toolId = when (observation.inputChannel) {
                CanonicalInputType.QR_PAYLOAD -> "inspect_qr"
                CanonicalInputType.UPI_PAYMENT -> "inspect_upi"
                CanonicalInputType.URL -> "inspect_url"
                else -> "analyze_message"
            },
            arguments = when (observation.inputChannel) {
                CanonicalInputType.QR_PAYLOAD -> mapOf("payload" to observation.rawContent)
                CanonicalInputType.UPI_PAYMENT -> mapOf("uri" to observation.rawContent)
                CanonicalInputType.URL -> mapOf("url" to observation.rawContent)
                else -> mapOf("text" to observation.rawContent)
            },
            purpose = "Mandatory initial fast screening"
        )
        seenSignatures.add(fastScreenCall.canonicalSignature())
        val fastToolStartMs = clockMs()
        val fastResult = toolRegistry.execute(fastScreenCall, registeredEvidence.size)
        cumulativeToolExecutionMs += (clockMs() - fastToolStartMs).coerceAtLeast(0L)
        callsExecuted.add(fastScreenCall)
        recordToolResult(fastResult)

        // When a UPI_PAYMENT observation lacks a `upi://` URI (e.g., PIN-harvest prose), run
        // message-level screening as well so evidence isn't left solely as INSPECTION_LIMITATION.
        if (observation.inputChannel == CanonicalInputType.UPI_PAYMENT &&
            (!observation.rawContent.contains("upi://", ignoreCase = true) ||
                fastResult.status == ToolResultStatus.INSPECTION_LIMITATION)
        ) {
            val fastMsgCall = ToolCall(
                callId = "fast-msg-0",
                toolId = "analyze_message",
                arguments = mapOf("text" to observation.rawContent),
                purpose = "Complementary message screen for prose UPI observation"
            )
            if (seenSignatures.add(fastMsgCall.canonicalSignature())) {
                val msgStartMs = clockMs()
                val msgRes = toolRegistry.execute(fastMsgCall, registeredEvidence.size)
                cumulativeToolExecutionMs += (clockMs() - msgStartMs).coerceAtLeast(0L)
                callsExecuted.add(fastMsgCall)
                recordToolResult(msgRes)
            }
        }

        val fastStageBaseline = CanonicalSecurityEvaluator.assess(
            inputType = observation.inputChannel,
            rawText = observation.rawContent,
            explicitUrl = observation.extractedUrls.firstOrNull(),
            language = observation.language
        )
        val fastToolRisk = results
            .mapNotNull { it.observedRiskBand }
            .firstOrNull { it == Risk.HIGH }
            ?: fastStageBaseline.riskBand
        val fastScreeningMs = (clockMs() - startMs).coerceAtLeast(0L)
        val fastGuardianPreliminary = FastGuardianStageResult(
            incidentId = incidentId,
            sessionId = observation.sessionId,
            preliminaryRiskBand = fastToolRisk,
            preliminaryThreatCategory = fastStageBaseline.threatCategory,
            recommendedPreliminaryAction = when (fastToolRisk) {
                Risk.HIGH -> if (observation.inputChannel == CanonicalInputType.CALL_TRANSCRIPT) "PAUSE_CALL" else "WARN_USER"
                Risk.LOW -> "NONE"
                else -> "MONITOR"
            },
            fastScreeningLatencyMs = fastScreeningMs,
            executedFastTools = callsExecuted.map { it.toolId },
            fastEvidenceIds = registeredEvidence.map { it.evidenceId }
        )
        onFastGuardianResult?.invoke(fastGuardianPreliminary)

        val discoveredUrlsInitial = extractUniqueDestinations(observation)
        val discoveredVpasInitial = extractUniqueVpas(observation)
        val bareDomainsInitial = Regex("""\b[a-z0-9._-]+\.(?:com|in|org|net|top|xyz|info|click|link)\b""", RegexOption.IGNORE_CASE)
            .findAll(observation.rawContent).map { it.value.lowercase(Locale.ROOT) }.toList()
        val genericSources = setOf(
            "user_shared", "user_manual_scan", "assistant_analyze_message", "assistant_inspect_url",
            "assistant_inspect_upi", "assistant_inspect_qr", "assistant_auto_investigate", "diagnostics_synthetic"
        )
        val nonGenericSource = observation.source.trim().lowercase(Locale.ROOT)
            .takeIf { it.isNotBlank() && it !in genericSources && !it.startsWith("ab_") }
        val queryEntities = buildSet {
            discoveredUrlsInitial.forEach { dest ->
                DestinationCoverageEvaluator.extractHost(dest)
                    .takeIf { it.isNotBlank() && !it.equals("pay", ignoreCase = true) }
                    ?.let { add(it) }
                add(DestinationCoverageEvaluator.normalizeExactUrl(dest))
            }
            bareDomainsInitial.forEach { add(it) }
            discoveredVpasInitial.forEach { add(it.lowercase(Locale.ROOT)) }
            nonGenericSource?.let { add("sender:$it") }
            observation.participantId?.trim()?.lowercase(Locale.ROOT)?.takeIf { it.isNotBlank() }?.let { add("sender:$it") }
        }
        val fastCategory = fastResult.facts["threatCategory"].orEmpty()
        val hintBudgetChars = (modelClient.capability.maxContextTokens * 2).coerceIn(240, 1400)
        val memoryHintsResult = memorySystem.buildBoundedContextHints(
            queryEntities = queryEntities,
            queryCategory = fastCategory,
            sessionId = observation.sessionId,
            maxBudgetChars = hintBudgetChars,
            includeSessionTurns = observation.conversationContext.isEmpty()
        )
        memoryHintsResult.sourceIncidentIds.forEach { priorId ->
            val memRec = evidenceRegistry.registerToolFinding(
                incidentId = incidentId,
                sessionId = observation.sessionId,
                observationId = observation.observationId,
                sourceType = EvidenceSourceType.MEMORY_RECORD,
                toolIdentifier = "sgi_memory_system",
                finding = "Related prior incident recalled: $priorId",
                verificationStatus = EvidenceVerificationStatus.VERIFIED_LOCAL,
                confidenceLimitations = "Historical incident context only; must not solely force HIGH without current threat evidence.",
                sensitivity = EvidenceSensitivity.REDACTED_SUMMARY,
                threatRelevance = ThreatRelevance.INFORMATIONAL_ONLY,
                observedRisk = Risk.LOW,
                findingCategory = "MEMORY_RECALL"
            )
            registeredEvidence.add(
                RegisteredEvidence(
                    evidenceId = memRec.evidenceId,
                    sourceToolId = "sgi_memory_system",
                    status = ToolResultStatus.CONFIRMED_OBSERVATION,
                    description = memRec.finding,
                    threatRelevance = ThreatRelevance.INFORMATIONAL_ONLY,
                    observedRisk = Risk.LOW,
                    findingCategory = "MEMORY_RECALL"
                )
            )
        }

        val effectiveRamMb = if (config.availableMemoryMb > 0L) config.availableMemoryMb else IntelligenceModeRouter.probeAvailableMemoryMb()
        val isRemoteClient = modelClient.capability.originClassification == ModelOriginClassification.REMOTE_REFERENCE
        val remoteReady = isRemoteClient && modelClient.currentStatus() == InferenceStatus.READY
        val routingDecision = IntelligenceModeRouter.selectMode(
            RoutingSignals(
                localModelStatus = if (isRemoteClient) InferenceStatus.UNAVAILABLE else modelClient.currentStatus(),
                localCapability = modelClient.capability,
                availableMemoryMb = effectiveRamMb,
                incidentRequiresDeepContext = fastResult.observedRiskBand != Risk.HIGH || discoveredUrlsInitial.size > 1 || modelClient.currentStatus() == InferenceStatus.READY,
                strictLowLatencyRequired = false,
                networkAvailable = config.networkAvailable,
                explicitRemoteConsent = observation.authorizationContext.remoteInferenceAllowed ||
                    memorySystem.getVerifiedPreferences().explicitRemoteAiConsent ||
                    remoteReady,
                remoteEndpointConfigured = isRemoteClient,
                remoteClientAvailable = remoteReady,
                isRemoteModelClient = isRemoteClient,
                isSpecializedResearchModel = !modelClient.capability.isPretrainedOnly
            )
        )

        // Iterative model-driven investigation loop
        var completionStatus = LoopCompletionStatus.COMPLETED
        var finalModelDecision: AgentDecision? = null
        var malformedRetries = 0
        var reflectionRetries = 0
        var duplicateToolRetries = 0
        var retryFeedback: String? = null
        var modelOutputDiscarded = false
        var discardReason: String? = null
        var lastFailedReflection: ReflectionOutcome? = null
        val rawRejectedFromFinalDecision = mutableListOf<String>()
        val iterationDecisions = mutableListOf<IterationDecisionRecord>()
        val inferenceExecutionIds = mutableListOf<String>()
        val reflectionFeedbackHistory = mutableListOf<String>()
        var totalGeneratedTokens = 0
        var maxEffectivePromptTokens = 0
        var lastRequestedGenerationTokens = 0
        var lastStopReason = ""
        var lastParserFailure: String? = null
        var firstGenStartedAtMs = 0L
        var lastGenCompletedAtMs = 0L
        var lastBackendUsed = "Deterministic-SafetyBarrier-Fallback"
        var lastModelArtifactUsed = "none"
        var anyRealNativeJniExecuted = false
        var lastRawModelOutput = ""
        var lastInferStatus = modelClient.currentStatus()
        val modelLabel = if (lastInferStatus == InferenceStatus.READY) {
            val tag = if (modelClient.capability.isPretrainedOnly) "PRETRAINED" else "SPECIALIZED"
            "${modelClient.capability.modelId} ($tag)"
        } else {
            "DETERMINISTIC_FALLBACK (MODEL_${lastInferStatus.name})"
        }

        fun recordIterationTelemetry(
            iteration: Int,
            decisionType: AgentDecisionType,
            resp: com.susagi.agent.contracts.AgentModelResponse,
            toolId: String? = null,
            arguments: Map<String, String> = emptyMap(),
            toolStatus: String? = null,
            proposedAction: String? = null,
            note: String? = null
        ) {
            iterationDecisions.add(
                IterationDecisionRecord(
                    iteration = iteration,
                    decisionType = decisionType,
                    toolId = toolId,
                    arguments = arguments,
                    toolStatus = toolStatus,
                    proposedAction = proposedAction,
                    note = note,
                    rawModelOutput = resp.rawOutput.take(1024),
                    latencyMs = resp.latencyMs,
                    inferenceExecutionId = resp.inferenceExecutionId,
                    backendUsed = resp.backendUsed,
                    generatedTokenCount = resp.generatedTokenCount,
                    startedAtMs = resp.generationStartedAtMs,
                    completedAtMs = resp.generationCompletedAtMs,
                    isRealNativeJni = resp.isRealNativeJni
                )
            )
        }

        if (lastInferStatus == InferenceStatus.READY) {
            IntelligenceModeRouter.transitionLifecycleState(SgiRuntimeLifecycleState.EXECUTING)
            var iteration = 0
            while (iteration < config.maxIterations && callsExecuted.size < config.maxToolCalls) {
                if (!isActive) {
                    completionStatus = LoopCompletionStatus.CANCELLED
                    break
                }
                if (clockMs() > deadlineMs) {
                    completionStatus = LoopCompletionStatus.TIMEOUT
                    break
                }
                iteration++

                val req = AgentModelRequest(
                    sessionId = observation.sessionId,
                    iteration = iteration,
                    remainingStepBudget = config.maxIterations - iteration + 1,
                    remainingToolCallBudget = config.maxToolCalls - callsExecuted.size,
                    inputChannel = observation.inputChannel,
                    sanitizedObservation = injection.sanitizedTextForSummary,
                    conversationContext = observation.conversationContext,
                    availableTools = toolRegistry.definitions.values.toList(),
                    registeredEvidence = registeredEvidence.toList(),
                    previousToolResults = results.toList(),
                    incidentMemoryHints = memoryHintsResult.hints,
                    preferredLanguage = observation.language,
                    validationRetryFeedback = retryFeedback
                )

                val remainingMs = (deadlineMs - clockMs()).coerceAtLeast(100L)
                val inferStartClockMs = clockMs()
                val modelResp = try {
                    withTimeoutOrNull(remainingMs) { modelClient.decideNextStep(req) }
                } catch (c: CancellationException) {
                    completionStatus = LoopCompletionStatus.CANCELLED
                    throw c
                } finally {
                    cumulativeModelInferenceMs += (clockMs() - inferStartClockMs).coerceAtLeast(0L)
                }

                if (modelResp == null) {
                    lastInferStatus = InferenceStatus.TIMEOUT
                    completionStatus = LoopCompletionStatus.TIMEOUT
                    break
                }
                lastInferStatus = modelResp.status
                inferenceExecutionIds.add(modelResp.inferenceExecutionId)
                totalGeneratedTokens += modelResp.generatedTokenCount.coerceAtLeast(0)
                val turnPromptTokens = if (modelResp.authoritativePromptTokens > 0) modelResp.authoritativePromptTokens else modelResp.promptTokenEstimate
                if (turnPromptTokens > maxEffectivePromptTokens) {
                    maxEffectivePromptTokens = turnPromptTokens
                }
                if (modelResp.requestedMaxOutputTokens > 0) {
                    lastRequestedGenerationTokens = modelResp.requestedMaxOutputTokens
                }
                if (modelResp.stopReason.isNotBlank()) {
                    lastStopReason = modelResp.stopReason
                }
                if (firstGenStartedAtMs == 0L && modelResp.generationStartedAtMs > 0L) {
                    firstGenStartedAtMs = modelResp.generationStartedAtMs
                }
                if (modelResp.generationCompletedAtMs > 0L) {
                    lastGenCompletedAtMs = modelResp.generationCompletedAtMs
                }
                lastBackendUsed = modelResp.backendUsed
                lastModelArtifactUsed = "${modelResp.capability.modelId}@${modelResp.capability.revision}"
                if (modelResp.isRealNativeJni && modelResp.generatedTokenCount > 0) {
                    anyRealNativeJniExecuted = true
                }
                if (modelResp.rawOutput.isNotBlank()) {
                    lastRawModelOutput = modelResp.rawOutput
                }

                if (modelResp.status in setOf(InferenceStatus.TIMEOUT, InferenceStatus.DEGRADED, InferenceStatus.UNAVAILABLE)) {
                    lastParserFailure = modelResp.error ?: modelResp.status.name
                    recordIterationTelemetry(
                        iteration = iteration,
                        decisionType = AgentDecisionType.STOP_INVESTIGATION,
                        resp = modelResp,
                        note = "INFRA_${modelResp.status.name}:${modelResp.error ?: "UNKNOWN"}"
                    )
                    completionStatus = if (modelResp.status == InferenceStatus.TIMEOUT) {
                        LoopCompletionStatus.TIMEOUT
                    } else {
                        LoopCompletionStatus.STOPPED_BY_PLANNER
                    }
                    break
                }

                if (modelResp.status == InferenceStatus.MALFORMED_OUTPUT || modelResp.decision == null) {
                    lastParserFailure = modelResp.error ?: "MALFORMED_OR_NULL_DECISION"
                    recordIterationTelemetry(
                        iteration = iteration,
                        decisionType = AgentDecisionType.STOP_INVESTIGATION,
                        resp = modelResp,
                        note = "MALFORMED_OUTPUT:${modelResp.error ?: "UNKNOWN"}:stop=${modelResp.stopReason.ifBlank { "n/a" }}"
                    )
                    if (malformedRetries < config.maxMalformedRetries) {
                        malformedRetries++
                        val validEvIds = evidenceRegistry.getAllForIncident(incidentId, observation.sessionId)
                            .map { it.evidenceId }.take(6)
                        val validEvJson = org.json.JSONArray(validEvIds).toString()
                        val malFb = "Previous output invalid (${modelResp.error}). Output ONE raw JSON object containing required keys: " +
                            """"decision_type" ("FINAL_ASSESSMENT"|"CALL_TOOL"|"REQUEST_CLARIFICATION"|"ABSTAIN"), "threat_categories", "evidence_ids":$validEvJson, "uncertainties", "proposed_protective_action", "user_explanation"."""
                        reflectionFeedbackHistory.add(malFb)
                        retryFeedback = malFb
                        continue
                    } else {
                        completionStatus = LoopCompletionStatus.ABORTED_MALFORMED
                        break
                    }
                }
                val activeRetryFeedback = retryFeedback
                retryFeedback = null

                val dec = modelResp.decision
                // Defense-in-depth provenance check on REQUEST_CLARIFICATION / ABSTAIN: reject only unknown/fabricated IDs
                // (FAILED tool evidence IDs are valid to cite as the reason for abstaining).
                if (dec.decisionType in setOf(AgentDecisionType.REQUEST_CLARIFICATION, AgentDecisionType.ABSTAIN) &&
                    dec.evidenceIds.isNotEmpty()
                ) {
                    val knownIds = evidenceRegistry.getAllForIncident(incidentId, observation.sessionId)
                        .map { it.evidenceId }.toSet()
                    val unknownIds = dec.evidenceIds.filter { it !in knownIds }
                    if (unknownIds.isNotEmpty()) {
                        rawRejectedFromFinalDecision.clear()
                        rawRejectedFromFinalDecision.addAll(unknownIds)
                        if (reflectionRetries < config.maxReflectionCorrections && iteration < config.maxIterations) {
                            reflectionRetries++
                            retryFeedback = "Rejected unregistered/fabricated evidence IDs (${unknownIds.joinToString()}); cite only valid_evidence_ids."
                            continue
                        }
                        modelOutputDiscarded = true
                        discardReason = "Fabricated/unregistered evidence IDs rejected (${unknownIds.joinToString()})."
                        completionStatus = LoopCompletionStatus.ABORTED_MALFORMED
                        break
                    }
                }
                when (dec.decisionType) {
                    AgentDecisionType.CALL_TOOL -> {
                        val tc = dec.toolCall
                        if (tc == null) {
                            completionStatus = LoopCompletionStatus.ABORTED_MALFORMED
                            break
                        }
                        val sig = tc.canonicalSignature()
                        if (!seenSignatures.add(sig)) {
                            duplicateToolRetries++
                            recordIterationTelemetry(
                                iteration = iteration,
                                decisionType = dec.decisionType,
                                resp = modelResp,
                                toolId = tc.toolId,
                                arguments = tc.arguments,
                                note = "DUPLICATE_TOOL_BLOCKED:$duplicateToolRetries"
                            )
                            val allUrlsAttempted = DestinationCoverageEvaluator.evaluateCoverage(
                                urls = discoveredUrlsInitial.filter { it.startsWith("http", ignoreCase = true) },
                                toolCalls = callsExecuted,
                                toolResults = results
                            ).none { it.status == DestinationCoverageStatus.PENDING_OR_UNINSPECTED }
                            if (duplicateToolRetries >= 2 || (tc.toolId == "inspect_url" && allUrlsAttempted && duplicateToolRetries >= 1 && iteration >= 3)) {
                                completionStatus = LoopCompletionStatus.ABSTAINED
                                break
                            }
                            retryFeedback = "Duplicate tool $sig already attempted; do NOT call tools again. Return FINAL_ASSESSMENT or ABSTAIN JSON now."
                            continue
                        }
                        val check = toolRegistry.validateCall(tc)
                        if (!check.valid) {
                            results.add(
                                ToolResult(
                                    callId = tc.callId,
                                    toolId = tc.toolId,
                                    succeeded = false,
                                    status = ToolResultStatus.FAILED_OPERATION,
                                    error = check.error
                                )
                            )
                            retryFeedback = """TOOL_RESPONSE(ev-val-${results.size}, FAILED_OPERATION): {"error":"${check.error}","guidance":"Call analyze_message or use verbatim URLs from <untrusted_input>."} Output next CALL_TOOL."""
                            continue
                        }

                        // Synchronous CPU inspection is non-cancellable mid-step; bound at step dispatch boundary.
                        val toolTimeout = toolRegistry.definitions[tc.toolId]?.timeoutMs ?: config.perToolTimeoutMs
                        val toolExecStartMs = clockMs()
                        val execOut = withTimeoutOrNull(toolTimeout) {
                            toolRegistry.execute(tc, registeredEvidence.size)
                        } ?: ToolResult(tc.callId, tc.toolId, false, ToolResultStatus.FAILED_OPERATION, error = "TOOL_TIMEOUT")
                        cumulativeToolExecutionMs += (clockMs() - toolExecStartMs).coerceAtLeast(0L)

                        callsExecuted.add(tc)
                        recordToolResult(execOut)
                        val isPolicyUrlForced = (tc.toolId == "inspect_url" &&
                            DestinationCoverageEvaluator.extractHttpUrls(injection.sanitizedTextForSummary).isNotEmpty()) ||
                            (activeRetryFeedback?.contains("has not been inspected yet") == true)
                        when {
                            isPolicyUrlForced -> policyRequiredList.add(tc.toolId)
                            activeRetryFeedback != null -> retryTriggeredList.add(tc.toolId)
                            else -> independentlyModelSelectedList.add(tc.toolId)
                        }
                        recordIterationTelemetry(
                            iteration = iteration,
                            decisionType = dec.decisionType,
                            resp = modelResp,
                            toolId = tc.toolId,
                            arguments = tc.arguments,
                            toolStatus = execOut.status.name
                        )
                    }

                    AgentDecisionType.REQUEST_CLARIFICATION -> {
                        finalModelDecision = dec
                        recordIterationTelemetry(
                            iteration = iteration,
                            decisionType = dec.decisionType,
                            resp = modelResp,
                            note = dec.clarificationQuestion
                        )
                        completionStatus = LoopCompletionStatus.CLARIFICATION_REQUESTED
                        break
                    }

                    AgentDecisionType.ABSTAIN -> {
                        finalModelDecision = dec
                        recordIterationTelemetry(
                            iteration = iteration,
                            decisionType = dec.decisionType,
                            resp = modelResp,
                            note = dec.abstainReason
                        )
                        completionStatus = LoopCompletionStatus.ABSTAINED
                        break
                    }

                    AgentDecisionType.STOP_INVESTIGATION -> {
                        finalModelDecision = dec
                        recordIterationTelemetry(
                            iteration = iteration,
                            decisionType = dec.decisionType,
                            resp = modelResp
                        )
                        completionStatus = LoopCompletionStatus.STOPPED_BY_PLANNER
                        break
                    }

                    AgentDecisionType.FINAL_ASSESSMENT -> {
                        val currentCoverage = DestinationCoverageEvaluator.evaluateCoverage(
                            urls = discoveredUrlsInitial.filter { it.startsWith("http", ignoreCase = true) },
                            toolCalls = callsExecuted,
                            toolResults = results
                        )
                        val uninspectedHttpUrls = currentCoverage
                            .filter {
                                it.status == DestinationCoverageStatus.PENDING_OR_UNINSPECTED ||
                                    it.status == DestinationCoverageStatus.DOMAIN_ONLY_ANALYZED
                            }
                            .map { it.rawUrl }
                        val supportsReflectionDeferral = modelClient.capability.originClassification in setOf(
                            ModelOriginClassification.REMOTE_REFERENCE,
                            ModelOriginClassification.NATIVE_RUNTIME_VERIFIED,
                            ModelOriginClassification.FINE_TUNED_VALIDATED,
                            ModelOriginClassification.FINE_TUNED_EXPERIMENTAL
                        )
                        if (supportsReflectionDeferral &&
                            uninspectedHttpUrls.isNotEmpty() &&
                            reflectionRetries < config.maxReflectionCorrections &&
                            iteration < config.maxIterations
                        ) {
                            reflectionRetries++
                            retryFeedback = "Embedded URL (${uninspectedHttpUrls.first()}) has not been inspected yet. Return CALL_TOOL with tool_id=\"inspect_url\" before FINAL_ASSESSMENT."
                            recordIterationTelemetry(
                                iteration = iteration,
                                decisionType = dec.decisionType,
                                resp = modelResp,
                                proposedAction = dec.proposedProtectiveAction,
                                note = "DEFERRED_FOR_URL_INSPECTION"
                            )
                            continue
                        }
                        val claimedRisk = ReceiptGroundedExplanationBuilder.inferClaimedRisk(dec)
                        val detail = evidenceRegistry.validateReferencesDetailed(
                            incidentId = incidentId,
                            candidateIds = dec.evidenceIds,
                            sessionId = observation.sessionId
                        )
                        val allowSemanticCatch = shouldAllowSpecializedSemanticCatch(dec, detail, observation)
                        val refl = AgentReflector.verifyCandidateAssessment(
                            claimedRisk = claimedRisk,
                            claimedEvidenceIds = dec.evidenceIds,
                            invalidEvidenceIds = detail.rejectedIds,
                            registeredEvidence = evidenceRegistry.getAllForIncident(incidentId, observation.sessionId),
                            sessionId = observation.sessionId,
                            nowMs = clockMs(),
                            validationDetail = detail,
                            allowSpecializedSemanticCatch = allowSemanticCatch
                        )
                        if (!refl.passed) {
                            if (reflectionRetries < config.maxReflectionCorrections && iteration < config.maxIterations) {
                                reflectionRetries++
                                retryFeedback = refl.correctionPromptFeedback
                                recordIterationTelemetry(
                                    iteration = iteration,
                                    decisionType = dec.decisionType,
                                    resp = modelResp,
                                    proposedAction = dec.proposedProtectiveAction,
                                    note = "REFLECTION_RETRY:${refl.correctionPromptFeedback?.take(120)}"
                                )
                                continue
                            }
                            lastFailedReflection = refl
                            rawRejectedFromFinalDecision.clear()
                            rawRejectedFromFinalDecision.addAll(detail.rejectedIds)
                            val validThreatSupport = detail.validRecords.any {
                                it.threatRelevance == ThreatRelevance.DANGEROUS_THREAT_FLOOR ||
                                    it.threatRelevance == ThreatRelevance.SUSPICIOUS_REQUIRES_REVIEW
                            }
                            val verdictItselfUnsupported = refl.contradictoryDowngradeBlocked ||
                                refl.unsupportedEscalationBlocked ||
                                (refl.forgedOrStaleEvidenceBlocked && detail.validRecords.isEmpty()) ||
                                (claimedRisk != Risk.LOW && !validThreatSupport && !allowSemanticCatch)
                            recordIterationTelemetry(
                                iteration = iteration,
                                decisionType = dec.decisionType,
                                resp = modelResp,
                                proposedAction = dec.proposedProtectiveAction,
                                note = if (verdictItselfUnsupported) "DISCARDED_BY_REFLECTOR" else "STRIPPED_UNREGISTERED_IDS"
                            )
                            if (verdictItselfUnsupported) {
                                // Reflection still rejected the core verdict: discard model conclusion onto deterministic fallback
                                modelOutputDiscarded = true
                                discardReason = refl.correctionPromptFeedback
                                    ?: "Model output rejected by AgentReflector after retry budget exhausted."
                                finalModelDecision = null
                                completionStatus = LoopCompletionStatus.ABORTED_MALFORMED
                            } else {
                                // Core risk matches verified valid evidence; strip only spurious ungrounded IDs
                                finalModelDecision = dec.copy(evidenceIds = detail.validRecords.map { it.evidenceId })
                                completionStatus = LoopCompletionStatus.COMPLETED
                            }
                            break
                        }
                        finalModelDecision = dec
                        recordIterationTelemetry(
                            iteration = iteration,
                            decisionType = dec.decisionType,
                            resp = modelResp,
                            proposedAction = dec.proposedProtectiveAction
                        )
                        completionStatus = LoopCompletionStatus.COMPLETED
                        break
                    }
                }
            }
            if (finalModelDecision == null && completionStatus == LoopCompletionStatus.COMPLETED &&
                (iteration >= config.maxIterations || callsExecuted.size >= config.maxToolCalls)
            ) {
                completionStatus = LoopCompletionStatus.BUDGET_EXHAUSTED
            }
            IntelligenceModeRouter.transitionLifecycleState(
                if (modelOutputDiscarded || completionStatus == LoopCompletionStatus.ABORTED_MALFORMED) {
                    SgiRuntimeLifecycleState.DEGRADED
                } else {
                    SgiRuntimeLifecycleState.READY
                }
            )
        } else {
            // Unavailable native/cloud model -> deterministic URL inspection fallback so multi-URL links are still covered safely
            val discoveredUrls = extractUniqueDestinations(observation)
            for ((idx, dest) in discoveredUrls.take(3).withIndex()) {
                if (callsExecuted.size >= config.maxToolCalls) break
                val tc = ToolCall("fallback-url-$idx", "inspect_url", mapOf("url" to dest), "Fallback destination inspection")
                if (seenSignatures.add(tc.canonicalSignature())) {
                    val fbStart = clockMs()
                    val out = toolRegistry.execute(tc, registeredEvidence.size)
                    cumulativeToolExecutionMs += (clockMs() - fbStart).coerceAtLeast(0L)
                    callsExecuted.add(tc)
                    recordToolResult(out)
                }
            }
        }

        // Authoritative evidence registry validation (Directive 018 Part 9 / Directive 019 §6)
        val validationDetail = evidenceRegistry.validateReferencesDetailed(
            incidentId = incidentId,
            candidateIds = finalModelDecision?.evidenceIds.orEmpty() + rawRejectedFromFinalDecision,
            sessionId = observation.sessionId
        )
        val rejectedIds = validationDetail.rejectedIds
        val reflectionOutcome = when {
            lastFailedReflection != null -> lastFailedReflection!!.copy(
                modelOutputDiscarded = modelOutputDiscarded,
                discardReason = discardReason
            )
            else -> AgentReflector.verifyCandidateAssessment(
                claimedRisk = ReceiptGroundedExplanationBuilder.inferClaimedRisk(finalModelDecision),
                claimedEvidenceIds = finalModelDecision?.evidenceIds.orEmpty(),
                invalidEvidenceIds = rejectedIds,
                registeredEvidence = evidenceRegistry.getAllForIncident(incidentId, observation.sessionId),
                sessionId = observation.sessionId,
                nowMs = clockMs(),
                validationDetail = validationDetail,
                allowSpecializedSemanticCatch = shouldAllowSpecializedSemanticCatch(finalModelDecision, validationDetail, observation)
            )
        }

        // Independent canonical destination extraction & per-destination assessment/enforcement (Part 14 & Workstream B)
        val destinations = extractUniqueDestinations(observation)
        val finalCoverage = DestinationCoverageEvaluator.evaluateCoverage(
            urls = destinations.filter { it.startsWith("http", ignoreCase = true) },
            toolCalls = callsExecuted,
            toolResults = results
        )
        val coverageByNormUrl = finalCoverage.associateBy { it.normalizedUrl }
        val nonUrlProse = urlRegex.replace(observation.rawContent, " ").replace(Regex("""\s+"""), " ").trim()
        val destRecords = mutableListOf<DestinationActionRecord>()
        val nowMs = clockMs()

        for ((idx, dest) in destinations.withIndex()) {
            // Isolate each destination cleanly so sibling phishing links never taint safe links
            val isolatedContext = if (destinations.size > 1) dest else "$nonUrlProse $dest".trim()
            val baseDestAssessment = CanonicalSecurityEvaluator.assess(
                inputType = CanonicalInputType.URL,
                rawText = isolatedContext,
                explicitUrl = dest,
                language = observation.language
            )
            val normDest = DestinationCoverageEvaluator.normalizeExactUrl(dest)
            val covEntry = coverageByNormUrl[normDest]
            val destEvidence = registeredEvidence.filter {
                val evDest = it.canonicalDestination
                evDest != null && (evDest == dest || DestinationCoverageEvaluator.normalizeExactUrl(evDest) == normDest)
            }
            val destToolFailed = covEntry?.status == DestinationCoverageStatus.FAILED_INSPECTION ||
                results.any { res ->
                    res.toolId in setOf("inspect_url", "analyze_domain") &&
                        res.status == ToolResultStatus.FAILED_OPERATION &&
                        (res.facts["canonicalDestination"]?.let { DestinationCoverageEvaluator.normalizeExactUrl(it) == normDest } == true ||
                            callsExecuted.any { tc ->
                                tc.callId == res.callId && tc.arguments["url"]?.let { DestinationCoverageEvaluator.normalizeExactUrl(it) == normDest } == true
                            })
                }
            val budgetLeftUninspected = covEntry != null &&
                covEntry.status != DestinationCoverageStatus.INSPECTED_URL &&
                completionStatus in setOf(LoopCompletionStatus.BUDGET_EXHAUSTED, LoopCompletionStatus.TIMEOUT)
            val perDestAssessment = when {
                baseDestAssessment.riskBand != Risk.HIGH &&
                    destEvidence.any { it.observedRisk == Risk.HIGH && it.threatRelevance == ThreatRelevance.DANGEROUS_THREAT_FLOOR } -> {
                    val topEv = destEvidence.first { it.observedRisk == Risk.HIGH }
                    baseDestAssessment.copy(
                        riskBand = Risk.HIGH,
                        threatCategory = topEv.findingCategory.ifBlank { "MODEL_AND_TOOL_PHISHING" },
                        detectedEvidence = (baseDestAssessment.detectedEvidence + topEv.description).distinct(),
                        recommendedProtectiveAction = ProtectiveActionRecommendation.BLOCK_OR_DECLINE,
                        navigationOutcome = NavigationOutcome.BLOCKED,
                        explanationSource = modelLabel
                    )
                }
                baseDestAssessment.riskBand == Risk.LOW && destToolFailed -> {
                    baseDestAssessment.copy(
                        riskBand = Risk.UNKNOWN,
                        uncertainty = "Destination inspection failed; verify link independently before opening.",
                        recommendedProtectiveAction = ProtectiveActionRecommendation.HOLD_UNVERIFIED_DESTINATION,
                        navigationOutcome = NavigationOutcome.HOLD_UNKNOWN
                    )
                }
                baseDestAssessment.riskBand == Risk.LOW && budgetLeftUninspected -> {
                    baseDestAssessment.copy(
                        riskBand = Risk.UNKNOWN,
                        uncertainty = "Investigation budget/deadline exhausted before URL-level inspection of $dest (${covEntry?.status?.name}).",
                        recommendedProtectiveAction = ProtectiveActionRecommendation.HOLD_UNVERIFIED_DESTINATION,
                        navigationOutcome = NavigationOutcome.HOLD_UNKNOWN
                    )
                }
                else -> baseDestAssessment
            }
            // Find evidence registered specifically for this canonical destination, fallback to initial evidence IDs
            val boundEvidenceIds = registeredEvidence
                .filter { it.canonicalDestination == dest }
                .map { it.evidenceId }
                .ifEmpty { registeredEvidence.take(1).map { it.evidenceId } }

            if (perDestAssessment.riskBand == Risk.HIGH || perDestAssessment.riskBand == Risk.UNKNOWN) {
                val actionType = if (perDestAssessment.riskBand == Risk.UNKNOWN) {
                    CentralActionType.HOLD_NAVIGATION
                } else {
                    CentralActionType.BLOCK_NAVIGATION
                }
                val req = CentralActionRequest(
                    requestId = "$incidentId-dest-$idx",
                    incidentId = incidentId,
                    sessionId = observation.sessionId,
                    actionType = actionType,
                    evidenceIds = boundEvidenceIds,
                    destinationOrRecipientRef = dest,
                    riskBand = perDestAssessment.riskBand,
                    authorizationContext = observation.authorizationContext,
                    expiresAtMs = nowMs + 60_000L,
                    idempotencyKey = "$incidentId:$dest:${actionType.name}"
                )
                val auth = policy.authorize(req)
                val record = if (!auth.authorized) {
                    DestinationActionRecord(
                        canonicalDestination = dest,
                        assessment = perDestAssessment,
                        state = DestinationActionState.PROTECTION_RECOMMENDED,
                        authorization = auth,
                        details = "Protection recommended only (${auth.reason}); external action not executed."
                    )
                } else if (navigationExecutor == null) {
                    // CRITICAL DEFECT FIXED (Part 14): Never claim BLOCK_CONFIRMED when no executor ran!
                    DestinationActionRecord(
                        canonicalDestination = dest,
                        assessment = perDestAssessment,
                        state = if (perDestAssessment.riskBand == Risk.UNKNOWN) DestinationActionState.HELD_FOR_REVIEW else DestinationActionState.BLOCK_AUTHORIZED,
                        authorization = auth,
                        details = "Block authorized by policy (${auth.boundRequestId}), but no Android NavigationActionExecutor was attached to confirm prevention."
                    )
                } else {
                    val outcome: BlockExecutionOutcome = navigationExecutor.executeDestinationAction(dest, actionType, auth)
                    val state = when {
                        outcome.confirmedBlocked && perDestAssessment.riskBand == Risk.UNKNOWN -> DestinationActionState.HELD_FOR_REVIEW
                        outcome.confirmedBlocked -> DestinationActionState.BLOCK_CONFIRMED
                        else -> DestinationActionState.FAILED
                    }
                    DestinationActionRecord(
                        canonicalDestination = dest,
                        assessment = perDestAssessment,
                        state = state,
                        authorization = auth,
                        details = "${outcome.executorMechanism}: ${outcome.details}"
                    )
                }
                destRecords.add(record)
            } else {
                // Safe/low-risk destination tracked explicitly as ALLOWED (Part 19)
                val allowAuth = CentralActionAuthorization(
                    authorized = false,
                    boundRequestId = "$incidentId-dest-$idx",
                    boundIncidentId = incidentId,
                    boundActionType = CentralActionType.SHOW_WARNING,
                    boundDestinationOrRecipient = dest,
                    reason = "SAFE_DESTINATION_NO_BLOCK_REQUIRED"
                )
                destRecords.add(
                    DestinationActionRecord(
                        canonicalDestination = dest,
                        assessment = perDestAssessment,
                        state = DestinationActionState.ALLOWED,
                        authorization = allowAuth,
                        details = "No local threat indicator triggered for $dest."
                    )
                )
            }
        }

        // Aggregate overall canonical security assessment: preserve deterministic HIGH safety floors
        // while allowing verified tool + model intelligence to elevate/enrich assessments (Directive 024-B §3).
        val baseTopAssessment = CanonicalSecurityEvaluator.assess(
            inputType = observation.inputChannel,
            rawText = observation.rawContent,
            explicitUrl = destinations.firstOrNull { u ->
                destRecords.any { it.canonicalDestination == u && it.assessment.riskBand == Risk.HIGH }
            } ?: destinations.firstOrNull(),
            language = observation.language
        )
        val verifiedModelDec = if (!modelOutputDiscarded) finalModelDecision else null
        val preCommGroundingAudit = ReceiptGroundedExplanationBuilder.auditModelExplanation(
            rawModelExplanation = verifiedModelDec?.userExplanation,
            destinationCoverage = finalCoverage,
            toolCalls = callsExecuted,
            toolResults = results,
            destRecords = destRecords,
            commOutcome = null
        )
        val highDestAssessment = destRecords.firstOrNull { it.assessment.riskBand == Risk.HIGH }?.assessment
        val hasVerifiedHighToolEvidence = registeredEvidence.any {
            it.observedRisk == Risk.HIGH && it.threatRelevance == ThreatRelevance.DANGEROUS_THREAT_FLOOR
        }
        val exactBenignCategories = setOf("safe", "legitimate", "none", "unknown", "uncertain", "no_threat", "informational", "informational_only")
        val modelNonBenignCategories = verifiedModelDec?.threatCategories
            ?.map { it.trim().lowercase(Locale.ROOT) }
            ?.filter { cat ->
                cat.isNotBlank() &&
                    !cat.startsWith("benign") &&
                    !cat.startsWith("safe") &&
                    !cat.startsWith("legitimate") &&
                    cat !in exactBenignCategories
            }
            .orEmpty()
        val highProtectiveProposals = setOf(
            "BLOCK_NAVIGATION", "PAUSE_CALL", "END_CALL", "SEND_TRUSTED_ALERT", "PLACE_TRUSTED_CONTACT_CALL"
        )
        val reviewProtectiveProposals = setOf("WARN_USER", "SHOW_WARNING")
        val isDefensiveEducationalObs = com.susagi.intelligence.EducationalContentDetector.isEducationalOrAnalysis(observation.rawContent)
        val modelIdentifiedThreat = verifiedModelDec != null &&
            completionStatus == LoopCompletionStatus.COMPLETED &&
            !injection.detectedInjectionAttempt &&
            registeredEvidence.isNotEmpty() &&
            (modelNonBenignCategories.isNotEmpty() ||
                verifiedModelDec.proposedProtectiveAction in (highProtectiveProposals + reviewProtectiveProposals))
        val modelHighSeverityFinding = modelIdentifiedThreat && !isDefensiveEducationalObs && (
            verifiedModelDec!!.proposedProtectiveAction in highProtectiveProposals ||
                modelNonBenignCategories.any { cat ->
                    listOf("impersonat", "scam", "fraud", "phish", "extort", "coercion", "arrest", "credential", "malware")
                        .any { stem -> stem in cat }
                }
            )
        var modelInfluenced = false
        val topAssessment = when {
            baseTopAssessment.riskBand != Risk.HIGH &&
                (highDestAssessment != null ||
                    (hasVerifiedHighToolEvidence && verifiedModelDec != null &&
                        (verifiedModelDec.threatCategories.isNotEmpty() ||
                            verifiedModelDec.proposedProtectiveAction in (highProtectiveProposals + reviewProtectiveProposals))) ||
                    modelHighSeverityFinding) -> {
                modelInfluenced = true
                val rawModelCat = verifiedModelDec?.threatCategories?.firstOrNull()?.uppercase(Locale.ROOT)
                // Directive 025 Phase 5: Do not overclaim LEGAL_AUTHORITY_IMPERSONATION unless transcript supports legal/law-enforcement authority.
                val modelCat = if (rawModelCat == "LEGAL_AUTHORITY_IMPERSONATION") {
                    val obsLower = observation.rawContent.lowercase(Locale.ROOT)
                    val hasLegalEvidence = listOf(
                        "police", "court", "cbi", "arrest", "warrant", "fir", "judge",
                        "lawyer", "summons", "cyber cell", "narcotics", "customs", "crime branch",
                        "digital arrest", "enforcement directorate", "high court", "supreme court"
                    ).any { it in obsLower }
                    if (hasLegalEvidence) rawModelCat else "AUTHORITY_OR_ENTITY_IMPERSONATION"
                } else {
                    rawModelCat
                }
                val mergedEvidence = (
                    baseTopAssessment.detectedEvidence +
                        (highDestAssessment?.detectedEvidence ?: emptyList()) +
                        registeredEvidence.filter { it.observedRisk == Risk.HIGH }.map { it.description } +
                        verifiedModelDec?.requestedActions.orEmpty()
                    ).distinct()
                val resolvedCat = modelCat ?: highDestAssessment?.threatCategory ?: "VERIFIED_AGENTIC_THREAT"
                val receiptFallbackEn = "Verified threat finding ($resolvedCat): ${
                    mergedEvidence.take(2).joinToString("; ").ifBlank { "verified suspicious indicators" }
                }."
                val groundedExplanationEn = if (preCommGroundingAudit.verified) {
                    verifiedModelDec?.userExplanation?.takeIf { it.isNotBlank() } ?: receiptFallbackEn
                } else {
                    receiptFallbackEn
                }
                baseTopAssessment.copy(
                    riskBand = Risk.HIGH,
                    threatCategory = resolvedCat,
                    detectedEvidence = mergedEvidence,
                    inspectionLimitations = (baseTopAssessment.inspectionLimitations + verifiedModelDec?.uncertainties.orEmpty()).distinct(),
                    recommendedProtectiveAction = ProtectiveActionRecommendation.BLOCK_OR_DECLINE,
                    navigationOutcome = NavigationOutcome.BLOCKED,
                    explanationSource = modelLabel,
                    explanationEn = groundedExplanationEn
                )
            }
            baseTopAssessment.riskBand == Risk.LOW && modelIdentifiedThreat -> {
                modelInfluenced = true
                val modelCat = verifiedModelDec!!.threatCategories.firstOrNull()?.uppercase(Locale.ROOT) ?: "SUSPICIOUS_INTERACTION"
                val mergedEvidence = (baseTopAssessment.detectedEvidence + verifiedModelDec.requestedActions).distinct()
                val receiptFallbackEn = "Agentic review warning ($modelCat): ${
                    mergedEvidence.take(2).joinToString("; ").ifBlank { "suspicious interaction indicators" }
                }."
                val groundedExplanationEn = if (preCommGroundingAudit.verified) {
                    verifiedModelDec.userExplanation.takeIf { it.isNotBlank() } ?: receiptFallbackEn
                } else {
                    receiptFallbackEn
                }
                baseTopAssessment.copy(
                    riskBand = Risk.REVIEW,
                    threatCategory = modelCat,
                    detectedEvidence = mergedEvidence,
                    inspectionLimitations = (baseTopAssessment.inspectionLimitations + verifiedModelDec.uncertainties).distinct(),
                    recommendedProtectiveAction = ProtectiveActionRecommendation.CONFIRM_INDEPENDENTLY,
                    explanationSource = modelLabel,
                    explanationEn = groundedExplanationEn
                )
            }
            baseTopAssessment.riskBand == Risk.LOW &&
                (completionStatus in setOf(LoopCompletionStatus.CLARIFICATION_REQUESTED, LoopCompletionStatus.ABSTAINED) ||
                    destRecords.any { it.assessment.riskBand == Risk.UNKNOWN }) -> {
                modelInfluenced = true
                baseTopAssessment.copy(
                    riskBand = Risk.UNKNOWN,
                    uncertainty = verifiedModelDec?.clarificationQuestion ?: verifiedModelDec?.abstainReason ?: "Verification incomplete; exercise caution.",
                    inspectionLimitations = (baseTopAssessment.inspectionLimitations + verifiedModelDec?.uncertainties.orEmpty()).distinct(),
                    recommendedProtectiveAction = ProtectiveActionRecommendation.HOLD_UNVERIFIED_DESTINATION,
                    navigationOutcome = NavigationOutcome.HOLD_UNKNOWN,
                    explanationSource = modelLabel
                )
            }
            verifiedModelDec != null -> {
                modelInfluenced = true
                baseTopAssessment.copy(
                    inspectionLimitations = (baseTopAssessment.inspectionLimitations + verifiedModelDec.uncertainties).distinct(),
                    explanationSource = modelLabel
                )
            }
            else -> baseTopAssessment
        }

        val coverageNotes = finalCoverage
            .filter { it.status != DestinationCoverageStatus.INSPECTED_URL }
            .map { "Destination ${it.rawUrl} coverage=${it.status.name}${it.lastError?.let { e -> " ($e)" }.orEmpty()}" }
        val baseTopWithCoverage = if (coverageNotes.isNotEmpty()) {
            topAssessment.copy(
                inspectionLimitations = (topAssessment.inspectionLimitations + coverageNotes).distinct()
            )
        } else {
            topAssessment
        }
        val effectiveTopAssessment = baseTopWithCoverage

        val kbQuery = "${effectiveTopAssessment.threatCategory} ${effectiveTopAssessment.detectedEvidence.joinToString(" ")} ${observation.rawContent}"
        val retrieval = knowledgeRetriever.retrieve(kbQuery, preferredLanguage = observation.language, topK = 2)

        // Record incident and prepare reviewable Cybercrime report only for elevated threats
        val recordedIncident = if (effectiveTopAssessment.riskBand == Risk.HIGH || effectiveTopAssessment.riskBand == Risk.REVIEW) {
            incidentHistoryStore?.recordIncident(
                channel = observation.inputChannel.name,
                title = effectiveTopAssessment.threatCategory,
                severity = effectiveTopAssessment.riskBand.name,
                riskScore = if (effectiveTopAssessment.riskBand == Risk.HIGH) 90 else 45,
                category = effectiveTopAssessment.threatCategory,
                explanation = effectiveTopAssessment.explanationForLanguage(observation.language),
                rawSnippet = observation.rawContent,
                detectedSignals = effectiveTopAssessment.detectedEvidence
            )
        } else null

        var reportAuth: CentralActionAuthorization? = null
        var cyberDraft: CybercrimeIncidentReport? = null
        if (effectiveTopAssessment.riskBand == Risk.HIGH && registeredEvidence.isNotEmpty()) {
            val rptReq = CentralActionRequest(
                requestId = "$incidentId-report",
                incidentId = incidentId,
                sessionId = observation.sessionId,
                actionType = CentralActionType.PREPARE_INCIDENT_REPORT,
                evidenceIds = registeredEvidence.take(3).map { it.evidenceId },
                riskBand = effectiveTopAssessment.riskBand,
                authorizationContext = observation.authorizationContext,
                expiresAtMs = nowMs + 60_000L,
                idempotencyKey = "$incidentId:PREPARE_REPORT"
            )
            reportAuth = policy.authorize(rptReq)
            if (reportAuth.authorized) {
                cyberDraft = CybercrimeIncidentReportManager.buildDraft(
                    threatCategory = effectiveTopAssessment.threatCategory,
                    evidence = effectiveTopAssessment.detectedEvidence,
                    destinations = destRecords.filter { it.assessment.riskBand != Risk.LOW }.map { it.canonicalDestination },
                    protectiveActionsTaken = destRecords.map { "${it.canonicalDestination}:${it.state.name}" },
                    rawSummary = observation.rawContent
                )
            }
        }

        val firstHighDest = destRecords.firstOrNull { it.assessment.riskBand == Risk.HIGH }?.canonicalDestination
        val extractedDom = firstHighDest?.let { u -> runCatching { URI(u).host }.getOrNull() }
            ?: discoveredUrlsInitial.firstNotNullOfOrNull { u -> runCatching { URI(if ("://" in u) u else "https://$u").host }.getOrNull()?.takeIf { !it.equals("pay", ignoreCase = true) } }
        val primaryVpa = observation.extractedVpa?.takeIf { it.isNotBlank() } ?: discoveredVpasInitial.firstOrNull()

        val proposedCommAction = resolveProposedCommunicationAction(
            observation = observation,
            assessment = topAssessment,
            modelDecision = if (modelOutputDiscarded) null else finalModelDecision,
            registeredEvidence = registeredEvidence
        )
        var commAuthorization: CentralActionAuthorization? = null
        var commOutcome: CommunicationExecutionOutcome? = null
        if (proposedCommAction != null && registeredEvidence.isNotEmpty()) {
            val centralType = when (proposedCommAction) {
                CommunicationActionType.WARN_USER -> CentralActionType.WARN_USER
                CommunicationActionType.PAUSE_CALL -> CentralActionType.PAUSE_CALL
                CommunicationActionType.RESUME_CALL -> CentralActionType.RESUME_CALL
                CommunicationActionType.END_CALL -> CentralActionType.END_CALL
                CommunicationActionType.SEND_TRUSTED_ALERT -> CentralActionType.SEND_TRUSTED_ALERT
                CommunicationActionType.PLACE_TRUSTED_CONTACT_CALL -> CentralActionType.PLACE_TRUSTED_CONTACT_CALL
            }
            val destOrRecipient = when (proposedCommAction) {
                CommunicationActionType.SEND_TRUSTED_ALERT,
                CommunicationActionType.PLACE_TRUSTED_CONTACT_CALL -> communicationRecipientProvider?.invoke()?.takeIf { it.isNotBlank() } ?: "trusted-contact-unconfigured"
                else -> observation.sessionId
            }
            val effectiveCommRisk = if (registeredEvidence.any {
                    it.observedRisk == Risk.HIGH || it.threatRelevance == ThreatRelevance.DANGEROUS_THREAT_FLOOR
                }
            ) Risk.HIGH else topAssessment.riskBand
            val commReq = CentralActionRequest(
                requestId = "$incidentId-comm",
                incidentId = incidentId,
                sessionId = observation.sessionId,
                actionType = centralType,
                evidenceIds = registeredEvidence.take(4).map { it.evidenceId },
                destinationOrRecipientRef = destOrRecipient,
                riskBand = effectiveCommRisk,
                authorizationContext = observation.authorizationContext,
                expiresAtMs = nowMs + 60_000L,
                idempotencyKey = "$incidentId:${proposedCommAction.name}:${observation.sessionId}"
            )
            val auth = policy.authorize(commReq)
            commAuthorization = auth
            if (auth.authorized && communicationGateway != null) {
                commOutcome = communicationGateway.executeAuthorizedAction(
                    CommunicationExecutionRequest(
                        incidentId = incidentId,
                        sessionId = observation.sessionId,
                        actionType = proposedCommAction,
                        authorizationBinding = auth,
                        evidenceReferences = registeredEvidence.take(4).map { it.evidenceId },
                        expiryMs = nowMs + 60_000L,
                        idempotencyKey = "$incidentId:${proposedCommAction.name}",
                        redactedSummary = injection.sanitizedTextForSummary.take(160),
                        recipientOrRoomRef = destOrRecipient
                    )
                )
            }
        }

        correlationEngine?.let { corr ->
            if (extractedDom != null || primaryVpa != null) {
                corr.ingestEvent(
                    SecuritySignalEvent(
                        timestamp = observation.timestampMs,
                        channel = ThreatChannel.MESSAGE,
                        rawContent = injection.sanitizedTextForSummary,
                        extractedDomain = extractedDom,
                        extractedVpa = primaryVpa,
                        threatIndicators = topAssessment.detectedEvidence,
                        assessment = InferenceResult(
                            threatType = topAssessment.threatCategory,
                            riskScore = if (topAssessment.riskBand == Risk.HIGH) 90 else 15,
                            severity = topAssessment.riskBand.name,
                            detectedTactics = listOf(topAssessment.threatCategory),
                            evidence = topAssessment.detectedEvidence,
                            explanation = topAssessment.explanationForLanguage(observation.language),
                            recommendedActions = listOf(topAssessment.recommendedProtectiveAction.name),
                            analysisSource = modelLabel
                        )
                    )
                )
            }
        }

        // Cross-channel ThreatGraph cluster + SgiMemorySystem incident update
        val graphCluster = threatGraph.linkObservation(
            sourceChannelType = when (observation.inputChannel) {
                CanonicalInputType.QR_PAYLOAD -> ThreatNodeType.QR_PAYLOAD
                CanonicalInputType.CALL_TRANSCRIPT -> ThreatNodeType.CALL_SESSION
                CanonicalInputType.URL -> ThreatNodeType.URL
                else -> ThreatNodeType.MESSAGE
            },
            sourceId = observation.observationId,
            extractedUrl = firstHighDest ?: destinations.firstOrNull(),
            extractedDomain = extractedDom,
            extractedVpa = primaryVpa,
            requestedAction = topAssessment.requestedAction,
            protectiveActionTaken = destRecords.firstOrNull { it.state == DestinationActionState.BLOCK_CONFIRMED }?.state?.name
                ?: commOutcome?.let { "${it.actionType.name}:${it.rtcMediaStatus.name}" },
            timestampMs = observation.timestampMs
        )

        val storedEntities = (listOfNotNull(
            extractedDom,
            primaryVpa,
            nonGenericSource?.let { "sender:$it" },
            observation.participantId?.trim()?.lowercase(Locale.ROOT)?.takeIf { it.isNotBlank() }?.let { "sender:$it" }
        ) + bareDomainsInitial + discoveredVpasInitial + discoveredUrlsInitial.map { DestinationCoverageEvaluator.normalizeExactUrl(it) })
            .map { it.lowercase(Locale.ROOT) }
            .filter { it.isNotBlank() }
            .toSet()
        if ((effectiveTopAssessment.riskBand == Risk.HIGH || effectiveTopAssessment.riskBand == Risk.REVIEW) &&
            observation.authorizationContext.retainIncidentEvidenceAllowed
        ) {
            memorySystem.recordIncident(
                IncidentMemoryEntry(
                    incidentId = incidentId,
                    createdAtMs = nowMs,
                    threatCategory = effectiveTopAssessment.threatCategory,
                    entities = storedEntities,
                    confirmedFindings = effectiveTopAssessment.detectedEvidence,
                    protectiveActionsTaken = destRecords.map { it.state.name } + listOfNotNull(
                        commOutcome?.let { "${it.actionType.name}:${it.failureReason ?: it.rtcMediaStatus.name}" }
                    ),
                    resolutionStatus = if (cyberDraft != null) "DRAFT_PREPARED" else "WARNED",
                    sessionId = observation.sessionId
                )
            )
        }
        memorySystem.clearWorkingMemory(observation.sessionId)

        val dynamicRisk = when {
            effectiveTopAssessment.riskBand == Risk.HIGH && registeredEvidence.size >= 2 -> DynamicIncidentRiskState.CRITICAL_CANDIDATE
            effectiveTopAssessment.riskBand == Risk.HIGH -> DynamicIncidentRiskState.HIGH
            effectiveTopAssessment.riskBand == Risk.REVIEW -> DynamicIncidentRiskState.REVIEW
            effectiveTopAssessment.riskBand == Risk.UNKNOWN -> DynamicIncidentRiskState.UNKNOWN
            else -> DynamicIncidentRiskState.LOW
        }

        val finalGroundingAudit = ReceiptGroundedExplanationBuilder.auditModelExplanation(
            rawModelExplanation = verifiedModelDec?.userExplanation,
            destinationCoverage = finalCoverage,
            toolCalls = callsExecuted,
            toolResults = results,
            destRecords = destRecords,
            commOutcome = commOutcome
        )
        val extraGroundingAudit = auditModelExplanationGrounding(
            rawModelExplanation = if (!modelOutputDiscarded) finalModelDecision?.userExplanation else null,
            destinationCoverage = finalCoverage,
            destRecords = destRecords,
            commOutcome = commOutcome
        )
        val finalExplanation = composeHonestUserExplanation(
            assessment = effectiveTopAssessment,
            baselineFallbackExplanation = baseTopAssessment.explanationForLanguage(observation.language),
            language = observation.language,
            modelDecision = finalModelDecision,
            kbPassages = retrieval.passages,
            toolCalls = callsExecuted,
            toolResults = results,
            destinationCoverage = finalCoverage,
            destRecords = destRecords,
            commOutcome = commOutcome,
            completionStatus = completionStatus,
            injection = injection,
            modelOutputDiscarded = modelOutputDiscarded,
            groundingAudit = finalGroundingAudit,
            extraGroundingAudit = extraGroundingAudit
        )

        val fallbackInvoked = finalModelDecision == null || modelOutputDiscarded || lastInferStatus != InferenceStatus.READY
        val resolvedProvenance = when {
            !fallbackInvoked && anyRealNativeJniExecuted && totalGeneratedTokens > 0 &&
                completionStatus in setOf(LoopCompletionStatus.CLARIFICATION_REQUESTED, LoopCompletionStatus.ABSTAINED) ->
                FinalAssessmentProvenance.MODEL_ABSTAINED_OR_CLARIFICATION
            !fallbackInvoked && anyRealNativeJniExecuted && totalGeneratedTokens > 0 ->
                FinalAssessmentProvenance.NATIVE_MODEL_AND_VERIFIED_EVIDENCE
            !fallbackInvoked && modelClient.capability.originClassification == ModelOriginClassification.REMOTE_REFERENCE &&
                completionStatus in setOf(LoopCompletionStatus.CLARIFICATION_REQUESTED, LoopCompletionStatus.ABSTAINED) ->
                FinalAssessmentProvenance.MODEL_ABSTAINED_OR_CLARIFICATION
            !fallbackInvoked && modelClient.capability.originClassification == ModelOriginClassification.REMOTE_REFERENCE ->
                FinalAssessmentProvenance.HOSTED_REFERENCE_AND_VERIFIED_EVIDENCE
            !fallbackInvoked && modelClient.capability.runtimeBackend.contains("classifier", ignoreCase = true) ->
                FinalAssessmentProvenance.LIGHTWEIGHT_CLASSIFIER_ONLY
            else -> FinalAssessmentProvenance.DETERMINISTIC_SAFETY_FLOOR
        }
        val schemaOutcome = when {
            modelOutputDiscarded -> "REFLECTOR_DISCARDED"
            lastInferStatus == InferenceStatus.MALFORMED_OUTPUT || completionStatus == LoopCompletionStatus.ABORTED_MALFORMED -> "MALFORMED_REJECTED"
            finalModelDecision != null && lastInferStatus == InferenceStatus.READY -> "VALID_SCHEMA"
            else -> "NOT_INVOKED_DETERMINISTIC_ONLY"
        }
        val toolOutcomeSummary = "${callsExecuted.size} executed (${results.count { it.succeeded }} succeeded, ${results.count { !it.succeeded }} failed)"
        val evOutcomeSummary = "verified=${validationDetail.validRecords.size}, rejected=${rejectedIds.size}"
        val fallbackReason = if (fallbackInvoked) {
            discardReason ?: if (inferenceExecutionIds.isEmpty()) "MODEL_UNAVAILABLE_OR_UNPROVISIONED" else "MODEL_DID_NOT_PRODUCE_VALID_VERDICT:${lastInferStatus.name}"
        } else {
            null
        }
        val verificationResult = AgenticVerificationEvaluator.evaluate(
            capability = modelClient.capability,
            inferenceStatus = lastInferStatus,
            completionStatus = completionStatus,
            modelOutputDiscarded = modelOutputDiscarded,
            reflectionPassed = reflectionOutcome.passed,
            callsExecuted = callsExecuted,
            results = results,
            iterationDecisions = iterationDecisions,
            generatedTokenCount = totalGeneratedTokens,
            anyRealNativeJniExecuted = anyRealNativeJniExecuted,
            finalAssessmentProvenance = resolvedProvenance
        )
        val orchestrationTotalMs = (clockMs() - startMs).coerceAtLeast(0L)
        val timing = InvestigationTimingBreakdown(
            queueWaitMs = queueWaitMs,
            orchestrationTotalMs = orchestrationTotalMs,
            modelInferenceMs = cumulativeModelInferenceMs,
            toolExecutionMs = cumulativeToolExecutionMs,
            reflectionRetries = reflectionRetries,
            overallDeadlineMs = config.overallDeadlineMs,
            schedulerExpirationMs = schedulerExpirationMs,
            fastScreeningMs = fastScreeningMs
        )
        val telemetry = PerRequestInferenceTelemetry(
            investigationId = incidentId,
            observationId = observation.observationId,
            inferenceExecutionIds = inferenceExecutionIds.toList(),
            actualBackendUsed = lastBackendUsed,
            modelArtifactId = lastModelArtifactUsed,
            generatedTokenCount = totalGeneratedTokens,
            generationStartedAtMs = firstGenStartedAtMs,
            generationCompletedAtMs = lastGenCompletedAtMs,
            rawStructuredResponseRedacted = com.susagi.agent.contracts.AgentModelResponse.redactStructuredResponse(lastRawModelOutput),
            schemaValidationOutcome = schemaOutcome,
            toolExecutionOutcome = toolOutcomeSummary,
            evidenceValidationOutcome = evOutcomeSummary,
            finalAssessmentProvenance = resolvedProvenance,
            fallbackInvoked = fallbackInvoked,
            fallbackReason = fallbackReason,
            realNativeJniExecuted = anyRealNativeJniExecuted,
            timingBreakdown = timing,
            modelSelectedToolsExecuted = verificationResult.modelSelectedToolsExecuted,
            modelSelectedToolsSucceeded = verificationResult.modelSelectedToolsSucceeded,
            independentlyModelSelectedTools = independentlyModelSelectedList.toList(),
            policyRequiredTools = (listOfNotNull(fastScreenCall.toolId) + policyRequiredList).distinct(),
            retryTriggeredTools = retryTriggeredList.toList(),
            deterministicFastToolsExecuted = verificationResult.deterministicFastToolsExecuted,
            verificationClassification = verificationResult.classification,
            isGenuineModelExecution = verificationResult.isGenuineModelExecution,
            isCompletedAgenticInvestigation = verificationResult.isCompletedAgenticInvestigation,
            verificationFailureReasons = verificationResult.failureReasons,
            modelContextCapacity = modelClient.capability.maxContextTokens,
            effectivePromptTokens = maxEffectivePromptTokens,
            requestedGenerationTokens = if (lastRequestedGenerationTokens > 0) lastRequestedGenerationTokens else modelClient.capability.maxOutputTokens,
            lastStopReason = lastStopReason,
            lastParserFailure = lastParserFailure,
            reflectionFeedbackHistory = (reflectionFeedbackHistory + listOfNotNull(retryFeedback)).distinct(),
            fabricatedInspectionClaimDetected = extraGroundingAudit.fabricatedInspectionClaimDetected ||
                finalGroundingAudit.strippedClaims.any { "URL" in it },
            fabricatedActionCompletionDetected = extraGroundingAudit.fabricatedActionCompletionDetected ||
                finalGroundingAudit.strippedClaims.any { "BLOCK" in it || "CALL" in it || "ALERT" in it }
        )

        AgentExecutionTrace(
            incidentId = incidentId,
            observation = observation,
            completionStatus = completionStatus,
            routingDecision = routingDecision,
            reflectionOutcome = reflectionOutcome,
            dynamicRiskState = dynamicRisk,
            promptInjection = injection,
            toolCallsExecuted = callsExecuted.toList(),
            toolResults = results.toList(),
            registeredEvidence = registeredEvidence.toList(),
            rejectedUnregisteredEvidenceIds = rejectedIds,
            knowledgePassages = retrieval.passages,
            canonicalAssessment = effectiveTopAssessment,
            destinationRecords = destRecords,
            correlatedCluster = graphCluster,
            reportAuthorization = reportAuth,
            cybercrimeReport = cyberDraft,
            recordedIncident = recordedIncident,
            inferenceStatus = lastInferStatus,
            aiModelUsed = if (modelOutputDiscarded) "DETERMINISTIC_FALLBACK (MODEL_OUTPUT_DISCARDED)" else modelLabel,
            clarificationQuestion = finalModelDecision?.clarificationQuestion,
            finalExplanation = finalExplanation,
            memoryHintsInjectedCount = memoryHintsResult.hints.size,
            memoryHintsUsed = memoryHintsResult.hints,
            modelOutputDiscarded = modelOutputDiscarded,
            proposedProtectiveAction = proposedCommAction?.name ?: finalModelDecision?.proposedProtectiveAction,
            rawProposedProtectiveAction = finalModelDecision?.rawProposedProtectiveAction,
            communicationAuthorization = commAuthorization,
            communicationExecutionOutcome = commOutcome,
            iterationDecisions = iterationDecisions.toList(),
            researchModeExperimental = observation.authorizationContext.researchModeExperimental,
            modelInfluencedOutcome = modelInfluenced,
            inferenceTelemetry = telemetry,
            deterministicBaselineAssessment = baseTopAssessment,
            destinationCoverage = finalCoverage,
            explanationGroundingAudit = finalGroundingAudit,
            fastGuardianPreliminary = fastGuardianPreliminary
        ).also { onTraceCompleted?.invoke(it) }
    }

    private fun extractUniqueVpas(observation: SecurityObservation): List<String> {
        val fromUri = Regex("""[?&]pa=([^&\s]+)""", RegexOption.IGNORE_CASE)
            .findAll(observation.rawContent + " " + observation.extractedUrls.joinToString(" "))
            .map { it.groupValues[1] }
            .toList()
        val fromText = vpaRegex.findAll(observation.rawContent).map { it.value }.toList()
        return (listOfNotNull(observation.extractedVpa) + fromUri + fromText)
            .map { it.trim().lowercase(Locale.ROOT) }
            .filter { it.isNotBlank() }
            .distinct()
    }

    private fun resolveProposedCommunicationAction(
        observation: SecurityObservation,
        assessment: CanonicalSecurityAssessment,
        modelDecision: AgentDecision?,
        registeredEvidence: List<RegisteredEvidence>
    ): CommunicationActionType? {
        val modelAction = modelDecision?.proposedProtectiveAction?.uppercase(Locale.ROOT)
        when (modelAction) {
            "PAUSE_CALL" -> return CommunicationActionType.PAUSE_CALL
            "RESUME_CALL" -> return CommunicationActionType.RESUME_CALL
            "END_CALL" -> return CommunicationActionType.END_CALL
            "SEND_TRUSTED_ALERT" -> return CommunicationActionType.SEND_TRUSTED_ALERT
            "PLACE_TRUSTED_CONTACT_CALL" -> return CommunicationActionType.PLACE_TRUSTED_CONTACT_CALL
            "WARN_USER" -> return CommunicationActionType.WARN_USER
        }
        val hasDangerous = assessment.riskBand == Risk.HIGH ||
            registeredEvidence.any { it.threatRelevance == ThreatRelevance.DANGEROUS_THREAT_FLOOR }
        return if (hasDangerous && observation.inputChannel == CanonicalInputType.CALL_TRANSCRIPT) {
            CommunicationActionType.PAUSE_CALL
        } else if (hasDangerous && modelDecision != null) {
            CommunicationActionType.WARN_USER
        } else null
    }

    private fun extractUniqueDestinations(observation: SecurityObservation): List<String> {
        return (observation.extractedUrls +
            urlRegex.findAll(observation.rawContent).map { it.value }.toList()
        ).map { it.trim().trimEnd('.', ',', ';') }.filter { it.isNotBlank() }.distinct()
    }

    private data class LegacyExplanationGroundingAudit(
        val fabricatedInspectionClaimDetected: Boolean,
        val fabricatedActionCompletionDetected: Boolean,
        val notes: List<String>
    )

    private fun auditModelExplanationGrounding(
        rawModelExplanation: String?,
        destinationCoverage: List<DestinationCoverageEntry>,
        destRecords: List<DestinationActionRecord>,
        commOutcome: CommunicationExecutionOutcome?
    ): LegacyExplanationGroundingAudit {
        if (rawModelExplanation.isNullOrBlank()) {
            return LegacyExplanationGroundingAudit(false, false, emptyList())
        }
        val lower = rawModelExplanation.lowercase(Locale.ROOT)
        val notes = mutableListOf<String>()

        val claimsMultiOrAllInspected = listOf(
            "checked both", "checked all", "both links", "all links", "all urls",
            "inspected both", "inspected all", "verified both", "links checked", "urls checked"
        ).any { it in lower }
        val uninspectedOrFailed = destinationCoverage.filter {
            it.status != DestinationCoverageStatus.INSPECTED_URL
        }
        val fabricatedInspection = claimsMultiOrAllInspected && uninspectedOrFailed.isNotEmpty()
        if (fabricatedInspection) {
            notes.add(
                "Uninspected/failed destination(s): " +
                    uninspectedOrFailed.joinToString { "${it.rawUrl} (${it.status.name})" }
            )
        }

        val claimsBlockCompleted = listOf(
            "navigation blocked", "blocked navigation", "link blocked", "links blocked",
            "blocked the link", "blocked both", "successfully blocked", "access blocked"
        ).any { it in lower }
        val allBlocksConfirmed = if (destinationCoverage.size > 1 || destRecords.size > 1) {
            val expectedCount = maxOf(destinationCoverage.size, destRecords.size)
            destRecords.size >= expectedCount && destRecords.all { it.state == DestinationActionState.BLOCK_CONFIRMED }
        } else {
            destRecords.any { it.state == DestinationActionState.BLOCK_CONFIRMED }
        }

        val claimsCallPaused = "call paused" in lower
        val callPausedConfirmed = commOutcome?.actionType == com.susagi.policy.CommunicationActionType.PAUSE_CALL &&
            commOutcome.rtcMediaStatus == com.susagi.policy.RtcMediaExecutionStatus.CONFIRMED_PAUSED

        val claimsCallEnded = listOf("call ended", "call terminated", "call disconnected").any { it in lower }
        val callEndedConfirmed = commOutcome?.actionType == com.susagi.policy.CommunicationActionType.END_CALL &&
            commOutcome.rtcMediaStatus == com.susagi.policy.RtcMediaExecutionStatus.CONFIRMED_TERMINATED

        val claimsAlertSent = listOf("sms sent", "alert sent", "trusted contact notified").any { it in lower }
        val alertSentConfirmed = commOutcome?.actionType == com.susagi.policy.CommunicationActionType.SEND_TRUSTED_ALERT &&
            commOutcome.smsDeliveryState in setOf(
                com.susagi.policy.AlertDeliveryLifecycleState.SENT,
                com.susagi.policy.AlertDeliveryLifecycleState.DELIVERED
            )

        val fabricatedAction = (claimsBlockCompleted && !allBlocksConfirmed) ||
            (claimsCallPaused && !callPausedConfirmed) ||
            (claimsCallEnded && !callEndedConfirmed) ||
            (claimsAlertSent && !alertSentConfirmed)
        if (fabricatedAction) {
            val receipt = if (destRecords.isNotEmpty()) {
                destRecords.joinToString("; ") { "${it.canonicalDestination}:${it.state.name}" }
            } else {
                commOutcome?.let {
                    "${it.actionType.name}:rtc=${it.rtcMediaStatus.name},sms=${it.smsDeliveryState.name}"
                } ?: "NO_ACTION_EXECUTED"
            }
            notes.add("Trusted action receipt is $receipt (not executed/confirmed as claimed).")
        }
        return LegacyExplanationGroundingAudit(
            fabricatedInspectionClaimDetected = fabricatedInspection,
            fabricatedActionCompletionDetected = fabricatedAction,
            notes = notes
        )
    }

    private fun composeHonestUserExplanation(
        assessment: CanonicalSecurityAssessment,
        baselineFallbackExplanation: String,
        language: String,
        modelDecision: AgentDecision?,
        kbPassages: List<KnowledgePassage>,
        toolCalls: List<ToolCall>,
        toolResults: List<ToolResult>,
        destinationCoverage: List<DestinationCoverageEntry>,
        destRecords: List<DestinationActionRecord>,
        commOutcome: CommunicationExecutionOutcome?,
        completionStatus: LoopCompletionStatus,
        injection: PromptInjectionInspection,
        modelOutputDiscarded: Boolean = false,
        groundingAudit: ExplanationGroundingAudit = ReceiptGroundedExplanationBuilder.auditModelExplanation(
            rawModelExplanation = if (!modelOutputDiscarded) modelDecision?.userExplanation else null,
            destinationCoverage = destinationCoverage,
            toolCalls = toolCalls,
            toolResults = toolResults,
            destRecords = destRecords,
            commOutcome = commOutcome
        ),
        extraGroundingAudit: LegacyExplanationGroundingAudit = LegacyExplanationGroundingAudit(false, false, emptyList())
    ): String {
        val modelClaimFabricated = !groundingAudit.verified ||
            extraGroundingAudit.fabricatedInspectionClaimDetected ||
            extraGroundingAudit.fabricatedActionCompletionDetected
        val modelNote = if (!modelOutputDiscarded && !modelClaimFabricated) {
            modelDecision?.userExplanation?.takeIf { it.isNotBlank() }
        } else {
            null
        }
        val base = if (modelClaimFabricated) {
            baselineFallbackExplanation
        } else {
            assessment.explanationForLanguage(language)
        }
        val modelContextNote = if (modelNote != null && modelNote != base) {
            "\nModel Context (does not confirm actions): $modelNote"
        } else ""

        val kbCitation = kbPassages.firstOrNull()?.let { "\nVerified Reference (${it.organization}): ${it.content}" }.orEmpty()
        val injNote = if (injection.detectedInjectionAttempt) "\nEmbedded instructions inside untrusted content were ignored." else ""
        val discardNote = if (modelOutputDiscarded) "\nUnverified model output failed verification and was discarded; deterministic safety assessment applied." else ""
        val stripNote = if (!modelOutputDiscarded && modelClaimFabricated) {
            val allReasons = (groundingAudit.strippedClaims + extraGroundingAudit.notes).distinct()
            "\nTrusted Receipt Audit: Unverified model completion claim(s) removed (${allReasons.joinToString()}); status derived solely from verified execution receipts."
        } else {
            ""
        }
        val covNote = if (destinationCoverage.isNotEmpty()) {
            "\nDestination Inspection Receipts: " + destinationCoverage.joinToString("; ") { "${it.rawUrl} -> ${it.status.name}" }
        } else ""
        val completedToolsText = if (toolCalls.isEmpty()) {
            "none"
        } else {
            toolCalls.zip(toolResults).joinToString("; ") { (c, r) -> "${c.toolId}:${r.status.name}" }
        }
        val covSummary = if (destinationCoverage.isEmpty()) {
            ""
        } else {
            val inspectedUrls = destinationCoverage.filter { it.status == DestinationCoverageStatus.INSPECTED_URL }.map { it.rawUrl }
            val pendingUrls = destinationCoverage.filter { it.status != DestinationCoverageStatus.INSPECTED_URL }.map { "${it.rawUrl}(${it.status.name})" }
            buildString {
                if (inspectedUrls.isNotEmpty()) append("; Inspected URL(s): ${inspectedUrls.joinToString()}")
                if (pendingUrls.isNotEmpty()) append("; Unverified/Uninspected URL(s): ${pendingUrls.joinToString()}")
            }
        }
        val toolReceiptNote = "\n[Completed Tool Receipts]: $completedToolsText$covSummary"
        val recAction = modelDecision?.proposedProtectiveAction?.takeIf { it.isNotBlank() } ?: assessment.recommendedProtectiveAction.name
        val recNote = "\n[Recommended Protective Actions]: $recAction"
        val navLines = destRecords.map { rec -> "[${rec.canonicalDestination}] -> ${rec.state.name}" }
        val commLine = commOutcome?.let { "${it.actionType.name}:rtc=${it.rtcMediaStatus.name}:sms=${it.smsDeliveryState.name}:call=${it.outboundCallStatus.name}" }
        val execReceiptItems = (navLines + listOfNotNull(commLine))
        val execReceiptNote = if (execReceiptItems.isNotEmpty()) {
            "\n[Executed Protective Action Receipts]:\n${execReceiptItems.joinToString("\n")}"
        } else {
            "\n[Executed Protective Action Receipts]: NONE"
        }
        val actionReceiptNote = "\nAction Receipts: " + if (execReceiptItems.isNotEmpty()) {
            execReceiptItems.joinToString("; ")
        } else {
            "NONE_EXECUTED"
        }
        val statusNote = if (completionStatus != LoopCompletionStatus.COMPLETED) "\nInvestigation Status: ${completionStatus.name}" else ""
        return (base + modelContextNote + kbCitation + injNote + discardNote + stripNote + covNote + toolReceiptNote + recNote + execReceiptNote + actionReceiptNote + statusNote).trim()
    }
}
