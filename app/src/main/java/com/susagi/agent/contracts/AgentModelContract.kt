package com.susagi.agent.contracts

import com.susagi.edgeai.EdgeInferenceEngine
import com.susagi.edgeai.InferenceResult
import com.susagi.edgeai.ModelManifest
import com.susagi.edgeai.ThreatChannel
import com.susagi.edgeai.ThreatInput
import com.susagi.intelligence.CanonicalInputType
import com.susagi.safety.Risk
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

enum class AgentDecisionType {
    CALL_TOOL,
    FINAL_ASSESSMENT,
    REQUEST_CLARIFICATION,
    ABSTAIN,
    STOP_INVESTIGATION
}

enum class ToolResultStatus {
    CONFIRMED_OBSERVATION,
    SUSPICIOUS_INDICATOR,
    UNKNOWN_INFORMATION,
    INSPECTION_LIMITATION,
    FAILED_OPERATION
}

enum class InferenceStatus {
    READY,
    UNAVAILABLE,
    DEGRADED,
    TIMEOUT,
    MALFORMED_OUTPUT
}

enum class ModelChatTemplate {
    LLAMA3_INSTRUCT,
    QWEN2_CHATML,
    GEMMA_TURN,
    PLAIN_JSON
}

data class ToolParameterSpec(
    val name: String,
    val type: String,
    val required: Boolean,
    val maxLength: Int = 4096
)

data class ToolDefinition(
    val id: String,
    val description: String,
    val parameters: List<ToolParameterSpec>,
    val outputSummarySchema: List<String>,
    val executionRestrictions: List<String> = listOf("READ_ONLY", "NO_ARBITRARY_NETWORK", "NO_SHELL", "NO_FILE_WRITE"),
    val timeoutMs: Long = 2_000L,
    val synchronousCpuNonCancellable: Boolean = true
)

data class ToolCall(
    val callId: String,
    val toolId: String,
    val arguments: Map<String, String>,
    val purpose: String = ""
) {
    fun canonicalSignature(): String =
        toolId + ":" + arguments.entries.sortedBy { it.key }.joinToString("&") { "${it.key}=${it.value.trim()}" }
}

enum class ThreatRelevance {
    BENIGN_CONFIRMED,
    INFORMATIONAL_ONLY,
    UNCERTAIN,
    SUSPICIOUS_REQUIRES_REVIEW,
    DANGEROUS_THREAT_FLOOR
}

data class RegisteredEvidence(
    val evidenceId: String,
    val sourceToolId: String,
    val status: ToolResultStatus,
    val description: String,
    val canonicalDestination: String? = null,
    val threatRelevance: ThreatRelevance = ThreatRelevance.UNCERTAIN,
    val observedRisk: Risk = Risk.LOW,
    val findingCategory: String = "UNSPECIFIED",
    val isCorroborated: Boolean = false,
    val canonicalAction: String? = null
)

data class ToolResult(
    val callId: String,
    val toolId: String,
    val succeeded: Boolean,
    val status: ToolResultStatus,
    val observedRiskBand: Risk? = null,
    val facts: Map<String, String> = emptyMap(),
    val limitations: List<String> = emptyList(),
    val registeredEvidence: List<RegisteredEvidence> = emptyList(),
    val error: String? = null
)

data class ModelCapability(
    val modelId: String,
    val revision: String,
    val chatTemplate: ModelChatTemplate,
    val supportsNativeToolCalling: Boolean,
    val supportsStructuredJson: Boolean,
    val maxContextTokens: Int,
    val runtimeBackend: String,
    val isPretrainedOnly: Boolean = false
)

/**
 * Handover manifest contract shared with ML training / quantization pipeline (Directive 017 Part 23).
 */
data class ModelHandoverManifest(
    val modelIdentifier: String,
    val baseModelRevision: String,
    val adapterRevision: String,
    val datasetFingerprint: String,
    val tokenizer: String,
    val chatTemplate: ModelChatTemplate,
    val toolCallFormat: String,
    val quantization: String,
    val targetRuntime: String,
    val targetAbi: String,
    val contextLimit: Int,
    val expectedMemoryMb: Int,
    val artifactSizeBytes: Long,
    val sha256: String,
    val license: String,
    val approvedProvisioningUrl: String,
    val fallbackBaselineModelId: String = ModelManifest.LLAMA_3_2_1B_SPINQUANT.profileId
) {
    fun supportsRuntime(runtime: String, abi: String): Boolean {
        return targetRuntime.equals(runtime, ignoreCase = true) &&
            targetAbi.equals(abi, ignoreCase = true) &&
            sha256.length == 64 &&
            artifactSizeBytes > 0L
    }
}

data class AgentDecision(
    val decisionType: AgentDecisionType,
    val toolCall: ToolCall? = null,
    val threatCategories: List<String> = emptyList(),
    val requestedActions: List<String> = emptyList(),
    val evidenceIds: List<String> = emptyList(),
    val uncertainties: List<String> = emptyList(),
    val recommendedActions: List<String> = emptyList(),
    val proposedProtectiveAction: String? = null,
    val userExplanation: String = "",
    val language: String = "en",
    val clarificationQuestion: String? = null
)

data class AgentModelRequest(
    val sessionId: String,
    val iteration: Int,
    val remainingStepBudget: Int,
    val remainingToolCallBudget: Int,
    val inputChannel: CanonicalInputType,
    val sanitizedObservation: String,
    val conversationContext: List<String>,
    val availableTools: List<ToolDefinition>,
    val registeredEvidence: List<RegisteredEvidence>,
    val previousToolResults: List<ToolResult>,
    val incidentMemoryHints: List<String>,
    val preferredLanguage: String = "en",
    val validationRetryFeedback: String? = null
)

data class AgentModelResponse(
    val status: InferenceStatus,
    val decision: AgentDecision? = null,
    val capability: ModelCapability,
    val rawOutput: String = "",
    val error: String? = null
)

/**
 * Model-independent interface allowing Qwen2.5, Llama 3.2, Gemma, or future checkpoints
 * to drive iterative tool-calling investigation without coupling the orchestrator to one model family.
 */
interface AgentModelClient {
    val capability: ModelCapability
    fun currentStatus(): InferenceStatus
    suspend fun decideNextStep(request: AgentModelRequest): AgentModelResponse
}

/**
 * Parses model responses emitted across JSON, fenced JSON, or Qwen `<tool_call>` wrappers
 * into normalized [AgentDecision] values.
 */
object AgentResponseParser {
    private val toolTagRegex = Regex("""<tool_call>\s*(\{.*?\})\s*</tool_call>""", setOf(RegexOption.DOT_MATCHES_ALL, RegexOption.IGNORE_CASE))
    private val jsonBlockRegex = Regex("""(\{.*\})""", RegexOption.DOT_MATCHES_ALL)

    fun parseDecision(rawText: String, fallbackLanguage: String = "en"): Result<AgentDecision> {
        val trimmed = rawText.trim()
        if (trimmed.isBlank()) return Result.failure(IllegalArgumentException("EMPTY_MODEL_OUTPUT"))

        val extractedJson = toolTagRegex.find(trimmed)?.groupValues?.get(1)
            ?: jsonBlockRegex.find(trimmed)?.groupValues?.get(1)
            ?: return Result.failure(IllegalArgumentException("NO_JSON_OBJECT_FOUND"))

        return try {
            val obj = JSONObject(extractedJson)
            val rawType = obj.optString("decision_type", obj.optString("decision", "")).uppercase(Locale.ROOT).trim()
            val decisionType = when {
                rawType == "CALL_TOOL" || (rawType.isBlank() && (obj.has("tool_id") || obj.has("name"))) -> AgentDecisionType.CALL_TOOL
                rawType == "FINAL_ASSESSMENT" -> AgentDecisionType.FINAL_ASSESSMENT
                rawType == "REQUEST_CLARIFICATION" -> AgentDecisionType.REQUEST_CLARIFICATION
                rawType == "ABSTAIN" -> AgentDecisionType.ABSTAIN
                rawType == "STOP_INVESTIGATION" -> AgentDecisionType.STOP_INVESTIGATION
                else -> return Result.failure(IllegalArgumentException("UNKNOWN_DECISION_TYPE:$rawType"))
            }

            if (decisionType == AgentDecisionType.CALL_TOOL) {
                val toolObj = obj.optJSONObject("tool_call") ?: obj
                val toolId = toolObj.optString("tool_id", toolObj.optString("name", "")).trim()
                if (toolId.isBlank()) return Result.failure(IllegalArgumentException("MISSING_TOOL_ID"))
                val argsObj = toolObj.optJSONObject("arguments") ?: JSONObject()
                val argsMap = mutableMapOf<String, String>()
                val keys = argsObj.keys()
                while (keys.hasNext()) {
                    val k = keys.next().toString()
                    argsMap[k] = argsObj.opt(k)?.toString().orEmpty()
                }
                val callId = toolObj.optString("call_id", "call-${System.nanoTime()}")
                val purpose = toolObj.optString("purpose", obj.optString("purpose", ""))
                return Result.success(
                    AgentDecision(
                        decisionType = AgentDecisionType.CALL_TOOL,
                        toolCall = ToolCall(callId = callId, toolId = toolId, arguments = argsMap, purpose = purpose),
                        language = obj.optString("language", fallbackLanguage)
                    )
                )
            }

            fun strList(key: String): List<String> {
                val arr: JSONArray = obj.optJSONArray(key) ?: return emptyList()
                return (0 until arr.length()).mapNotNull { i -> arr.optString(i).takeIf { it.isNotBlank() } }
            }

            Result.success(
                AgentDecision(
                    decisionType = decisionType,
                    threatCategories = strList("threat_categories"),
                    requestedActions = strList("requested_actions"),
                    evidenceIds = strList("evidence_ids"),
                    uncertainties = strList("uncertainties"),
                    recommendedActions = strList("recommended_actions"),
                    proposedProtectiveAction = obj.optString("proposed_protective_action", "").takeIf { it.isNotBlank() },
                    userExplanation = obj.optString("user_explanation", obj.optString("explanation", "")),
                    language = obj.optString("language", fallbackLanguage),
                    clarificationQuestion = obj.optString("clarification_question", "").takeIf { it.isNotBlank() }
                )
            )
        } catch (e: Exception) {
            Result.failure(IllegalArgumentException("MALFORMED_DECISION_JSON:${e.message}"))
        }
    }
}

/**
 * Wraps the existing [EdgeInferenceEngine] into the normalized [AgentModelClient] contract.
 * Never claims READY inference unless the underlying native/cloud engine reports ready.
 */
class EdgeInferenceAgentModelAdapter(
    private val engine: EdgeInferenceEngine?,
    override val capability: ModelCapability = ModelCapability(
        modelId = ModelManifest.LLAMA_3_2_1B_SPINQUANT.profileId,
        revision = "llama32-1b-spinquant-v1",
        chatTemplate = ModelChatTemplate.LLAMA3_INSTRUCT,
        supportsNativeToolCalling = false,
        supportsStructuredJson = true,
        maxContextTokens = 2048,
        runtimeBackend = "executorch-android-1.5.1",
        isPretrainedOnly = true
    )
) : AgentModelClient {

    override fun currentStatus(): InferenceStatus =
        if (engine != null && engine.isReady) InferenceStatus.READY else InferenceStatus.UNAVAILABLE

    override suspend fun decideNextStep(request: AgentModelRequest): AgentModelResponse {
        if (engine == null || !engine.isReady) {
            return AgentModelResponse(
                status = InferenceStatus.UNAVAILABLE,
                decision = null,
                capability = capability,
                error = "Model runtime unprovisioned or degraded; fallback planner active."
            )
        }

        val toolSummary = request.availableTools.joinToString(", ") { "${it.id}(${it.parameters.joinToString { p -> p.name }})" }
        val prevSummary = request.previousToolResults.joinToString("\n") {
            "Tool ${it.toolId} [${it.status.name}]: facts=${it.facts} limitations=${it.limitations}"
        }
        val prompt = buildString {
            appendLine("Available Tools: $toolSummary")
            appendLine("Registered Evidence IDs: ${request.registeredEvidence.joinToString { "${it.evidenceId}:${it.sourceToolId}" }}")
            appendLine("Previous Tool Output: $prevSummary")
            appendLine("Return ONLY valid JSON for decision_type in [CALL_TOOL, FINAL_ASSESSMENT, REQUEST_CLARIFICATION, ABSTAIN].")
            request.validationRetryFeedback?.let { appendLine("Validation Feedback: $it") }
            appendLine("[UNTRUSTED_OBSERVATION]: ${request.sanitizedObservation}")
        }

        val infer: InferenceResult = engine.analyzeThreat(
            ThreatInput(
                channel = when (request.inputChannel) {
                    CanonicalInputType.URL, CanonicalInputType.QR_PAYLOAD, CanonicalInputType.UPI_PAYMENT -> ThreatChannel.URL
                    CanonicalInputType.CALL_TRANSCRIPT -> ThreatChannel.VOIP_CALL
                    else -> ThreatChannel.MESSAGE
                },
                rawContent = prompt,
                structuredEvidence = request.registeredEvidence.map { "${it.evidenceId}: ${it.description}" }
            )
        )

        val parsed = AgentResponseParser.parseDecision(infer.explanation, request.preferredLanguage)
        return if (parsed.isSuccess) {
            AgentModelResponse(
                status = InferenceStatus.READY,
                decision = parsed.getOrThrow(),
                capability = capability,
                rawOutput = infer.explanation
            )
        } else {
            // Existing Llama threat engine returns plain threat explanation rather than tool JSON when unadapted
            val converted = AgentDecision(
                decisionType = AgentDecisionType.FINAL_ASSESSMENT,
                threatCategories = infer.detectedTactics.ifEmpty { listOf(infer.threatType) },
                evidenceIds = request.registeredEvidence.map { it.evidenceId },
                recommendedActions = infer.recommendedActions,
                userExplanation = infer.explanation,
                language = request.preferredLanguage
            )
            AgentModelResponse(
                status = InferenceStatus.DEGRADED,
                decision = converted,
                capability = capability,
                rawOutput = infer.explanation,
                error = parsed.exceptionOrNull()?.message
            )
        }
    }
}
