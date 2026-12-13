package com.susagi.ui.assistant

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.AutoAwesome
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.Extension
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.Payment
import androidx.compose.material.icons.filled.Psychology
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.TextButton
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.guardian.app.KeywordScorer
import com.guardian.app.ui.theme.GxBase
import com.guardian.app.ui.theme.GxBorder
import com.guardian.app.ui.theme.GxDanger
import com.guardian.app.ui.theme.GxDangerSoft
import com.guardian.app.ui.theme.GxPrimary
import com.guardian.app.ui.theme.GxPrimarySoft
import com.guardian.app.ui.theme.GxSafe
import com.guardian.app.ui.theme.GxSafeSoft
import com.guardian.app.ui.theme.GxShapeLg
import com.guardian.app.ui.theme.GxShapeMd
import com.guardian.app.ui.theme.GxShapePill
import com.guardian.app.ui.theme.GxShapeSm
import com.guardian.app.ui.theme.GxSurface
import com.guardian.app.ui.theme.GxSurfaceAlt
import com.guardian.app.ui.theme.GxTextHi
import com.guardian.app.ui.theme.GxTextLo
import com.guardian.app.ui.theme.GxTextMid
import com.guardian.app.ui.theme.GxWarning
import com.guardian.app.ui.theme.GxWarningSoft
import com.susagi.edgeai.ConversationManager
import com.susagi.edgeai.ExecuTorchLlamaEngine
import com.susagi.edgeai.ModelManager
import com.susagi.intelligence.EducationalContentDetector
import com.susagi.safety.Risk
import com.susagi.safety.SafetyBarrier
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID

enum class ToolMode {
    CHAT,
    ANALYZE_MESSAGE,
    INSPECT_URL,
    INSPECT_UPI,
    INSPECT_QR,
    REVIEW_HISTORY
}

fun shouldRouteAssistantQueryToSecurityInvestigation(rawText: String): Boolean {
    val trimmed = rawText.trim()
    if (trimmed.isBlank()) return false
    val lowerTrimmed = trimmed.lowercase(Locale.ROOT)
    val hasUrlOrDomain = Regex("""(?:https?://|hxxps?://|upi://|\bwww\.|\b[a-z0-9-]+\.(?:com|in|org|net|top|xyz|info|apk|click|link)\b)""", RegexOption.IGNORE_CASE).containsMatchIn(trimmed)
    val hasUpiVpa = Regex("""\b[A-Za-z0-9._-]{2,}@[A-Za-z0-9.-]+\b""").containsMatchIn(trimmed)
    val securityCue = listOf(
        "otp", "kyc", "digital arrest", "cbi", "police", "blocked", "suspended",
        "urgent", "apk", "check this message", "is this safe", "is this message safe",
        "scam", "verify", "pay through this link", "payment request", "should i trust"
    ).any { it in lowerTrimmed }
    return hasUrlOrDomain || hasUpiVpa || securityCue
}

data class AgentObservabilitySnapshot(
    val observationPreview: String,
    val investigationStatus: String,
    val capabilityTierSummary: String,
    val decisionChainSummary: String,
    val toolsExecuted: List<String>,
    val evidenceItems: List<String>,
    val uncertaintySummary: String,
    val proposedAction: String,
    val authorizationStatus: String,
    val executionOutcome: String,
    val modelIdentityAndAvailability: String,
    val timelineSteps: List<String> = emptyList(),
    val recalledIncidents: List<String> = emptyList(),
    val deterministicBaselineSummary: String = "",
    val rulesVsAgentComparison: String = "",
    val firstRiskyUrl: String? = null
)

private fun buildAgentSnapshotFromTrace(
    trace: com.susagi.agent.orchestration.AgentExecutionTrace,
    runtimeSnapshot: com.susagi.agent.orchestration.SgiRuntimeUiStatus
): AgentObservabilitySnapshot {
    val destRec = trace.destinationRecords.firstOrNull()
    val authStatus = destRec?.authorization?.takeIf { !it.authorized }?.reason
        ?: trace.communicationAuthorization?.reason
        ?: destRec?.authorization?.reason
        ?: "NO_ACTION_PROPOSED"
    val execOutcome = trace.communicationExecutionOutcome?.let {
        "${it.actionType.name}: rtc=${it.rtcMediaStatus.name} sms=${it.smsDeliveryState.name} attached=${it.executorAttached} ${it.failureReason.orEmpty()}".trim()
    } ?: destRec?.let { "${it.state.name} (${it.details})" }
        ?: "NO_EXTERNAL_ACTION_EXECUTED"
    val proposedAct = trace.proposedProtectiveAction
        ?: destRec?.authorization?.boundActionType?.name
        ?: trace.canonicalAssessment.recommendedProtectiveAction.name
    val decisionChain = if (trace.iterationDecisions.isNotEmpty()) {
        trace.iterationDecisions.joinToString(" -> ") { d ->
            "${d.iteration}:${d.toolId ?: d.decisionType.name}"
        }
    } else {
        "DETERMINISTIC_FAST_SCREEN"
    }
    val timelineSteps = buildList {
        trace.toolCallsExecuted.firstOrNull()?.let { firstTool ->
            val firstRes = trace.toolResults.firstOrNull()
            add("[FAST] L1 Fast Screen (${firstTool.callId}): ${firstTool.toolId} -> ${firstRes?.observedRiskBand?.name ?: "N/A"}")
        }
        trace.iterationDecisions.forEach { d ->
            val argsStr = if (d.arguments.isNotEmpty()) {
                "(" + d.arguments.entries.joinToString { "${it.key}=${it.value.take(36)}" } + ")"
            } else ""
            val actionPart = d.toolId?.let { "[MODEL] $it$argsStr -> ${d.toolStatus ?: "OK"}" }
                ?: d.proposedAction
                ?: d.note?.take(60)
                ?: d.decisionType.name
            add("Step ${d.iteration} [${d.decisionType.name}]: $actionPart (${d.generatedTokenCount} tok, ${d.latencyMs}ms)")
        }
    }
    val tierBadge = buildString {
        append(runtimeSnapshot.capabilityTierLabel.name)
        trace.inferenceTelemetry?.let { tel ->
            append(" | ").append(tel.verificationClassification.name)
        }
        if (trace.researchModeExperimental) append(" [RESEARCH_MODE_AUTO_ACTIONS_DISABLED]")
        append(" | ").append(runtimeSnapshot.commsServicesStatus)
    }
    val base = trace.deterministicBaselineAssessment
    val baselineSummary = if (base != null) {
        "${base.riskBand.name} (${base.threatCategory})"
    } else {
        "UNAVAILABLE"
    }
    val tel = trace.inferenceTelemetry
    val comparison = if (base != null) {
        val shifted = base.riskBand != trace.canonicalAssessment.riskBand || trace.modelInfluencedOutcome
        "Rules-Only=$baselineSummary vs Agent=${trace.canonicalAssessment.riskBand.name} (${trace.canonicalAssessment.threatCategory}) | Class=${tel?.verificationClassification?.name ?: "DETERMINISTIC"} | ModelInfluenced=${trace.modelInfluencedOutcome} (ShiftedOrEnriched=$shifted, Tokens=${tel?.generatedTokenCount ?: 0})"
    } else {
        "Agent=${trace.canonicalAssessment.riskBand.name} (${trace.canonicalAssessment.threatCategory}) | Class=${tel?.verificationClassification?.name ?: "DETERMINISTIC"} | Tokens=${tel?.generatedTokenCount ?: 0}"
    }
    val uncertainty = trace.canonicalAssessment.uncertainty.takeIf { it.isNotBlank() }
        ?: trace.canonicalAssessment.inspectionLimitations.firstOrNull()
        ?: if (trace.completionStatus != com.susagi.agent.orchestration.LoopCompletionStatus.COMPLETED) {
            "Investigation status=${trace.completionStatus.name}; verify independently."
        } else {
            "Offline evidence inspection only."
        }
    val riskyUrl = trace.destinationRecords
        .firstOrNull { it.assessment.riskBand != com.susagi.safety.Risk.LOW }
        ?.canonicalDestination
    val toolDisplayList = trace.toolCallsExecuted.zip(trace.toolResults).map { (c, r) ->
        val originTag = if (c.callId == "fast-0" || c.callId.startsWith("fallback-")) "[FAST]" else "[MODEL]"
        "$originTag ${c.toolId}(${c.arguments.entries.joinToString { "${it.key}=${it.value.take(36)}" }}) -> ${r.status.name} [${r.observedRiskBand?.name ?: "N/A"}]"
    } + trace.destinationCoverage.map { cov ->
        "[COVERAGE] ${cov.rawUrl} -> ${cov.status.name}"
    }
    val modelAvailabilityDetail = buildString {
        append("${trace.aiModelUsed} | ${trace.inferenceStatus.name}")
        if (tel != null) {
            append(" | ${tel.verificationClassification.name}")
            append(" | ${tel.actualBackendUsed}")
            append(" (queue=${tel.timingBreakdown.queueWaitMs}ms, model=${tel.timingBreakdown.modelInferenceMs}ms, tools=${tel.timingBreakdown.toolExecutionMs}ms)")
        } else {
            append(" | runtime")
        }
    }
    return AgentObservabilitySnapshot(
        observationPreview = trace.observation.rawContent.take(120),
        investigationStatus = trace.completionStatus.name,
        capabilityTierSummary = tierBadge,
        decisionChainSummary = decisionChain,
        toolsExecuted = toolDisplayList,
        evidenceItems = trace.registeredEvidence.take(5).map { "${it.evidenceId}: ${it.description}" },
        uncertaintySummary = uncertainty,
        proposedAction = proposedAct,
        authorizationStatus = authStatus,
        executionOutcome = execOutcome,
        modelIdentityAndAvailability = modelAvailabilityDetail,
        timelineSteps = timelineSteps,
        recalledIncidents = trace.memoryHintsUsed,
        deterministicBaselineSummary = baselineSummary,
        rulesVsAgentComparison = comparison,
        firstRiskyUrl = riskyUrl
    )
}

data class AssistantMessage(
    val id: String = UUID.randomUUID().toString(),
    val isUser: Boolean,
    val text: String,
    val timestamp: Long = System.currentTimeMillis(),
    val isToolResult: Boolean = false,
    val toolName: String? = null,
    val evidence: List<String> = emptyList(),
    val threatCategory: String? = null,
    val riskBand: String? = null, // "LOW", "REVIEW", "HIGH", "UNKNOWN"
    val suggestedActions: List<String> = emptyList(),
    val isStreaming: Boolean = false,
    val isMissingModelNotice: Boolean = false,
    val agentTrace: AgentObservabilitySnapshot? = null
)

/**
 * SuSagi AI Assistant Screen
 *
 * Implements GRAVITY DIRECTIVE 46A:
 * - General-purpose conversational AI assistant is the DEFAULT experience.
 * - Answers arbitrary, open-ended questions across many subjects (programming, math, science, finance, writing).
 * - NOT a greeting bot, NOT an FAQ bot, NOT a scam classifier wrapped in chat UI.
 * - Architecture: User message -> Conversation Manager -> Local LLM -> Generated Answer -> Chat UI.
 * - Honest Model Reporting: If model is not provisioned, displays the exact truthful notice:
 *   "Local AI conversation requires a compatible language model. Security Guidance remains available without a download."
 * - Explicit Security Tools: User-initiated tools for Message Analysis, URL Inspection, UPI Verification, and Threat Explanation.
 * - Security detection is independent: General conversation NEVER automatically produces "No scam detected".
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SuSagiAssistantScreen(
    onBack: () -> Unit,
    onOpenModelManager: () -> Unit
) {
    val ctx = LocalContext.current
    val focusManager = LocalFocusManager.current
    val keyboardController = LocalSoftwareKeyboardController.current
    val coroutineScope = rememberCoroutineScope()
    val listState = rememberLazyListState()

    val modelManager = remember { com.susagi.agent.orchestration.SgiGuardianRuntime.getModelManager(ctx) }
    val llamaEngine = remember { com.susagi.agent.orchestration.SgiGuardianRuntime.getLlamaEngine(ctx) }
    val incidentStore = remember { com.susagi.history.IncidentHistoryStore.getInstance(ctx) }
    val agentOrchestrator = remember {
        com.susagi.agent.orchestration.SgiGuardianRuntime.getOrchestrator(ctx)
    }
    val capabilityController = remember { com.susagi.intelligence.IntelligenceCapabilityController.getInstance(ctx) }
    val capState by capabilityController.state.collectAsState()
    val isIntelligenceActive = capState.isLlamaVerified
    var isLlmReady by remember { mutableStateOf(llamaEngine.isReady) }
    val conversationManager = remember { ConversationManager() }

    val messages = remember {
        mutableStateListOf(
            AssistantMessage(
                isUser = false,
                text = "Hello! I am SuSagi AI, your on-device cybersecurity advisor and threat analyst. " +
                        "Ask me anything about scam detection, suspicious messages, phishing links, payment fraud, or digital safety.",
                suggestedActions = listOf(
                    "🚨 Digital Arrest Scams",
                    "💳 UPI Reverse-Debit Traps",
                    "🔗 Identify Phishing Links",
                    "🛡️ Analyze Message",
                    "🔗 Inspect URL",
                    "💳 Inspect UPI",
                    "📷 Inspect QR",
                    "📜 Threat History"
                )
            )
        )
    }

    val recentRuntimeTraces by com.susagi.agent.orchestration.SgiGuardianRuntime.recentTraces.collectAsState()
    val liveRuntimeStatus by com.susagi.agent.orchestration.SgiGuardianRuntime.runtimeStatus.collectAsState()
    val layeredTelemetry by com.susagi.agent.orchestration.SgiGuardianRuntime.layeredTelemetry.collectAsState()
    var showReferenceServerDialog by remember { mutableStateOf(false) }
    var refEndpointInput by remember { mutableStateOf("") }
    var refHostInput by remember { mutableStateOf("") }
    var refModelIdInput by remember { mutableStateOf("Qwen/Qwen2.5-1.5B-Instruct") }
    var refTokenInput by remember { mutableStateOf("") }
    var refPinnedCertInput by remember { mutableStateOf("") }
    var refRequireV33Adapter by remember { mutableStateOf(false) }
    var refExpectedAdapterShaInput by remember { mutableStateOf(com.susagi.agent.orchestration.SgiGuardianRuntime.APPROVED_V33_ADAPTER_SHA256) }
    var refConsentChecked by remember { mutableStateOf(false) }
    var refHealthBanner by remember { mutableStateOf<String?>(null) }
    val renderedIncidentIds = remember { mutableSetOf<String>() }

    LaunchedEffect(recentRuntimeTraces) {
        for (trace in recentRuntimeTraces.asReversed()) {
            if (renderedIncidentIds.add(trace.incidentId)) {
                val runtimeSnapshot = com.susagi.agent.orchestration.SgiGuardianRuntime.runtimeStatus.value
                messages.add(
                    AssistantMessage(
                        isUser = true,
                        text = "🛡️ [SGI Investigation (${trace.observation.inputChannel.name})]\n${trace.observation.rawContent.take(160)}"
                    )
                )
                messages.add(
                    AssistantMessage(
                        isUser = false,
                        isToolResult = true,
                        toolName = "SGI Agent (${trace.completionStatus.name})",
                        text = trace.finalExplanation,
                        threatCategory = trace.canonicalAssessment.threatCategory,
                        riskBand = trace.canonicalAssessment.riskBand.name,
                        evidence = trace.canonicalAssessment.detectedEvidence,
                        agentTrace = buildAgentSnapshotFromTrace(trace, runtimeSnapshot)
                    )
                )
                if (messages.isNotEmpty()) {
                    runCatching { listState.scrollToItem(messages.lastIndex) }
                }
            }
        }
    }

    LaunchedEffect(messages.size) {
        if (messages.isNotEmpty()) {
            runCatching { listState.scrollToItem(messages.lastIndex) }
        }
    }

    LaunchedEffect(Unit) {
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            com.susagi.agent.orchestration.SgiGuardianRuntime.restorePersistedStateIfNeeded(ctx)
            capabilityController.refreshCapabilityState()
            if (!llamaEngine.isReady && modelManager.isReady()) {
                llamaEngine.tryInitialize()
            }
            if (llamaEngine.isReady && !capState.isLlamaVerified && !capState.isVerifyingLlama) {
                capabilityController.verifyAndActivateLlama()
            }
        }
        isLlmReady = llamaEngine.isReady
    }

    val modelPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.GetContent()
    ) { uri: Uri? ->
        if (uri != null) {
            coroutineScope.launch {
                Toast.makeText(ctx, "Importing & connecting Llama model...", Toast.LENGTH_SHORT).show()
                val ok = modelManager.importFromUri(uri, isTokenizer = false)
                if (ok) {
                    val ready = modelManager.isReady()
                    if (ready) {
                        llamaEngine.tryInitialize()
                        isLlmReady = llamaEngine.isReady
                        Toast.makeText(ctx, "⚡ Llama 3.2 1B Connected & Active!", Toast.LENGTH_LONG).show()
                    } else {
                        Toast.makeText(ctx, "Model imported. Please also select tokenizer.json to complete activation.", Toast.LENGTH_LONG).show()
                    }
                } else {
                    Toast.makeText(ctx, "Failed to import model.", Toast.LENGTH_SHORT).show()
                }
            }
        }
    }

    val tokenizerPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.GetContent()
    ) { uri: Uri? ->
        if (uri != null) {
            coroutineScope.launch {
                Toast.makeText(ctx, "Importing tokenizer...", Toast.LENGTH_SHORT).show()
                val ok = modelManager.importFromUri(uri, isTokenizer = true)
                if (ok) {
                    val ready = modelManager.isReady()
                    if (ready) {
                        llamaEngine.tryInitialize()
                        isLlmReady = llamaEngine.isReady
                        Toast.makeText(ctx, "⚡ LLM Fully Connected & Active!", Toast.LENGTH_LONG).show()
                    } else {
                        Toast.makeText(ctx, "Tokenizer imported successfully.", Toast.LENGTH_SHORT).show()
                    }
                } else {
                    Toast.makeText(ctx, "Failed to import tokenizer.", Toast.LENGTH_SHORT).show()
                }
            }
        }
    }

    LaunchedEffect(messages.size) {
        if (messages.isNotEmpty()) {
            listState.animateScrollToItem(messages.size - 1)
        }
    }

    var activeToolMode by remember { mutableStateOf(ToolMode.CHAT) }
    var inputText by remember { mutableStateOf("") }
    var isGenerating by remember { mutableStateOf(false) }
    var currentGenerationJob by remember { mutableStateOf<Job?>(null) }
    var lastThreatReport by remember { mutableStateOf<AssistantMessage?>(null) }

    // Scroll to bottom when new messages arrive
    LaunchedEffect(messages.size) {
        if (messages.isNotEmpty()) {
            listState.animateScrollToItem(messages.size - 1)
        }
    }

    fun stopGeneration() {
        llamaEngine.stopGeneration()
        currentGenerationJob?.cancel()
        currentGenerationJob = null
        isGenerating = false
        if (messages.isNotEmpty() && messages.last().isStreaming) {
            val last = messages.last()
            messages[messages.size - 1] = last.copy(isStreaming = false)
        }
    }

    // -------------------------------------------------------------------------
    // Tool Execution Handlers
    // -------------------------------------------------------------------------

    fun runAgentToolInspection(
        inputChannel: com.susagi.intelligence.CanonicalInputType,
        headerPrefix: String,
        sourceTag: String,
        rawInput: String,
        suggestedActions: List<String>
    ) {
        val trimmed = rawInput.trim()
        if (trimmed.isBlank()) return

        messages.add(AssistantMessage(isUser = true, text = "$headerPrefix\n$trimmed"))
        conversationManager.addUserMessage("Investigate $sourceTag input: $trimmed")

        coroutineScope.launch {
            val inferredLang = when {
                trimmed.any { it in '\u0900'..'\u097F' } -> "hi"
                listOf("kya", "nahi", "karo", "bhejo", "paise", "khata", "turant").any { it in trimmed.lowercase() } -> "hinglish"
                else -> "en"
            }
            val resolvedAuth = com.susagi.agent.orchestration.SgiGuardianRuntime.resolveTrustedAuthorization(
                context = ctx,
                sessionId = "assistant-session",
                isCallObservation = false,
                explicitSubmissionByUser = true
            )
            val liveOrch = com.susagi.agent.orchestration.SgiGuardianRuntime.getOrchestrator(ctx)
            val trace = liveOrch.investigate(
                com.susagi.agent.orchestration.SecurityObservation(
                    sessionId = "assistant-session",
                    inputChannel = inputChannel,
                    source = sourceTag,
                    language = inferredLang,
                    rawContent = trimmed,
                    authorizationContext = resolvedAuth
                )
            )
            renderedIncidentIds.add(trace.incidentId)
            com.susagi.agent.orchestration.SgiGuardianRuntime.recordDirectInvestigationTrace(trace)
            val runtimeSnapshot = com.susagi.agent.orchestration.SgiGuardianRuntime.runtimeStatus.value
            val toolSummary = trace.toolCallsExecuted.joinToString(" -> ") { it.toolId }
            val traceSnapshot = buildAgentSnapshotFromTrace(trace, runtimeSnapshot)
            val riskBandStr = trace.canonicalAssessment.riskBand.name
            val toolMsg = AssistantMessage(
                isUser = false,
                isToolResult = true,
                toolName = "SGI Agent (${trace.completionStatus.name})",
                text = trace.finalExplanation,
                threatCategory = trace.canonicalAssessment.threatCategory,
                riskBand = riskBandStr,
                evidence = trace.canonicalAssessment.detectedEvidence,
                suggestedActions = suggestedActions,
                agentTrace = traceSnapshot
            )
            messages.add(toolMsg)
            lastThreatReport = toolMsg
            conversationManager.addToolResult(
                toolName = "SGIAgentOrchestrator($toolSummary)",
                summary = trace.finalExplanation.take(300),
                evidence = trace.canonicalAssessment.detectedEvidence,
                threatCategory = trace.canonicalAssessment.threatCategory,
                riskBand = riskBandStr
            )
        }
    }

    fun executeAnalyzeMessageTool(rawMessage: String) = runAgentToolInspection(
        inputChannel = com.susagi.intelligence.CanonicalInputType.MESSAGE,
        headerPrefix = "🛡️ [Tool: Analyze Message]",
        sourceTag = "assistant_analyze_message",
        rawInput = rawMessage,
        suggestedActions = listOf("Explain with AI", "Dial 1930", "What to avoid sharing")
    )

    fun executeInspectUrlTool(rawUrl: String) = runAgentToolInspection(
        inputChannel = com.susagi.intelligence.CanonicalInputType.URL,
        headerPrefix = "🔗 [Tool: Inspect URL]",
        sourceTag = "assistant_inspect_url",
        rawInput = rawUrl,
        suggestedActions = listOf("Explain with AI", "Check another link", "What to avoid sharing")
    )

    fun executeInspectUpiTool(rawUpi: String) = runAgentToolInspection(
        inputChannel = com.susagi.intelligence.CanonicalInputType.UPI_PAYMENT,
        headerPrefix = "💳 [Tool: Inspect UPI]",
        sourceTag = "assistant_inspect_upi",
        rawInput = rawUpi,
        suggestedActions = listOf("Explain with AI", "Dial 1930", "Is UPI PIN safe?")
    )

    fun executeInspectQrTool(rawQr: String) = runAgentToolInspection(
        inputChannel = com.susagi.intelligence.CanonicalInputType.QR_PAYLOAD,
        headerPrefix = "📷 [Tool: Inspect QR]",
        sourceTag = "assistant_inspect_qr",
        rawInput = rawQr,
        suggestedActions = listOf("Explain with AI", "Dial 1930", "New Chat")
    )

    fun executeReviewHistoryTool() {
        messages.add(AssistantMessage(isUser = true, text = "📜 Review Threat Incident History"))
        conversationManager.addUserMessage("Retrieve and summarize the recent locally stored threat assessments.")

        coroutineScope.launch {
            val store = com.susagi.history.IncidentHistoryStore.getInstance(ctx)
            val records = store.getAllRecords()

            if (records.isEmpty()) {
                val emptyMsg = AssistantMessage(
                    isUser = false,
                    isToolResult = true,
                    toolName = "Threat History",
                    text = "📋 INCIDENT HISTORY — CLEAN:\n\n" +
                            "No threat incidents have been recorded on this device. " +
                            "When you inspect suspicious messages, links, or payments, high and review-level findings are stored privately on your handset.",
                    riskBand = "LOW",
                    threatCategory = "HISTORY_CLEAN",
                    suggestedActions = listOf("🛡️ Analyze Message", "🔗 Inspect URL", "💳 Inspect UPI")
                )
                messages.add(emptyMsg)
                conversationManager.addToolResult(
                    toolName = "ThreatHistory",
                    summary = "No threat incidents recorded on device.",
                    riskBand = "LOW",
                    threatCategory = "HISTORY_CLEAN"
                )
            } else {
                val latest = records.take(5)
                val summaryLines = StringBuilder()
                summaryLines.append("📋 RECENT ON-DEVICE INCIDENTS (${records.size} total recorded):\n\n")

                val evidenceList = mutableListOf<String>()
                latest.forEachIndexed { i, rec ->
                    summaryLines.append("${i + 1}. [${rec.severity}] ${rec.category} • ${rec.formattedDate()}\n")
                    summaryLines.append("   ${rec.title}\n")
                    summaryLines.append("   ${rec.explanation.take(120)}...\n\n")
                    evidenceList.add("${rec.severity}: ${rec.category} (${rec.formattedDate()})")
                }
                summaryLines.append("All incident telemetry is stored strictly on your handset with credential masking.")

                val historyMsg = AssistantMessage(
                    isUser = false,
                    isToolResult = true,
                    toolName = "Threat History",
                    text = summaryLines.toString(),
                    riskBand = if (records.any { it.severity == "HIGH" }) "HIGH" else "NEEDS REVIEW",
                    threatCategory = "HISTORICAL_RECORDS",
                    evidence = evidenceList,
                    suggestedActions = listOf("Explain with AI", "Dial 1930", "New Chat")
                )
                messages.add(historyMsg)
                lastThreatReport = historyMsg
                conversationManager.addToolResult(
                    toolName = "ThreatHistory",
                    summary = "Retrieved ${latest.size} recent incident records.",
                    evidence = evidenceList,
                    riskBand = if (records.any { it.severity == "HIGH" }) "HIGH" else "NEEDS REVIEW",
                    threatCategory = "HISTORICAL_RECORDS"
                )
            }
        }
    }

    fun executeExplainThreatReportTool(report: AssistantMessage) {
        messages.add(AssistantMessage(isUser = true, text = "🤖 Explain this threat report"))
        conversationManager.addUserMessage("Explain the findings in the previous threat report in conversational terms.")

        if (isLlmReady) {
            currentGenerationJob = coroutineScope.launch {
                isGenerating = true
                val assistantMsgId = UUID.randomUUID().toString()
                messages.add(
                    AssistantMessage(
                        id = assistantMsgId,
                        isUser = false,
                        text = "Analyzing on-device...",
                        isStreaming = false
                    )
                )

                val prompt = conversationManager.buildInstructPrompt(
                    "Please explain the following verified security findings in simple, clear conversational language without inventing new claims:\n" +
                            "Threat Category: ${report.threatCategory ?: "Suspicious Signal"}\n" +
                            "Risk Band: ${report.riskBand ?: "REVIEW"}\n" +
                            "Evidence: ${report.evidence.joinToString("; ")}\n" +
                            "Report Summary: ${report.text.take(400)}"
                )

                val genResult = llamaEngine.generateConversationResponse(prompt, onToken = null)

                val finalIndex = messages.indexOfFirst { it.id == assistantMsgId }
                if (finalIndex != -1) {
                    if (genResult.isSuccess && genResult.text.isNotBlank()) {
                        val cleanText = genResult.text.trim()
                        messages[finalIndex] = messages[finalIndex].copy(
                            text = cleanText,
                            isStreaming = false
                        )
                        conversationManager.addAssistantMessage(cleanText)
                    } else {
                        val fallbackExplanation = "Here is a breakdown of why this was flagged:\n\n" +
                                "• ${report.evidence.joinToString("\n• ")}\n\n" +
                                "This pattern indicates an attempt to manipulate or extract credentials under pressure. Stay cautious and verify independently."
                        messages[finalIndex] = messages[finalIndex].copy(
                            text = fallbackExplanation,
                            isStreaming = false
                        )
                        conversationManager.addAssistantMessage(fallbackExplanation)
                    }
                }
                isGenerating = false
                currentGenerationJob = null
            }
        } else {
            val explanation = "Here is a breakdown of why this was flagged:\n\n" +
                    "• ${report.evidence.joinToString("\n• ")}\n\n" +
                    "This pattern matches tactics used to coerce victims into compliance or credential disclosure. " +
                    "Always verify caller/sender identity via official precinct or bank numbers."
            messages.add(
                AssistantMessage(
                    isUser = false,
                    text = explanation,
                    suggestedActions = listOf("Dial 1930", "What to avoid sharing", "New Chat")
                )
            )
            conversationManager.addAssistantMessage(explanation)
        }
    }

    // -------------------------------------------------------------------------
    // Core Conversational Submission (Default Experience)
    // -------------------------------------------------------------------------

    fun submitUserQuery(query: String) {
        val trimmed = query.trim()
        if (trimmed.isBlank() || isGenerating) return

        inputText = ""
        focusManager.clearFocus()
        keyboardController?.hide()

        // Check if an explicit tool mode is currently active
        when (activeToolMode) {
            ToolMode.ANALYZE_MESSAGE -> {
                activeToolMode = ToolMode.CHAT
                executeAnalyzeMessageTool(trimmed)
                return
            }
            ToolMode.INSPECT_URL -> {
                activeToolMode = ToolMode.CHAT
                executeInspectUrlTool(trimmed)
                return
            }
            ToolMode.INSPECT_UPI -> {
                activeToolMode = ToolMode.CHAT
                executeInspectUpiTool(trimmed)
                return
            }
            ToolMode.INSPECT_QR -> {
                activeToolMode = ToolMode.CHAT
                executeInspectQrTool(trimmed)
                return
            }
            ToolMode.REVIEW_HISTORY -> {
                activeToolMode = ToolMode.CHAT
                executeReviewHistoryTool()
                return
            }
            ToolMode.CHAT -> {
                // Check if user clicked an explicit tool action from chips
                if (trimmed.startsWith("🛡️ Analyze") || trimmed.contains("Check suspicious message")) {
                    activeToolMode = ToolMode.ANALYZE_MESSAGE
                    return
                }
                if (trimmed.startsWith("🔗 Inspect URL")) {
                    activeToolMode = ToolMode.INSPECT_URL
                    return
                }
                if (trimmed.startsWith("💳 Inspect UPI") || trimmed.contains("Is UPI cashback safe?")) {
                    activeToolMode = ToolMode.INSPECT_UPI
                    return
                }
                if (trimmed.startsWith("📷 Inspect QR")) {
                    activeToolMode = ToolMode.INSPECT_QR
                    return
                }
                if (trimmed.startsWith("📜 Threat History") || trimmed.contains("Review Threat History")) {
                    executeReviewHistoryTool()
                    return
                }
                if (trimmed.contains("Explain with AI")) {
                    val report = lastThreatReport
                    if (report != null) {
                        executeExplainThreatReportTool(report)
                        return
                    }
                }
            }
        }

        // Automatic Agentic Observation Routing: only messages containing suspicious URLs/domains,
        // UPI URIs/VPAs, or scam/verification security cues are routed into GuardianAgentOrchestrator.
        // Benign conversational inputs NEVER falsely trigger security investigations or incidents, even when hosted inference is active.
        val lowerTrimmed = trimmed.lowercase(Locale.ROOT)
        val hasUrlOrDomain = Regex("""(?:https?://|hxxps?://|upi://|\bwww\.|\b[a-z0-9-]+\.(?:com|in|org|net|top|xyz|info|apk|click|link)\b)""", RegexOption.IGNORE_CASE).containsMatchIn(trimmed)
        val hasUpiVpa = Regex("""\b[A-Za-z0-9._-]{2,}@[A-Za-z0-9.-]+\b""").containsMatchIn(trimmed)
        val securityCue = listOf("otp", "kyc", "digital arrest", "cbi", "police", "blocked", "suspended", "urgent", "apk", "check this message", "is this safe", "scam", "verify").any { it in lowerTrimmed }
        val pureStandaloneUrl = hasUrlOrDomain && !trimmed.contains(' ') && trimmed.startsWith("http", ignoreCase = true)
        if (pureStandaloneUrl) {
            executeInspectUrlTool(trimmed)
            return
        }
        if (shouldRouteAssistantQueryToSecurityInvestigation(trimmed)) {
            runAgentToolInspection(
                inputChannel = when {
                    trimmed.startsWith("upi://", ignoreCase = true) -> com.susagi.intelligence.CanonicalInputType.UPI_PAYMENT
                    else -> com.susagi.intelligence.CanonicalInputType.MESSAGE
                },
                headerPrefix = "🛡️ [SGI Agentic Investigation]",
                sourceTag = "assistant_auto_investigate",
                rawInput = trimmed,
                suggestedActions = listOf("Explain with AI", "Dial 1930", "What to avoid sharing")
            )
            return
        }

        // Default Mode: Conversational AI (User message -> Conversation Manager -> Local LLM -> Chat UI)
        messages.add(AssistantMessage(isUser = true, text = trimmed))
        conversationManager.addUserMessage(trimmed)

        currentGenerationJob = coroutineScope.launch {
            isGenerating = true

            val assistantMsgId = UUID.randomUUID().toString()
            val initialAssistantMsg = AssistantMessage(
                id = assistantMsgId,
                isUser = false,
                text = "Thinking...",
                isStreaming = false
            )
            messages.add(initialAssistantMsg)

            try {
                val prompt = conversationManager.buildInstructPrompt()

                // Non-streaming execution: collect output internally to prevent prompt echo leakage
                val genResult = llamaEngine.generateConversationResponse(prompt, onToken = null)

                val finalIndex = messages.indexOfFirst { it.id == assistantMsgId }
                if (finalIndex != -1) {
                    if (genResult.isSuccess && genResult.text.isNotBlank()) {
                        val cleanText = genResult.text.trim()
                        messages[finalIndex] = messages[finalIndex].copy(
                            text = cleanText,
                            isStreaming = false
                        )
                        conversationManager.addAssistantMessage(cleanText)
                    } else {
                        val failureNotice = if (!llamaEngine.isReady) {
                            "SuSagi Core Mode: The on-device Llama 3.2 1B model is not active. " +
                            "In Core Mode, general-purpose generative AI conversation is disabled to guarantee zero hallucination. " +
                            "You can inspect suspicious messages, links, UPI requests, and QR codes using the dedicated security tools below, " +
                            "or activate Llama in the Model Manager."
                        } else {
                            "⚠️ Native Generation Notice: ${genResult.error ?: "Model returned empty or invalid output."}"
                        }
                        messages[finalIndex] = messages[finalIndex].copy(
                            text = failureNotice,
                            isStreaming = false
                        )
                        // Defensively avoid adding failure/error notices into conversation history!
                    }
                }
            } catch (e: Exception) {
                val finalIndex = messages.indexOfFirst { it.id == assistantMsgId }
                if (finalIndex != -1) {
                    messages[finalIndex] = messages[finalIndex].copy(
                        text = "Native ExecuTorch inference error: ${e.message ?: "Execution failed"}",
                        isStreaming = false
                    )
                }
            } finally {
                isGenerating = false
                currentGenerationJob = null
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(GxBase)
    ) {
        if (showReferenceServerDialog) {
            AlertDialog(
                onDismissRequest = { showReferenceServerDialog = false },
                title = { Text("Hosted Research Reference Runtime (TLS)", fontWeight = FontWeight.Bold, fontSize = 16.sp) },
                text = {
                    Column(
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier
                            .heightIn(max = 460.dp)
                            .verticalScroll(rememberScrollState())
                    ) {
                        Text(
                            "Connect an authenticated HTTPS reference server (e.g. Qwen2.5-1.5B-Instruct). " +
                                "Explicitly runs in Research Mode with sensitive auto-actions disabled; never classified as on-device AI.",
                            fontSize = 12.sp,
                            color = GxTextMid
                        )
                        OutlinedTextField(
                            value = refEndpointInput,
                            onValueChange = { refEndpointInput = it },
                            label = { Text("HTTPS Endpoint URL", fontSize = 12.sp) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth().semantics { contentDescription = "TLS Endpoint URL Input" }
                        )
                        OutlinedTextField(
                            value = refHostInput,
                            onValueChange = { refHostInput = it },
                            label = { Text("Approved Hostname (auto if blank)", fontSize = 12.sp) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth().semantics { contentDescription = "TLS Approved Host Input" }
                        )
                        OutlinedTextField(
                            value = refModelIdInput,
                            onValueChange = { refModelIdInput = it },
                            label = { Text("Model ID", fontSize = 12.sp) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth().semantics { contentDescription = "TLS Model ID Input" }
                        )
                        OutlinedTextField(
                            value = refTokenInput,
                            onValueChange = { refTokenInput = it },
                            label = { Text("Bearer Token (Session Only)", fontSize = 12.sp) },
                            singleLine = true,
                            visualTransformation = androidx.compose.ui.text.input.PasswordVisualTransformation(),
                            modifier = Modifier.fillMaxWidth().semantics { contentDescription = "TLS Bearer Token Input" }
                        )
                        OutlinedTextField(
                            value = refPinnedCertInput,
                            onValueChange = { refPinnedCertInput = it },
                            label = { Text("Pinned X.509 Cert PEM (Optional)", fontSize = 12.sp) },
                            maxLines = 3,
                            modifier = Modifier.fillMaxWidth().semantics { contentDescription = "TLS Pinned Cert Input" }
                        )
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(
                                checked = refRequireV33Adapter,
                                onCheckedChange = { checked ->
                                    refRequireV33Adapter = checked
                                    if (checked && refExpectedAdapterShaInput.isBlank()) {
                                        refExpectedAdapterShaInput = com.susagi.agent.orchestration.SgiGuardianRuntime.APPROVED_V33_ADAPTER_SHA256
                                    }
                                },
                                modifier = Modifier.semantics { contentDescription = "Require V3.3 Adapter Checkbox" }
                            )
                            Text(
                                "Require Harsh V3.3 Specialized Adapter (SHA-256 verified)",
                                fontSize = 11.sp,
                                color = GxTextHi
                            )
                        }
                        if (refRequireV33Adapter) {
                            OutlinedTextField(
                                value = refExpectedAdapterShaInput,
                                onValueChange = { refExpectedAdapterShaInput = it },
                                label = { Text("Expected Adapter SHA-256 (64 hex)", fontSize = 12.sp) },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth().semantics { contentDescription = "TLS Expected SHA Input" }
                            )
                        }
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(
                                checked = refConsentChecked,
                                onCheckedChange = { refConsentChecked = it },
                                modifier = Modifier.semantics { contentDescription = "Authorize Research TLS Checkbox" }
                            )
                            Text(
                                "Authorize synthetic research TLS queries (sensitive auto-actions disabled)",
                                fontSize = 11.sp,
                                color = GxTextHi
                            )
                        }
                    }
                },
                confirmButton = {
                    val resolvedHost = refHostInput.trim().ifBlank {
                        runCatching { java.net.URI(refEndpointInput.trim()).host.orEmpty() }.getOrDefault("")
                    }
                    val resolvedExpectedSha = if (refRequireV33Adapter) {
                        refExpectedAdapterShaInput.trim().ifBlank {
                            com.susagi.agent.orchestration.SgiGuardianRuntime.APPROVED_V33_ADAPTER_SHA256
                        }
                    } else null
                    Button(
                        enabled = refConsentChecked &&
                            refEndpointInput.startsWith("https://") &&
                            resolvedHost.isNotBlank() &&
                            refTokenInput.isNotBlank() &&
                            (!refRequireV33Adapter || resolvedExpectedSha?.length == 64),
                        onClick = {
                            com.susagi.agent.orchestration.SgiGuardianRuntime.memorySystem.updateVerifiedPreferences(
                                com.susagi.agent.memory.VerifiedUserPreferences(
                                    explicitRemoteAiConsent = true,
                                    remoteAiActiveDisclaimerAccepted = true
                                )
                            )
                            com.susagi.agent.orchestration.SgiGuardianRuntime.configureApprovedRemoteReferenceModel(
                                endpointUrl = refEndpointInput.trim(),
                                approvedHosts = setOf(resolvedHost),
                                apiKey = refTokenInput.trim(),
                                modelName = refModelIdInput.trim().ifBlank { "Qwen/Qwen2.5-1.5B-Instruct" },
                                pinnedTlsCertificatePem = refPinnedCertInput.trim().takeIf { it.isNotBlank() },
                                timeoutMs = 90_000L,
                                overallDeadlineMs = 180_000L,
                                isPretrainedOnly = !refRequireV33Adapter,
                                adapterRevision = resolvedExpectedSha.orEmpty(),
                                expectedAdapterSha256 = resolvedExpectedSha
                            )
                            showReferenceServerDialog = false
                            refHealthBanner = "Verifying /v1/health on $resolvedHost..."
                            coroutineScope.launch {
                                val clientSnap = com.susagi.agent.orchestration.SgiGuardianRuntime.activeRemoteReferenceClientSnapshot()
                                val healthRes = clientSnap?.fetchServerHealth()
                                refHealthBanner = healthRes?.fold(
                                    onSuccess = { h ->
                                        val sha = h.optString("adapter_sha256", "").take(12).ifBlank { "base" }
                                        val spec = h.optBoolean("is_specialized_model", false)
                                        if (spec) "Verified Hosted V3.3 TLS (sha256=$sha...)" else "Verified Hosted Base Qwen TLS (Research)"
                                    },
                                    onFailure = { err ->
                                        "Fail-closed TLS/health error: ${err.message ?: "UNREACHABLE"}"
                                    }
                                )
                            }
                            Toast.makeText(
                                ctx,
                                if (refRequireV33Adapter) "Hosted V3.3 Specialized TLS Runtime configured (SHA-256 pinned)."
                                else "Hosted TLS Reference Runtime configured (Research Mode).",
                                Toast.LENGTH_SHORT
                            ).show()
                        }
                    ) {
                        Text("Connect TLS")
                    }
                },
                dismissButton = {
                    Row {
                        TextButton(
                            onClick = {
                                com.susagi.agent.orchestration.SgiGuardianRuntime.disconnectRemoteReferenceModel()
                                refHealthBanner = null
                                showReferenceServerDialog = false
                                Toast.makeText(ctx, "Disconnected hosted reference runtime.", Toast.LENGTH_SHORT).show()
                            }
                        ) {
                            Text("Disconnect")
                        }
                        TextButton(onClick = { showReferenceServerDialog = false }) {
                            Text("Cancel")
                        }
                    }
                }
            )
        }

        // ----------------------------------------------------
        // Top Header
        // ----------------------------------------------------
        Surface(
            color = GxSurface,
            border = BorderStroke(1.dp, GxBorder),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 12.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(
                        modifier = Modifier.weight(1f),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        IconButton(onClick = onBack, modifier = Modifier.size(36.dp)) {
                            Icon(
                                Icons.AutoMirrored.Filled.ArrowBack,
                                contentDescription = "Back",
                                tint = GxTextHi,
                                modifier = Modifier.size(20.dp)
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        Column {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    "SuSagi AI Assistant",
                                    color = GxTextHi,
                                    fontSize = 17.sp,
                                    fontWeight = FontWeight.Bold
                                )
                                Spacer(Modifier.width(6.dp))
                                Icon(
                                    Icons.Default.AutoAwesome,
                                    contentDescription = null,
                                    tint = if (isIntelligenceActive) GxSafe else GxPrimary,
                                    modifier = Modifier.size(15.dp)
                                )
                            }
                            val modeTag = if (liveRuntimeStatus.operatingMode == com.susagi.agent.orchestration.GuardianOperatingMode.NATIVE_ON_DEVICE) {
                                "MODE A: NATIVE ON-DEVICE (OFFLINE)"
                            } else {
                                "MODE B: HOSTED RESEARCH (TLS)"
                            }
                            val tierSubtitle = when (liveRuntimeStatus.capabilityTierLabel) {
                                com.susagi.agent.orchestration.CapabilityTierLabel.GENUINE_NATIVE_INFERENCE ->
                                    "⚡ $modeTag • ${liveRuntimeStatus.nativeModelIdentity} (${liveRuntimeStatus.nativeSha256Short.ifBlank { "sha-pending" }})"
                                com.susagi.agent.orchestration.CapabilityTierLabel.GENUINE_REMOTE_RESEARCH_INFERENCE ->
                                    "🔬 $modeTag • ${liveRuntimeStatus.modelId} • NOT On-Device AI"
                                else -> if (isIntelligenceActive) {
                                    "⚡ $modeTag • ${liveRuntimeStatus.nativeModelIdentity.ifBlank { liveRuntimeStatus.modelId }}"
                                } else {
                                    "🛡️ OFFLINE DETERMINISTIC SHIELD • Native AI Unprovisioned"
                                }
                            }
                            Text(
                                tierSubtitle,
                                color = when (liveRuntimeStatus.capabilityTierLabel) {
                                    com.susagi.agent.orchestration.CapabilityTierLabel.GENUINE_NATIVE_INFERENCE -> GxSafe
                                    com.susagi.agent.orchestration.CapabilityTierLabel.GENUINE_REMOTE_RESEARCH_INFERENCE -> GxWarning
                                    else -> if (isIntelligenceActive) GxSafe else GxTextLo
                                },
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Medium
                            )
                            Text(
                                "Stage=${liveRuntimeStatus.readinessStage.name} | L1=${layeredTelemetry.layer1Deterministic.lastMs}ms L2=${layeredTelemetry.layer2ContextualClassifier.lastMs}ms L3med=${layeredTelemetry.layer3DeepAgentic.medianMs}ms | Q=${liveRuntimeStatus.queueDepth} Cancel=${layeredTelemetry.staleCancelled}",
                                color = GxTextLo,
                                fontSize = 9.sp,
                                fontFamily = FontFamily.Monospace
                            )
                            if (!refHealthBanner.isNullOrBlank()) {
                                Text(
                                    refHealthBanner!!,
                                    color = if (refHealthBanner!!.startsWith("Verified")) GxSafe else GxWarning,
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.Medium
                                )
                            }
                        }
                    }

                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        IconButton(
                            onClick = {
                                coroutineScope.launch {
                                    val outcome = com.susagi.agent.orchestration.SgiGuardianRuntime.activateAndVerifyNativeModel(ctx)
                                    isLlmReady = llamaEngine.isReady
                                    Toast.makeText(ctx, outcome.statusMessage, Toast.LENGTH_LONG).show()
                                }
                            },
                            modifier = Modifier.size(36.dp)
                        ) {
                            Icon(
                                Icons.Default.Psychology,
                                contentDescription = "Activate and Verify Native Model",
                                tint = if (liveRuntimeStatus.capabilityTierLabel == com.susagi.agent.orchestration.CapabilityTierLabel.GENUINE_NATIVE_INFERENCE) GxSafe else GxPrimary,
                                modifier = Modifier.size(20.dp)
                            )
                        }
                        IconButton(
                            onClick = { showReferenceServerDialog = true },
                            modifier = Modifier
                                .size(36.dp)
                                .semantics { contentDescription = "Configure Research TLS Reference Runtime" }
                        ) {
                            Icon(
                                Icons.Default.Security,
                                contentDescription = "Configure Research TLS Reference Runtime",
                                tint = if (liveRuntimeStatus.capabilityTierLabel == com.susagi.agent.orchestration.CapabilityTierLabel.GENUINE_REMOTE_RESEARCH_INFERENCE) GxWarning else GxTextMid,
                                modifier = Modifier.size(20.dp)
                            )
                        }

                        IconButton(
                            onClick = onOpenModelManager,
                            modifier = Modifier.size(36.dp)
                        ) {
                            Icon(
                                Icons.Default.Extension,
                                contentDescription = "Model Manager",
                                tint = if (isIntelligenceActive) GxSafe else GxPrimary,
                                modifier = Modifier.size(20.dp)
                            )
                        }

                        IconButton(
                            onClick = {
                                stopGeneration()
                                conversationManager.newChat()
                                llamaEngine.resetContext()
                                messages.clear()
                                messages.add(
                                    AssistantMessage(
                                        isUser = false,
                                        text = if (isIntelligenceActive)
                                            "Session reset. I am SuSagi AI, powered by ${liveRuntimeStatus.nativeModelIdentity.ifBlank { liveRuntimeStatus.modelId }}. Ask any question about general knowledge, coding, math, or cybersecurity."
                                        else
                                            "Session reset. SuSagi is running in Core Mode with deterministic security tools. Ask any cybersecurity question or use specialized inspection tools.",
                                        suggestedActions = if (isIntelligenceActive) listOf(
                                            "Explain why the sky is blue",
                                            "Java binary search",
                                            "What is 17 × 23?",
                                            "🚨 Digital Arrest Scam"
                                        ) else listOf(
                                            "🚨 Digital Arrest Scams",
                                            "💳 UPI Reverse-Debit Traps",
                                            "🔗 Identify Phishing Links",
                                            "🛡️ Analyze Message",
                                            "🔗 Inspect URL",
                                            "💳 Inspect UPI"
                                        )
                                    )
                                )
                                lastThreatReport = null
                                activeToolMode = ToolMode.CHAT
                            },
                            modifier = Modifier.size(36.dp)
                        ) {
                            Icon(
                                Icons.Default.DeleteSweep,
                                contentDescription = "New Chat",
                                tint = GxTextMid,
                                modifier = Modifier.size(20.dp)
                            )
                        }
                    }
                }

                Spacer(Modifier.height(8.dp))

                // Mode Indicator Badge (Strict Truthful State Mapping)
                val badgeColor = when {
                    capState.isLlamaVerified -> GxSafeSoft
                    capState.isVerifyingLlama -> GxPrimarySoft
                    llamaEngine.isReady -> GxWarningSoft
                    else -> GxSurfaceAlt
                }
                val badgeBorderColor = when {
                    capState.isLlamaVerified -> GxSafe.copy(alpha = 0.5f)
                    capState.isVerifyingLlama -> GxPrimary.copy(alpha = 0.5f)
                    llamaEngine.isReady -> GxWarning.copy(alpha = 0.5f)
                    else -> GxBorder
                }
                val dotColor = when {
                    capState.isLlamaVerified -> GxSafe
                    capState.isVerifyingLlama -> GxPrimary
                    llamaEngine.isReady -> GxWarning
                    else -> GxTextLo
                }
                val isHostedRefActive = liveRuntimeStatus.capabilityTierLabel ==
                    com.susagi.agent.orchestration.CapabilityTierLabel.GENUINE_REMOTE_RESEARCH_INFERENCE
                val nativeLabelName = liveRuntimeStatus.nativeModelIdentity.ifBlank { "Local Model" }
                val badgeText = when {
                    liveRuntimeStatus.operatingMode == com.susagi.agent.orchestration.GuardianOperatingMode.NATIVE_ON_DEVICE && capState.isLlamaVerified ->
                        "⚡ Mode A Native Active ($nativeLabelName • Offline)"
                    liveRuntimeStatus.operatingMode == com.susagi.agent.orchestration.GuardianOperatingMode.HOSTED_RESEARCH && isHostedRefActive ->
                        "🔬 Mode B Hosted Reference (${liveRuntimeStatus.modelId} • TLS Research • NOT On-Device)"
                    capState.isVerifyingLlama -> "⏳ Validating On-Device Model Execution..."
                    llamaEngine.isReady && !capState.isLlamaVerified && capState.lastHealthCheckError != null -> "⚠️ Native Verification Failed (${capState.lastHealthCheckError})"
                    liveRuntimeStatus.nativeLifecycleState == com.susagi.edgeai.ModelManager.ModelLifecycleState.FAILED ->
                        "⚠️ ${liveRuntimeStatus.nativeModelIdentity} (Fail-Closed)"
                    llamaEngine.isReady -> "● Native Model Loaded ($nativeLabelName • Tap to Verify)"
                    else -> "🛡️ Offline Deterministic Shield (Mode A Ready • Native .pte Unprovisioned)"
                }
                val badgeActionText = when {
                    capState.isLlamaVerified -> "• Manage"
                    capState.isVerifyingLlama -> ""
                    llamaEngine.isReady -> "• Verify Now"
                    else -> "• Connect Models"
                }

                Surface(
                    color = badgeColor,
                    shape = RoundedCornerShape(14.dp),
                    border = BorderStroke(1.dp, badgeBorderColor),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 10.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Surface(
                            shape = CircleShape,
                            color = dotColor,
                            modifier = Modifier.size(7.dp)
                        ) {}
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = badgeText,
                            color = if (capState.isLlamaVerified) GxSafe else GxTextHi,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.weight(1f)
                        )
                        if (badgeActionText.isNotBlank() && !isHostedRefActive) {
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = badgeActionText,
                                color = if (capState.isLlamaVerified) GxSafe else GxPrimary,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold,
                                maxLines = 1,
                                softWrap = false,
                                modifier = Modifier.clickable {
                                    if (llamaEngine.isReady && !capState.isLlamaVerified) {
                                        capabilityController.verifyAndActivateLlama()
                                    } else {
                                        onOpenModelManager()
                                    }
                                }
                            )
                        }
                    }
                }

                if (capState.showActivationCelebration) {
                    Surface(
                        color = Color(0xFF064E3B),
                        shape = GxShapeSm,
                        border = BorderStroke(1.dp, GxSafe.copy(alpha = 0.7f)),
                        modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
                    ) {
                        Row(
                            modifier = Modifier.padding(10.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(Icons.Default.AutoAwesome, contentDescription = null, tint = GxSafe, modifier = Modifier.size(20.dp))
                            Spacer(Modifier.width(8.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    capState.activationTitle.ifBlank { "Your Guardian Just Got Smarter." },
                                    color = Color.White,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Bold
                                )
                                Text(
                                    capState.activationDescription.ifBlank { "SuSagi Intelligence is now active. ${liveRuntimeStatus.nativeModelIdentity.ifBlank { "Native" }} reasoning verified." },
                                    color = Color(0xFFA7F3D0),
                                    fontSize = 10.sp
                                )
                            }
                            Text(
                                "✕",
                                color = Color.White,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.clickable { capabilityController.dismissActivationBanner() }.padding(horizontal = 6.dp)
                            )
                        }
                    }
                }

                // Explicit Mode A (Native On-Device) / Mode B (Hosted Research) Switcher & Cold-Restart History
                val persistedSummaries by com.susagi.agent.orchestration.SgiGuardianRuntime.persistedSummaries.collectAsState()
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    val isModeA = liveRuntimeStatus.operatingMode == com.susagi.agent.orchestration.GuardianOperatingMode.NATIVE_ON_DEVICE
                    Surface(
                        color = if (isModeA) GxSafeSoft else GxSurfaceAlt,
                        shape = GxShapePill,
                        border = BorderStroke(1.dp, if (isModeA) GxSafe else GxBorder),
                        modifier = Modifier.clickable {
                            com.susagi.agent.orchestration.SgiGuardianRuntime.setOperatingMode(
                                com.susagi.agent.orchestration.GuardianOperatingMode.NATIVE_ON_DEVICE,
                                ctx
                            )
                            Toast.makeText(ctx, "Switched to Mode A: Native On-Device (Offline)", Toast.LENGTH_SHORT).show()
                        }
                    ) {
                        Text(
                            "Mode A: Native Offline",
                            color = if (isModeA) GxSafe else GxTextMid,
                            fontSize = 10.sp,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                        )
                    }
                    Surface(
                        color = if (!isModeA) GxWarningSoft else GxSurfaceAlt,
                        shape = GxShapePill,
                        border = BorderStroke(1.dp, if (!isModeA) GxWarning else GxBorder),
                        modifier = Modifier.clickable {
                            val switched = com.susagi.agent.orchestration.SgiGuardianRuntime.setOperatingMode(
                                com.susagi.agent.orchestration.GuardianOperatingMode.HOSTED_RESEARCH,
                                ctx
                            )
                            if (!switched) {
                                showReferenceServerDialog = true
                            }
                        }
                    ) {
                        Text(
                            "Mode B: Hosted TLS",
                            color = if (!isModeA) GxWarning else GxTextMid,
                            fontSize = 10.sp,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                        )
                    }
                    if (persistedSummaries.isNotEmpty()) {
                        Surface(
                            color = GxSurfaceAlt,
                            shape = GxShapePill,
                            border = BorderStroke(1.dp, GxBorder)
                        ) {
                            Text(
                                "Mem: ${persistedSummaries.size} saved",
                                color = GxPrimary,
                                fontSize = 10.sp,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                            )
                        }
                    }
                }

                if (!isLlmReady && !isHostedRefActive && messages.size <= 1) {
                    Spacer(Modifier.height(8.dp))
                    Surface(
                        color = GxPrimarySoft.copy(alpha = 0.5f),
                        shape = GxShapeSm,
                        border = BorderStroke(1.dp, GxPrimary.copy(alpha = 0.4f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(10.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Default.AutoAwesome, contentDescription = null, tint = GxPrimary, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Connect Downloaded Models", color = GxTextHi, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                            }
                            Spacer(Modifier.height(2.dp))
                            Text(
                                "Downloaded Llama weights? Tap below to select your .pte model from Downloads and activate on-device intelligence.",
                                color = GxTextMid,
                                fontSize = 11.sp
                            )
                            Spacer(Modifier.height(6.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                Button(
                                    onClick = { modelPicker.launch("*/*") },
                                    colors = ButtonDefaults.buttonColors(containerColor = GxPrimary),
                                    shape = GxShapeSm,
                                    modifier = Modifier.weight(1f).height(34.dp),
                                    contentPadding = PaddingValues(0.dp)
                                ) {
                                    Text("📂 Select .pte Model", fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                }
                                OutlinedButton(
                                    onClick = { tokenizerPicker.launch("*/*") },
                                    shape = GxShapeSm,
                                    modifier = Modifier.weight(1f).height(34.dp),
                                    contentPadding = PaddingValues(0.dp)
                                ) {
                                    Text("📄 Select tokenizer", fontSize = 11.sp)
                                }
                            }
                        }
                    }
                }
            }
        }

        // ----------------------------------------------------
        // Chat Stream
        // ----------------------------------------------------
        LazyColumn(
            state = listState,
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .padding(horizontal = 16.dp),
            contentPadding = PaddingValues(top = 16.dp, bottom = 16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            items(messages, key = { it.id }) { msg ->
                if (msg.isUser) {
                    UserChatBubble(msg)
                } else {
                    AssistantChatBubble(
                        msg = msg,
                        onActionClick = { action ->
                            if (action == "Manage AI Models") {
                                onOpenModelManager()
                            } else {
                                submitUserQuery(action)
                            }
                        },
                        onOpenModelManager = onOpenModelManager
                    )
                }
            }
        }

        // ----------------------------------------------------
        // Quick Action & Tool Mode Selector Bar
        // ----------------------------------------------------
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(GxSurface)
                .padding(horizontal = 14.dp, vertical = 8.dp)
        ) {
            // Tool selector chips
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                ToolSelectorChip(
                    label = "💬 Chat",
                    isSelected = activeToolMode == ToolMode.CHAT,
                    onClick = { activeToolMode = ToolMode.CHAT }
                )
                ToolSelectorChip(
                    label = "🛡️ Analyze Message",
                    isSelected = activeToolMode == ToolMode.ANALYZE_MESSAGE,
                    onClick = { activeToolMode = ToolMode.ANALYZE_MESSAGE }
                )
                ToolSelectorChip(
                    label = "🔗 Inspect URL",
                    isSelected = activeToolMode == ToolMode.INSPECT_URL,
                    onClick = { activeToolMode = ToolMode.INSPECT_URL }
                )
                ToolSelectorChip(
                    label = "💳 Inspect UPI",
                    isSelected = activeToolMode == ToolMode.INSPECT_UPI,
                    onClick = { activeToolMode = ToolMode.INSPECT_UPI }
                )
                ToolSelectorChip(
                    label = "📷 Inspect QR",
                    isSelected = activeToolMode == ToolMode.INSPECT_QR,
                    onClick = { activeToolMode = ToolMode.INSPECT_QR }
                )
                ToolSelectorChip(
                    label = "📜 Threat History",
                    isSelected = activeToolMode == ToolMode.REVIEW_HISTORY,
                    onClick = {
                        activeToolMode = ToolMode.CHAT
                        executeReviewHistoryTool()
                    }
                )
            }

            if (messages.size <= 1) {
                Spacer(Modifier.height(8.dp))

                // Conversational Guidance & Reasoning Chips
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    if (isIntelligenceActive) {
                        QuickPromptChip("💡 Why is the sky blue?") {
                            submitUserQuery("Explain why the sky is blue.")
                        }
                        QuickPromptChip("💻 Java Binary Search") {
                            submitUserQuery("Write a Java implementation of binary search.")
                        }
                        QuickPromptChip("🔢 17 × 23") {
                            submitUserQuery("What is 17 multiplied by 23?")
                        }
                        QuickPromptChip("🚨 Digital Arrest Scam") {
                            submitUserQuery("Explain how Digital Arrest scams operate and how to protect myself.")
                        }
                        QuickPromptChip("💳 UPI QR Reverse Debit") {
                            submitUserQuery("How do scammers use UPI QR codes and collect requests to steal money?")
                        }
                        QuickPromptChip("🔗 Spot Fake Link") {
                            submitUserQuery("How can I detect fake banking and electricity bill phishing links?")
                        }
                    } else {
                        QuickPromptChip("🚨 Digital Arrest Scam") {
                            submitUserQuery("Explain how Digital Arrest scams operate and how to protect myself.")
                        }
                        QuickPromptChip("💳 UPI QR Reverse Debit") {
                            submitUserQuery("How do scammers use UPI QR codes and collect requests to steal money?")
                        }
                        QuickPromptChip("🔗 Spot Fake Bank Link") {
                            submitUserQuery("How can I detect fake banking and electricity bill phishing links?")
                        }
                        QuickPromptChip("⚖️ What to do if Debited") {
                            submitUserQuery("What immediate steps should I take if money was fraudulently debited from my account?")
                        }
                    }
                }
            }

            Spacer(Modifier.height(8.dp))

            // ----------------------------------------------------
            // Bottom Chat Input Bar
            // ----------------------------------------------------
            val inputPlaceholder = when (activeToolMode) {
                ToolMode.CHAT -> if (isIntelligenceActive) "Ask SuSagi anything..." else "Ask SuSagi AI about scams, threats, or security guidance..."
                ToolMode.ANALYZE_MESSAGE -> "Paste suspicious SMS or message to inspect with SafetyBarrier..."
                ToolMode.INSPECT_URL -> "Enter link or URL to inspect (e.g. https://...)..."
                ToolMode.INSPECT_UPI -> "Enter UPI ID or collect request text to verify..."
                ToolMode.INSPECT_QR -> "Paste decoded QR text or payload to inspect..."
                ToolMode.REVIEW_HISTORY -> "Review local threat incident history..."
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedTextField(
                    value = inputText,
                    onValueChange = { inputText = it },
                    placeholder = { Text(inputPlaceholder, color = GxTextLo, fontSize = 12.sp) },
                    modifier = Modifier
                        .weight(1f)
                        .height(52.dp)
                        .semantics { contentDescription = "Assistant Message Input" },
                    shape = GxShapeMd,
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedContainerColor = GxSurfaceAlt,
                        unfocusedContainerColor = GxSurfaceAlt,
                        focusedBorderColor = if (activeToolMode != ToolMode.CHAT) GxWarning else GxPrimary,
                        unfocusedBorderColor = GxBorder,
                        focusedTextColor = GxTextHi,
                        unfocusedTextColor = GxTextHi
                    ),
                    maxLines = 3,
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Send),
                    keyboardActions = KeyboardActions(
                        onSend = {
                            if (!isGenerating && inputText.isNotBlank()) {
                                submitUserQuery(inputText)
                            }
                        }
                    ),
                    enabled = !isGenerating
                )

                Spacer(Modifier.width(8.dp))

                if (isGenerating) {
                    Button(
                        onClick = { stopGeneration() },
                        colors = ButtonDefaults.buttonColors(containerColor = GxDanger),
                        shape = CircleShape,
                        modifier = Modifier.size(46.dp).semantics { contentDescription = "Stop" },
                        contentPadding = PaddingValues(0.dp)
                    ) {
                        Icon(Icons.Default.Stop, contentDescription = "Stop", tint = Color.White, modifier = Modifier.size(20.dp))
                    }
                } else {
                    Button(
                        onClick = { submitUserQuery(inputText) },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (activeToolMode != ToolMode.CHAT) GxWarning else GxPrimary
                        ),
                        shape = CircleShape,
                        modifier = Modifier
                            .size(46.dp)
                            .semantics { contentDescription = "Send" },
                        contentPadding = PaddingValues(0.dp),
                        enabled = inputText.isNotBlank()
                    ) {
                        Icon(Icons.AutoMirrored.Filled.Send, contentDescription = "Send", tint = Color.White, modifier = Modifier.size(18.dp))
                    }
                }
            }
        }
    }
}

@Composable
private fun ToolSelectorChip(
    label: String,
    isSelected: Boolean,
    onClick: () -> Unit
) {
    Surface(
        color = if (isSelected) GxPrimary.copy(alpha = 0.15f) else GxSurfaceAlt,
        shape = GxShapePill,
        border = BorderStroke(1.dp, if (isSelected) GxPrimary else GxBorder),
        modifier = Modifier.clickable { onClick() }
    ) {
        Text(
            text = label,
            color = if (isSelected) GxPrimary else GxTextMid,
            fontSize = 11.sp,
            fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Normal,
            modifier = Modifier.padding(horizontal = 9.dp, vertical = 5.dp)
        )
    }
}

@Composable
private fun QuickPromptChip(text: String, onClick: () -> Unit) {
    Surface(
        color = GxSurfaceAlt,
        shape = GxShapePill,
        border = BorderStroke(1.dp, GxBorder),
        modifier = Modifier.clickable { onClick() }
    ) {
        Text(
            text = text,
            color = GxTextHi,
            fontSize = 11.sp,
            fontWeight = FontWeight.Medium,
            modifier = Modifier.padding(horizontal = 9.dp, vertical = 5.dp)
        )
    }
}

@Composable
private fun UserChatBubble(msg: AssistantMessage) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.End
    ) {
        Card(
            shape = RoundedCornerShape(topStart = 16.dp, topEnd = 4.dp, bottomStart = 16.dp, bottomEnd = 16.dp),
            colors = CardDefaults.cardColors(containerColor = GxPrimary),
            modifier = Modifier.fillMaxWidth(0.85f)
        ) {
            Column(modifier = Modifier.padding(14.dp)) {
                Text(
                    text = msg.text,
                    color = Color.White,
                    fontSize = 14.sp,
                    lineHeight = 20.sp
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = SimpleDateFormat("hh:mm a", Locale.getDefault()).format(Date(msg.timestamp)),
                    color = Color.White.copy(alpha = 0.7f),
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    modifier = Modifier.align(Alignment.End)
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AssistantChatBubble(
    msg: AssistantMessage,
    onActionClick: (String) -> Unit,
    onOpenModelManager: () -> Unit
) {
    val ctx = LocalContext.current

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.Start
    ) {
        Card(
            shape = RoundedCornerShape(topStart = 4.dp, topEnd = 16.dp, bottomStart = 16.dp, bottomEnd = 16.dp),
            colors = CardDefaults.cardColors(containerColor = GxSurface),
            border = BorderStroke(1.dp, if (msg.isToolResult) GxBorder.copy(alpha = 0.8f) else GxBorder),
            modifier = Modifier.fillMaxWidth(0.92f)
        ) {
            Column(modifier = Modifier.padding(14.dp)) {
                // 1. Missing Model Notice Card
                if (msg.isMissingModelNotice) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            Icons.Default.Info,
                            contentDescription = null,
                            tint = GxWarning,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "Language Model Not Installed",
                            color = GxWarning,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = msg.text,
                        color = GxTextHi,
                        fontSize = 13.sp,
                        lineHeight = 19.sp
                    )
                    Spacer(Modifier.height(12.dp))
                    Button(
                        onClick = onOpenModelManager,
                        colors = ButtonDefaults.buttonColors(containerColor = GxPrimary),
                        shape = GxShapePill,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Extension, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Manage AI Models", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                    }
                } else if (msg.isToolResult) {
                    // 2. Explicit Security Tool Result Card
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Surface(
                            color = GxPrimary.copy(alpha = 0.12f),
                            shape = GxShapePill,
                            border = BorderStroke(1.dp, GxPrimary.copy(alpha = 0.3f))
                        ) {
                            Text(
                                text = "TOOL: ${msg.toolName ?: "SECURITY ENGINE"}",
                                color = GxPrimary,
                                fontSize = 10.sp,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp)
                            )
                        }

                        if (msg.riskBand != null) {
                            val bandColor = when (msg.riskBand) {
                                "HIGH" -> GxDanger
                                "REVIEW", "MEDIUM" -> GxWarning
                                else -> GxSafe
                            }
                            val bandBg = when (msg.riskBand) {
                                "HIGH" -> GxDangerSoft
                                "REVIEW", "MEDIUM" -> GxWarningSoft
                                else -> GxSafeSoft
                            }
                            Surface(
                                color = bandBg,
                                shape = GxShapePill,
                                border = BorderStroke(1.dp, bandColor.copy(alpha = 0.4f))
                            ) {
                                Text(
                                    text = "RISK: ${msg.riskBand}",
                                    color = bandColor,
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.Bold,
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp)
                                )
                            }
                        }
                    }

                    if (msg.threatCategory != null) {
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = msg.threatCategory,
                            color = GxTextHi,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }

                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = msg.text,
                        color = GxTextHi,
                        fontSize = 14.sp,
                        lineHeight = 20.sp
                    )

                    // Grounded Evidence Points
                    if (msg.evidence.isNotEmpty()) {
                        Spacer(Modifier.height(10.dp))
                        Surface(
                            color = GxSurfaceAlt,
                            shape = GxShapeSm,
                            border = BorderStroke(0.5.dp, GxBorder),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(10.dp)) {
                                Text(
                                    text = "Grounded Threat Indicators:",
                                    color = GxTextHi,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold
                                )
                                Spacer(Modifier.height(4.dp))
                                msg.evidence.forEach { ev ->
                                    Text(
                                        text = "• $ev",
                                        color = GxTextMid,
                                        fontSize = 11.sp
                                    )
                                }
                            }
                        }
                    }

                    // Transparent Agent Investigation Observability Card (Directive 023 §14)
                    msg.agentTrace?.let { trace ->
                        Spacer(Modifier.height(8.dp))
                        Surface(
                            color = GxSurfaceAlt.copy(alpha = 0.7f),
                            shape = GxShapeSm,
                            border = BorderStroke(0.5.dp, GxPrimary.copy(alpha = 0.3f)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(10.dp)) {
                                Text(
                                    text = "Agent Investigation Trace",
                                    color = GxPrimary,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold
                                )
                                Spacer(Modifier.height(4.dp))
                                Text("Observation: ${trace.observationPreview}", color = GxTextMid, fontSize = 10.sp)
                                Text("Tier: ${trace.capabilityTierSummary}", color = GxTextMid, fontSize = 10.sp)
                                Text("Status: ${trace.investigationStatus} | Model: ${trace.modelIdentityAndAvailability}", color = GxTextMid, fontSize = 10.sp)
                                if (trace.rulesVsAgentComparison.isNotBlank()) {
                                    Text(
                                        text = trace.rulesVsAgentComparison,
                                        color = GxTextHi,
                                        fontSize = 10.sp,
                                        fontWeight = FontWeight.SemiBold
                                    )
                                }
                                Text("Trajectory: ${trace.decisionChainSummary}", color = GxTextMid, fontSize = 10.sp)
                                if (trace.timelineSteps.isNotEmpty()) {
                                    Spacer(Modifier.height(3.dp))
                                    Text("Timeline:", color = GxPrimary, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                    trace.timelineSteps.forEach { step ->
                                        Text("  • $step", color = GxTextMid, fontSize = 10.sp)
                                    }
                                }
                                if (trace.recalledIncidents.isNotEmpty()) {
                                    Spacer(Modifier.height(3.dp))
                                    Text("Retrieved Prior Incidents:", color = GxWarning, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                    trace.recalledIncidents.forEach { hint ->
                                        Text("  • ${hint.take(140)}", color = GxWarning, fontSize = 10.sp)
                                    }
                                }
                                if (trace.evidenceItems.isNotEmpty()) {
                                    Spacer(Modifier.height(3.dp))
                                    Text("Registered Evidence:", color = GxTextHi, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                    trace.evidenceItems.forEach { ev ->
                                        Text("  • ${ev.take(140)}", color = GxTextMid, fontSize = 10.sp)
                                    }
                                }
                                if (trace.toolsExecuted.isNotEmpty()) {
                                    Text("Tools: ${trace.toolsExecuted.joinToString("; ")}", color = GxTextMid, fontSize = 10.sp)
                                }
                                Text("Proposal: ${trace.proposedAction} | Policy: ${trace.authorizationStatus}", color = GxTextMid, fontSize = 10.sp)
                                Text("Outcome: ${trace.executionOutcome}", color = GxTextHi, fontSize = 10.sp, fontWeight = FontWeight.Medium)
                                Text("Uncertainty: ${trace.uncertaintySummary}", color = GxTextLo, fontSize = 10.sp)
                                trace.firstRiskyUrl?.let { targetUrl ->
                                    Spacer(Modifier.height(6.dp))
                                    OutlinedButton(
                                        onClick = {
                                            runCatching {
                                                val checkIntent = android.content.Intent(
                                                    android.content.Intent.ACTION_VIEW,
                                                    Uri.parse(targetUrl),
                                                    ctx,
                                                    com.guardian.app.LinkCheckActivity::class.java
                                                )
                                                ctx.startActivity(checkIntent)
                                            }
                                        },
                                        shape = GxShapeSm,
                                        border = BorderStroke(1.dp, GxWarning),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text(
                                            text = "Guard & Inspect Destination: ${targetUrl.take(38)}",
                                            color = GxWarning,
                                            fontSize = 10.sp,
                                            fontWeight = FontWeight.Bold
                                        )
                                    }
                                }
                            }
                        }
                    }
                } else {
                    // 3. Standard Generative Conversational Message
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                Icons.Default.Psychology,
                                contentDescription = null,
                                tint = GxPrimary,
                                modifier = Modifier.size(15.dp)
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = "SuSagi AI",
                                color = GxPrimary,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }

                        IconButton(
                            onClick = {
                                val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                cm.setPrimaryClip(ClipData.newPlainText("SuSagi AI Answer", msg.text))
                                Toast.makeText(ctx, "Copied to clipboard", Toast.LENGTH_SHORT).show()
                            },
                            modifier = Modifier.size(24.dp)
                        ) {
                            Icon(Icons.Default.ContentCopy, contentDescription = "Copy", tint = GxTextLo, modifier = Modifier.size(14.dp))
                        }
                    }

                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = msg.text,
                        color = GxTextHi,
                        fontSize = 14.sp,
                        lineHeight = 20.sp
                    )
                }

                if (msg.isStreaming) {
                    Spacer(Modifier.height(6.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(12.dp),
                            strokeWidth = 1.5.dp,
                            color = GxPrimary
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = "Generating response...",
                            color = GxTextLo,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                }

                // Suggested Next Action Chips
                if (msg.suggestedActions.isNotEmpty()) {
                    Spacer(Modifier.height(12.dp))
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        msg.suggestedActions.forEach { action ->
                            Surface(
                                color = GxPrimary.copy(alpha = 0.08f),
                                shape = GxShapePill,
                                border = BorderStroke(1.dp, GxPrimary.copy(alpha = 0.25f)),
                                modifier = Modifier.clickable { onActionClick(action) }
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Icon(
                                        Icons.Default.CheckCircle,
                                        contentDescription = null,
                                        tint = GxPrimary,
                                        modifier = Modifier.size(12.dp)
                                    )
                                    Spacer(Modifier.width(4.dp))
                                    Text(
                                        text = action,
                                        color = GxPrimary,
                                        fontSize = 11.sp,
                                        fontWeight = FontWeight.Medium
                                    )
                                }
                            }
                        }
                    }
                }

                Spacer(Modifier.height(6.dp))
                Text(
                    text = SimpleDateFormat("hh:mm a", Locale.getDefault()).format(Date(msg.timestamp)),
                    color = GxTextLo,
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    modifier = Modifier.align(Alignment.End)
                )
            }
        }
    }
}

/**
 * Deterministic cybersecurity advisory engine grounded in authoritative rules.
 * Provides complete, high-quality, truthful answers for explicit security queries
 * without requiring LLM weights.
 */
internal suspend fun generateDeterministicGuidance(query: String, context: String?): AssistantMessage {
    val lower = query.lowercase(Locale.ROOT)

    // 1. Check for Educational / Technical Research Query
    if (EducationalContentDetector.isEducationalOrAnalysis(query)) {
        return AssistantMessage(
            isUser = false,
            text = "This text appears to be an educational advisory, cybersecurity awareness article, or technical security research rather than an active attack.\n\n" +
                    "Key Indicators:\n" +
                    "• Contains educational or defensive terminology ('protect against', 'advisory', 'vulnerability', 'researchers found')\n" +
                    "• Does not contain imperative commands demanding money, OTP, or remote software installation\n\n" +
                    "Status: Normal (Low Risk). No defensive action required.",
            threatCategory = "Educational / Security Advisory",
            riskBand = "LOW",
            suggestedActions = listOf(
                "How to report a real scam?",
                "What is Digital Arrest?",
                "Is entering a UPI PIN safe?"
            )
        )
    }

    // 2. Questions about UPI PIN
    if (lower.contains("upi pin") || lower.contains("receive money") || (lower.contains("upi") && lower.contains("safe"))) {
        return AssistantMessage(
            isUser = false,
            text = "CRITICAL UPI SAFETY RULE:\n\n" +
                    "You NEVER need to enter your UPI PIN to receive money or cashback.\n\n" +
                    "Entering your UPI PIN ALWAYS deducts money from your account. Fraudsters frequently send 'Collect Requests' claiming you will receive a refund or lottery prize if you enter your PIN.\n\n" +
                    "What to do:\n" +
                    "1. Immediately decline the collect request in PhonePe, Google Pay, or Paytm.\n" +
                    "2. Never scan a QR code to 'receive' money.\n" +
                    "3. If funds were debited, file a complaint at 1930 within the golden hour.",
            threatCategory = "UPI Reverse Debit Scam Advisory",
            riskBand = "REVIEW",
            suggestedActions = listOf(
                "Explain Digital Arrest",
                "What credentials are safe to share?",
                "Dial Helpline 1930"
            )
        )
    }

    // 3. Questions about Digital Arrest
    if (lower.contains("digital arrest") || (lower.contains("police") && lower.contains("video call")) || lower.contains("cbi") || lower.contains("warrant")) {
        return AssistantMessage(
            isUser = false,
            text = "WHAT YOU MUST KNOW ABOUT 'DIGITAL ARREST':\n\n" +
                    "1. 'Digital Arrest' DOES NOT EXIST in Indian Law. No police department, CBI, ED, or court has legal authority to arrest anyone via video call or telephone.\n" +
                    "2. Law enforcement NEVER asks you to transfer money to a 'Safe Account' or 'Reserve Bank Verification Account' to verify innocence.\n" +
                    "3. Scammers use fake police station backdrops, counterfeit official letters, and psychological intimidation to force victims to isolate themselves.\n\n" +
                    "Defensive Instructions:\n" +
                    "• Hang up immediately. Do not stay on the video call.\n" +
                    "• Inform your family or trusted contacts immediately.\n" +
                    "• Report to the National Cybercrime Helpline by dialing 1930 or online at cybercrime.gov.in.",
            threatCategory = "Digital Arrest Extortion Scheme",
            riskBand = "HIGH",
            suggestedActions = listOf(
                "Report to 1930",
                "Why do scammers ask for Skype?",
                "How to protect my bank account"
            ),
            evidence = listOf(
                "Impersonation of law enforcement (Police/CBI/Customs)",
                "Demand for secret video call confinement",
                "Threat of immediate custody or seizure of assets"
            )
        )
    }

    // 4. Questions about what NOT to share
    if (lower.contains("avoid sharing") || lower.contains("what not to share") || lower.contains("confidential") || lower.contains("credentials")) {
        return AssistantMessage(
            isUser = false,
            text = "NEVER SHARE THE FOLLOWING WITH ANYONE:\n\n" +
                    "• One-Time Passwords (OTPs) – Banks, DISCOMs, or police will NEVER ask for your OTP.\n" +
                    "• UPI PIN or ATM PIN – Never type these anywhere except the official banking keypad.\n" +
                    "• Card CVV & Expiry Date – Needed to authorize transactions on foreign/online gateways.\n" +
                    "• Screen Sharing Access – Never install AnyDesk, TeamViewer, or RustDesk on caller request.\n" +
                    "• Net Banking Passwords – Your bank branch manager cannot ask for this.\n\n" +
                    "Remember: Legitimate institutions already know your account details; they do not call you to ask for verification secrets.",
            threatCategory = "Credential Protection Guidance",
            riskBand = "LOW",
            suggestedActions = listOf(
                "How do scammers steal OTPs?",
                "What is AnyDesk scam?",
                "Check a suspicious message"
            )
        )
    }

    // 5. Evaluate with Astra Dedicated Security Classifier & SafetyBarrier
    val finding = com.susagi.intelligence.AstraDedicatedSecurityClassifier.classify(query)
    val barrier = SafetyBarrier.analyze(null, query)
    val keywordReport = KeywordScorer.score(query)

    val isScam = finding.confidenceStatus == "CONFIRMED_HIGH" || barrier.risk == Risk.HIGH || keywordReport.riskScore >= 60
    val isCaution = finding.confidenceStatus == "CAUTION_REVIEW" || barrier.risk == Risk.REVIEW || keywordReport.riskScore in 30..59

    val band = when {
        isScam -> "HIGH"
        isCaution -> "REVIEW"
        else -> "LOW"
    }

    val explanation = when {
        isScam -> buildString {
            appendLine("🚨 High Risk Cybersecurity Threat Detected!")
            appendLine()
            appendLine("• Category: ${finding.threatCategory}")
            if (finding.claimedAuthority != "None" && finding.claimedAuthority != "Unverified Senders") {
                appendLine("• Claimed Authority: ${finding.claimedAuthority}")
            }
            if (finding.coercionIndicators.isNotEmpty()) {
                appendLine("• Coercion Tactics: ${finding.coercionIndicators.joinToString("; ")}")
            }
            appendLine("• Requested Action: ${finding.requestedAction}")
            if (finding.credentialRequest) {
                appendLine("• Credential Demand: Flagged (Requests sensitive OTP/PIN/Password)")
            }
            if (finding.paymentRequest) {
                appendLine("• Payment Demand: Flagged (Urgent monetary transfer requested)")
            }
            appendLine()
            appendLine("🛡️ What You Must Avoid:")
            appendLine("1. DO NOT transfer funds or approve UPI collect requests.")
            appendLine("2. DO NOT disclose OTPs, card numbers, or passwords.")
            appendLine("3. DO NOT install remote desktop apps (AnyDesk, TeamViewer).")
            appendLine()
            appendLine("📞 Safe Next Steps: Disconnect immediately. File a complaint by dialing 1930 (National Cybercrime Reporting Helpline) or report at cybercrime.gov.in.")
        }
        isCaution -> buildString {
            appendLine("⚠️ Caution Advised: Needs Review")
            appendLine()
            appendLine("This message contains keywords often used in high-pressure solicitations or unverified alerts.")
            if (finding.coercionIndicators.isNotEmpty()) {
                appendLine("• Noted signals: ${finding.coercionIndicators.joinToString("; ")}")
            }
            appendLine("• Action Requested: ${finding.requestedAction}")
            appendLine()
            appendLine("Recommendation: Verify the sender through official channels before sharing information or taking action.")
        }
        else -> "✅ Analysis Complete: No Active Threats Identified.\n\n" +
                "This input does not match known digital arrest, electricity cutoff, fake KYC, or UPI collect trap patterns. However, always verify unexpected senders before taking action."
    }

    val actions = when {
        isScam -> listOf("Do not reply or click", "Dial 1930", "Report on cybercrime.gov.in")
        isCaution -> listOf("Verify sender independently", "Do not share passwords", "Check official app")
        else -> listOf("Check another message", "What to avoid sharing", "Is UPI PIN safe?")
    }

    val combinedEvidence = (finding.evidence + barrier.evidence.map { it.id.explanation } + keywordReport.highlightedPhrases).distinct()

    return AssistantMessage(
        isUser = false,
        text = explanation,
        threatCategory = if (isScam) finding.threatCategory else null,
        riskBand = band,
        evidence = combinedEvidence.ifEmpty { listOf("No anomalous indicators detected") },
        suggestedActions = actions
    )
}
