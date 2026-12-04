package com.susagi.agent.orchestration

import android.content.Context
import com.susagi.agent.contracts.AgentModelClient
import com.susagi.agent.contracts.EdgeInferenceAgentModelAdapter
import com.susagi.agent.contracts.InferenceStatus
import com.susagi.agent.contracts.ModelOriginClassification
import com.susagi.agent.knowledge.CybersecKnowledgeRetriever
import com.susagi.agent.memory.SessionTurnMemory
import com.susagi.agent.memory.SgiMemorySystem
import com.susagi.agent.policy.AuthorizationContext
import com.susagi.agent.policy.DestinationActionState
import com.susagi.agent.policy.ProtectedNavigationDispatcher
import com.susagi.agent.routing.IntelligenceModeRouter
import com.susagi.agent.routing.SgiExecutionMode
import com.susagi.agent.routing.SgiRuntimeLifecycleState
import com.susagi.agent.tools.SecurityToolRegistry
import com.susagi.correlation.LightweightThreatGraph
import com.susagi.edgeai.ExecuTorchLlamaEngine
import com.susagi.edgeai.ModelManager
import com.susagi.history.IncidentHistoryStore
import com.susagi.intelligence.CanonicalInputType
import com.susagi.intelligence.GuardianToolRouter
import com.susagi.policy.CommunicationExecutionGateway
import com.susagi.policy.RtcAndAlertGatewayAdapter
import com.susagi.safety.Risk
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.UUID

data class SgiRuntimeUiStatus(
    val initialized: Boolean = false,
    val executionMode: SgiExecutionMode = SgiExecutionMode.FAST_PROTECTION,
    val lifecycleState: SgiRuntimeLifecycleState = SgiRuntimeLifecycleState.CONFIGURED,
    val modelOrigin: ModelOriginClassification = ModelOriginClassification.DETERMINISTIC_FALLBACK,
    val modelId: String = "UNPROVISIONED",
    val modelReady: Boolean = false,
    val degradedActive: Boolean = false,
    val queueDepth: Int = 0,
    val droppedObservations: Int = 0,
    val lastLatencyMs: Long = 0L,
    val peakHeapUsedMb: Long = 0L,
    val totalInvestigations: Int = 0,
    val lastActionState: DestinationActionState? = null,
    val lastIncidentSummary: String = "Deterministic offline guardian active."
)

/**
 * Single canonical process-level SGI runtime (Directive 020 §4, §29, §30, §32):
 * - Owns shared [ModelManager], [ExecuTorchLlamaEngine], [SgiMemorySystem], [LightweightThreatGraph],
 *   [SgiProactiveScheduler], [ProtectedNavigationDispatcher], and [GuardianAgentOrchestrator].
 * - Avoids duplicating heavy native/model managers across Compose UI screens.
 * - Tracks live execution telemetry, peak heap, latency, and release hooks for resource hygiene.
 */
object SgiGuardianRuntime {
    private val runtimeScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    val memorySystem: SgiMemorySystem = SgiMemorySystem()
    val threatGraph: LightweightThreatGraph = LightweightThreatGraph()
    val scheduler: SgiProactiveScheduler = SgiProactiveScheduler()

    private val _recentTraces = MutableStateFlow<List<AgentExecutionTrace>>(emptyList())
    val recentTraces: StateFlow<List<AgentExecutionTrace>> = _recentTraces.asStateFlow()

    private val _runtimeStatus = MutableStateFlow(SgiRuntimeUiStatus())
    val runtimeStatus: StateFlow<SgiRuntimeUiStatus> = _runtimeStatus.asStateFlow()

    @Volatile
    private var sharedModelManager: ModelManager? = null

    @Volatile
    private var sharedLlamaEngine: ExecuTorchLlamaEngine? = null

    @Volatile
    private var sharedDispatcher: ProtectedNavigationDispatcher? = null

    @Volatile
    private var sharedHistoryStore: IncidentHistoryStore? = null

    @Volatile
    private var sharedKnowledgeRetriever: CybersecKnowledgeRetriever? = null

    @Volatile
    private var orchestratorInstance: GuardianAgentOrchestrator? = null

    @Volatile
    private var communicationGateway: CommunicationExecutionGateway = RtcAndAlertGatewayAdapter()

    @Volatile
    private var peakHeapUsedMb: Long = 0L

    private val initLock = Any()

    fun getModelManager(context: Context): ModelManager {
        return sharedModelManager ?: synchronized(initLock) {
            sharedModelManager ?: ModelManager(context.applicationContext).also { sharedModelManager = it }
        }
    }

    fun getLlamaEngine(context: Context): ExecuTorchLlamaEngine {
        return sharedLlamaEngine ?: synchronized(initLock) {
            sharedLlamaEngine ?: ExecuTorchLlamaEngine(
                context.applicationContext,
                getModelManager(context.applicationContext)
            ).also { sharedLlamaEngine = it }
        }
    }

    fun getNavigationDispatcher(context: Context? = null): ProtectedNavigationDispatcher {
        val current = sharedDispatcher
        if (current != null) return current
        return synchronized(initLock) {
            sharedDispatcher ?: ProtectedNavigationDispatcher(context?.applicationContext).also {
                sharedDispatcher = it
            }
        }
    }

    fun getCommunicationGateway(): CommunicationExecutionGateway = communicationGateway

    fun attachCommunicationGateway(gateway: CommunicationExecutionGateway) {
        communicationGateway = gateway
    }

    fun getOrchestrator(
        context: Context? = null,
        modelClient: AgentModelClient? = null
    ): GuardianAgentOrchestrator {
        synchronized(initLock) {
            val existing = orchestratorInstance
            if (existing != null && modelClient == null) {
                refreshStatusLocked(null)
                return existing
            }

            val appCtx = context?.applicationContext
            val store = sharedHistoryStore ?: appCtx?.let {
                runCatching { IncidentHistoryStore.getInstance(it) }.getOrNull().also { s -> sharedHistoryStore = s }
            }
            val kb = sharedKnowledgeRetriever ?: CybersecKnowledgeRetriever(appCtx).also { sharedKnowledgeRetriever = it }
            val toolRouter = GuardianToolRouter(store)
            val dispatcher = getNavigationDispatcher(appCtx)
            val resolvedClient = modelClient ?: EdgeInferenceAgentModelAdapter(
                appCtx?.let { getLlamaEngine(it) }
            )
            val orch = GuardianAgentOrchestrator(
                modelClient = resolvedClient,
                toolRegistry = SecurityToolRegistry(toolRouter, kb, store),
                knowledgeRetriever = kb,
                incidentHistoryStore = store,
                navigationExecutor = dispatcher,
                memorySystem = memorySystem,
                threatGraph = threatGraph
            )
            if (orchestratorInstance == null) {
                orchestratorInstance = orch
                scheduler.startWorker(orch, runtimeScope) { _, trace ->
                    synchronized(initLock) {
                        _recentTraces.value = (listOf(trace) + _recentTraces.value).take(24)
                        refreshStatusLocked(trace)
                    }
                }
            }
            refreshStatusLocked(null)
            return orch
        }
    }

    /**
     * Releases native/heavy resources and resets cached runtime handles cleanly (Directive 020 §30).
     */
    fun releaseResources() {
        synchronized(initLock) {
            scheduler.stopWorker()
            runCatching { sharedLlamaEngine?.close() }
            sharedLlamaEngine = null
            sharedModelManager = null
            orchestratorInstance = null
            _runtimeStatus.value = _runtimeStatus.value.copy(
                initialized = false,
                lifecycleState = SgiRuntimeLifecycleState.CONFIGURED,
                modelReady = false
            )
        }
    }

    private fun refreshStatusLocked(latestTrace: AgentExecutionTrace?) {
        val rt = Runtime.getRuntime()
        val usedMb = ((rt.totalMemory() - rt.freeMemory()).coerceAtLeast(0L)) / (1024L * 1024L)
        if (usedMb > peakHeapUsedMb) peakHeapUsedMb = usedMb

        val tel = scheduler.telemetry()
        val llamaReady = sharedLlamaEngine?.isReady == true
        val prev = _runtimeStatus.value
        val modelOrigin = when {
            latestTrace != null && latestTrace.inferenceStatus == InferenceStatus.READY -> latestTrace.routingDecision.mode.let {
                if (it == SgiExecutionMode.ADVANCED_INTELLIGENCE) ModelOriginClassification.REMOTE_REFERENCE
                else ModelOriginClassification.PRETRAINED_REFERENCE
            }
            llamaReady -> ModelOriginClassification.NATIVE_RUNTIME_VERIFIED
            else -> ModelOriginClassification.DETERMINISTIC_FALLBACK
        }

        _runtimeStatus.value = prev.copy(
            initialized = orchestratorInstance != null,
            executionMode = latestTrace?.routingDecision?.mode ?: prev.executionMode,
            lifecycleState = IntelligenceModeRouter.currentLifecycleState(),
            modelOrigin = modelOrigin,
            modelId = latestTrace?.aiModelUsed ?: (if (llamaReady) "ExecuTorch-Llama-3.2" else "Deterministic-Shield"),
            modelReady = llamaReady || latestTrace?.inferenceStatus == InferenceStatus.READY,
            degradedActive = tel.degradedIntelligenceActive,
            queueDepth = tel.queueDepth,
            droppedObservations = tel.droppedObservations,
            lastLatencyMs = tel.lastLatencyMs,
            peakHeapUsedMb = peakHeapUsedMb,
            totalInvestigations = if (latestTrace != null) prev.totalInvestigations + 1 else prev.totalInvestigations,
            lastActionState = latestTrace?.destinationRecords?.firstOrNull()?.state ?: prev.lastActionState,
            lastIncidentSummary = latestTrace?.canonicalAssessment?.threatCategory ?: prev.lastIncidentSummary
        )
    }

    fun submitInputObservation(
        context: Context?,
        triggerType: ProactiveTriggerType,
        inputChannel: CanonicalInputType,
        rawContent: String,
        source: String,
        sessionId: String = "global-shield-${UUID.randomUUID().toString().take(6)}",
        extractedUrls: List<String> = emptyList(),
        extractedVpa: String? = null,
        language: String = "en",
        priority: SchedulerPriority = SchedulerPriority.CRITICAL_INVESTIGATION,
        authorizationContext: AuthorizationContext = AuthorizationContext(
            explicitOwnerConsent = true,
            protectionSettingEnabled = true,
            sessionActive = true
        )
    ): ScheduledObservationTask? {
        if (rawContent.isBlank()) return null
        getOrchestrator(context)
        val obs = SecurityObservation(
            sessionId = sessionId,
            inputChannel = inputChannel,
            source = source,
            language = language,
            rawContent = rawContent.take(8192),
            extractedUrls = extractedUrls,
            extractedVpa = extractedVpa,
            authorizationContext = authorizationContext
        )
        return scheduler.submitObservation(triggerType, obs, priority)
    }

    fun submitTranscriptEvent(
        context: Context?,
        sessionId: String,
        speaker: String,
        utterance: String,
        language: String = "en",
        recentWindow: List<String> = emptyList(),
        observedRisk: Risk = Risk.UNKNOWN
    ): ScheduledObservationTask? {
        if (utterance.isBlank()) return null
        getOrchestrator(context)
        memorySystem.appendSessionTurn(
            SessionTurnMemory(
                sessionId = sessionId,
                speaker = speaker,
                redactedUtterance = utterance,
                timestampMs = System.currentTimeMillis(),
                observedRiskBand = observedRisk.name
            )
        )
        val obs = SecurityObservation(
            sessionId = sessionId,
            inputChannel = CanonicalInputType.CALL_TRANSCRIPT,
            source = "live_call_$speaker",
            language = language,
            rawContent = utterance.take(4096),
            conversationContext = recentWindow.takeLast(6),
            authorizationContext = AuthorizationContext(
                explicitOwnerConsent = true,
                protectionSettingEnabled = true,
                sessionActive = true
            )
        )
        return scheduler.submitObservation(
            triggerType = ProactiveTriggerType.TRANSCRIPT_EVENT,
            observation = obs,
            priority = SchedulerPriority.TRANSCRIPT_EVENT
        )
    }

    fun endCallSession(sessionId: String) {
        scheduler.cancelSession(sessionId)
        memorySystem.closeSessionAndPurge(sessionId)
    }
}
