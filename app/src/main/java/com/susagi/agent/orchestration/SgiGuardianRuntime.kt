package com.susagi.agent.orchestration

import android.content.Context
import com.susagi.agent.contracts.AgentModelClient
import com.susagi.agent.contracts.EdgeInferenceAgentModelAdapter
import com.susagi.agent.knowledge.CybersecKnowledgeRetriever
import com.susagi.agent.memory.SessionTurnMemory
import com.susagi.agent.memory.SgiMemorySystem
import com.susagi.agent.policy.AuthorizationContext
import com.susagi.agent.policy.ProtectedNavigationDispatcher
import com.susagi.agent.tools.SecurityToolRegistry
import com.susagi.correlation.LightweightThreatGraph
import com.susagi.history.IncidentHistoryStore
import com.susagi.intelligence.CanonicalInputType
import com.susagi.intelligence.GuardianToolRouter
import com.susagi.safety.Risk
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Unified process-level SGI runtime connecting production inputs (`LinkCheck`, `QrScanner`, `NotificationScanner`,
 * `SuSagiAssistant`, and live `TranscriptMerger`) through a single shared [SgiMemorySystem],
 * [LightweightThreatGraph], [SgiProactiveScheduler], and [GuardianAgentOrchestrator] (Directive 019 §3, §9).
 */
object SgiGuardianRuntime {
    private val runtimeScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    val memorySystem: SgiMemorySystem = SgiMemorySystem()
    val threatGraph: LightweightThreatGraph = LightweightThreatGraph()
    val scheduler: SgiProactiveScheduler = SgiProactiveScheduler()

    private val _recentTraces = MutableStateFlow<List<AgentExecutionTrace>>(emptyList())
    val recentTraces: StateFlow<List<AgentExecutionTrace>> = _recentTraces.asStateFlow()

    @Volatile
    private var orchestratorInstance: GuardianAgentOrchestrator? = null

    private val initLock = Any()

    fun getOrchestrator(
        context: Context? = null,
        modelClient: AgentModelClient? = null
    ): GuardianAgentOrchestrator {
        synchronized(initLock) {
            val existing = orchestratorInstance
            if (existing != null && modelClient == null) return existing

            val appCtx = context?.applicationContext
            val store = appCtx?.let {
                runCatching { IncidentHistoryStore.getInstance(it) }.getOrNull()
            }
            val kb = CybersecKnowledgeRetriever(appCtx)
            val toolRouter = GuardianToolRouter(store)
            val dispatcher = ProtectedNavigationDispatcher(appCtx)
            val orch = GuardianAgentOrchestrator(
                modelClient = modelClient ?: EdgeInferenceAgentModelAdapter(null),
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
                    }
                }
            }
            return orch
        }
    }

    fun submitInputObservation(
        context: Context?,
        triggerType: ProactiveTriggerType,
        inputChannel: CanonicalInputType,
        rawContent: String,
        source: String,
        sessionId: String = "global-shield",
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
            rawContent = rawContent,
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
            rawContent = utterance,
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
