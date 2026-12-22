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
import com.susagi.edgeai.ManifestActivationStatus
import com.susagi.edgeai.ModelHandoverVerifier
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
import kotlinx.coroutines.launch
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.UUID
import java.util.concurrent.atomic.AtomicLong

/**
 * Explicit model readiness stages (Directive 021 §7):
 * Never collapses file discovery or LlmModule initialization into INFERENCE_SMOKE_VERIFIED.
 */
enum class ModelReadinessStage {
    MODEL_UNPROVISIONED,
    ARTIFACT_VALIDATED,
    RUNTIME_LOADING,
    RUNTIME_INITIALIZED,
    INFERENCE_SMOKE_VERIFIED,
    AGENTIC_INFERENCE_VERIFIED,
    FINE_TUNED_MODEL_VERIFIED,
    DEGRADED,
    FAILED
}

data class TrustedSessionRecord(
    val sessionId: String,
    val participantConsentGranted: Boolean,
    val isCallSession: Boolean,
    val active: Boolean = true,
    val revoked: Boolean = false,
    val createdAtMs: Long = System.currentTimeMillis()
)

enum class CapabilityTierLabel {
    DETERMINISTIC_PROTECTION,
    CONTROLLED_AGENTIC_DEMO,
    GENUINE_REMOTE_RESEARCH_INFERENCE,
    GENUINE_NATIVE_INFERENCE,
    UNAVAILABLE_NATIVE_INTELLIGENCE
}

/**
 * Explicit separation between offline native ExecuTorch execution (Mode A)
 * and authenticated hosted research TLS serving (Mode B) (Directive 014 Phase 5).
 */
enum class GuardianOperatingMode {
    NATIVE_ON_DEVICE,
    HOSTED_RESEARCH
}

enum class NeuralAiConnectionState(val label: String) {
    AI_CONNECTING("AI CONNECTING"),
    NEURAL_AI_CONNECTED("NEURAL AI CONNECTED"),
    FAST_SCREENING_ONLY("FAST SCREENING ONLY"),
    AI_UNAVAILABLE("AI UNAVAILABLE"),
    AI_CONNECTION_FAILED("AI CONNECTION FAILED")
}

data class SgiRuntimeUiStatus(
    val initialized: Boolean = false,
    val hasApplicationContext: Boolean = false,
    val operatingMode: GuardianOperatingMode = GuardianOperatingMode.NATIVE_ON_DEVICE,
    val executionMode: SgiExecutionMode = SgiExecutionMode.FAST_PROTECTION,
    val lifecycleState: SgiRuntimeLifecycleState = SgiRuntimeLifecycleState.CONFIGURED,
    val readinessStage: ModelReadinessStage = ModelReadinessStage.MODEL_UNPROVISIONED,
    val nativeLifecycleState: ModelManager.ModelLifecycleState = ModelManager.ModelLifecycleState.NOT_INSTALLED,
    val nativeModelIdentity: String = "Native Model Not Installed",
    val nativeSha256Short: String = "",
    val hostedStatusLabel: String = "Hosted Research: Not Connected",
    val hostedAdapterVerified: Boolean = false,
    val neuralAiConnectionState: NeuralAiConnectionState = NeuralAiConnectionState.FAST_SCREENING_ONLY,
    val neuralAiStateDetail: String = "Fast deterministic screening active (no neural model connected).",
    val modelOrigin: ModelOriginClassification = ModelOriginClassification.DETERMINISTIC_FALLBACK,
    val modelId: String = "Deterministic-Shield",
    val modelReady: Boolean = false,
    val degradedActive: Boolean = false,
    val queueDepth: Int = 0,
    val droppedObservations: Int = 0,
    val lastLatencyMs: Long = 0L,
    val peakHeapUsedMb: Long = 0L,
    val totalInvestigations: Int = 0,
    val lastActionState: DestinationActionState? = null,
    val lastIncidentSummary: String = "Deterministic offline guardian active.",
    val activeEpoch: Long = 0L,
    val communicationExecutorsAttached: Boolean = false,
    val capabilityTierLabel: CapabilityTierLabel = CapabilityTierLabel.DETERMINISTIC_PROTECTION,
    val commsServicesStatus: String = "UNCONFIGURED_COMMUNICATION_SERVICES"
)

/**
 * Single canonical process-level SGI runtime (Directive 020 §4 / Directive 021 §§4, 7, 12):
 * - Owns shared [ModelManager], [ExecuTorchLlamaEngine], [SgiMemorySystem], [LightweightThreatGraph],
 *   [SgiProactiveScheduler], [ProtectedNavigationDispatcher], and [GuardianAgentOrchestrator].
 * - Resolves granular permissions strictly from verified preferences & Android Context settings
 *   (ZERO permissive `explicitOwnerConsent = true` defaults on observation ingestion).
 * - Tracks active & revoked sessions + generation epochs cleanly across context upgrades & model swaps.
 */
object SgiGuardianRuntime {
    private val runtimeScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    val memorySystem: SgiMemorySystem = SgiMemorySystem()
    val threatGraph: LightweightThreatGraph = LightweightThreatGraph()
    val scheduler: SgiProactiveScheduler = SgiProactiveScheduler()

    val realTimeCoordinator: RealTimeProtectionCoordinator by lazy {
        RealTimeProtectionCoordinator(
            memorySystem = memorySystem,
            threatGraph = threatGraph,
            scheduler = scheduler,
            orchestratorProvider = { ctx -> getOrchestrator(ctx) },
            sessionActiveCheck = { sessId -> isSessionActive(sessId) },
            revokedCheck = { sessId -> isSubjectRevoked("", sessId, "") },
            scope = runtimeScope
        )
    }

    val layeredTelemetry: StateFlow<RealTimeProtectionTelemetry>
        get() = realTimeCoordinator.telemetry

    private val _recentTraces = MutableStateFlow<List<AgentExecutionTrace>>(emptyList())
    val recentTraces: StateFlow<List<AgentExecutionTrace>> = _recentTraces.asStateFlow()

    private val _runtimeStatus = MutableStateFlow(SgiRuntimeUiStatus())
    val runtimeStatus: StateFlow<SgiRuntimeUiStatus> = _runtimeStatus.asStateFlow()

    private val _operatingMode = MutableStateFlow(GuardianOperatingMode.NATIVE_ON_DEVICE)
    val operatingMode: StateFlow<GuardianOperatingMode> = _operatingMode.asStateFlow()

    private val _persistedSummaries = MutableStateFlow<List<String>>(emptyList())
    val persistedSummaries: StateFlow<List<String>> = _persistedSummaries.asStateFlow()

    private val _assistantAutoOpenRequested = MutableStateFlow(false)
    val assistantAutoOpenRequested: StateFlow<Boolean> = _assistantAutoOpenRequested.asStateFlow()

    @Volatile
    private var persistenceRestoredForProcess: Boolean = false

    @Volatile
    private var persistedAppContext: Context? = null

    @Volatile
    private var customRemoteDeadlineMs: Long = 180_000L

    fun setAssistantAutoOpenForUi(open: Boolean) {
        _assistantAutoOpenRequested.value = open
    }

    /**
     * Derives the genuinely executed model provenance for TrustLedger and UI displays.
     * Never attributes a preferred/fallback model capability when deterministic screening ran.
     */
    fun resolveExecutedModelIdentity(
        trace: AgentExecutionTrace,
        clientOrigin: ModelOriginClassification? = null
    ): String {
        if (trace.modelOutputDiscarded) {
            return "DETERMINISTIC_FALLBACK (MODEL_OUTPUT_DISCARDED)"
        }
        val tel = trace.inferenceTelemetry
        if (tel?.isGenuineModelExecution != true) {
            return when (trace.inferenceStatus) {
                InferenceStatus.UNAVAILABLE, InferenceStatus.TIMEOUT, InferenceStatus.MALFORMED_OUTPUT ->
                    "OFFLINE_DETERMINISTIC (INFERENCE_${trace.inferenceStatus.name})"
                InferenceStatus.DEGRADED -> "OFFLINE_DETERMINISTIC (DEGRADED)"
                else -> "OFFLINE_DETERMINISTIC"
            }
        }
        val rawName = tel.modelArtifactId.takeIf { it.isNotBlank() && it != "none" }
            ?: trace.aiModelUsed.takeIf { it.isNotBlank() }
            ?: "NEURAL_MODEL"
        val isHybrid = trace.deterministicBaselineAssessment != null &&
            trace.canonicalAssessment.explanationSource.contains("DETERMINISTIC", ignoreCase = true)
        val effectiveOrigin = clientOrigin ?: _runtimeStatus.value.modelOrigin
        val prefix = when {
            effectiveOrigin == ModelOriginClassification.REMOTE_REFERENCE ->
                if (isHybrid) "HYBRID_HOSTED_NEURAL" else "HOSTED_NEURAL"
            tel.isNativeExecutionVerifiedForRequest() || effectiveOrigin == ModelOriginClassification.NATIVE_RUNTIME_VERIFIED ->
                if (isHybrid) "HYBRID_NATIVE_NEURAL" else "NATIVE_NEURAL"
            else ->
                if (isHybrid) "HYBRID_NEURAL" else "NEURAL_AI"
        }
        return "$prefix:$rawName"
    }

    fun formatHumanModelProvenance(rawIdentity: String): String {
        val id = rawIdentity.trim()
        return when {
            id.isBlank() || id == "OFFLINE_DETERMINISTIC" || id == "Deterministic-Shield" ->
                "Deterministic Screening (no neural model executed)"
            id.startsWith("OFFLINE_DETERMINISTIC (") ->
                "Deterministic Screening — neural inference unavailable"
            id.startsWith("DETERMINISTIC_FALLBACK") ->
                "Deterministic Fallback (neural output discarded or unavailable)"
            id.startsWith("HYBRID_HOSTED_NEURAL:") ->
                "Hybrid Assessment — Hosted Neural AI + Deterministic Rules (${id.removePrefix("HYBRID_HOSTED_NEURAL:")})"
            id.startsWith("HOSTED_NEURAL:") ->
                "Hosted Neural AI (Research Mode — ${id.removePrefix("HOSTED_NEURAL:")})"
            id.startsWith("HYBRID_NATIVE_NEURAL:") ->
                "Hybrid Assessment — Native On-Device AI + Deterministic Rules (${id.removePrefix("HYBRID_NATIVE_NEURAL:")})"
            id.startsWith("NATIVE_NEURAL:") ->
                "Native On-Device Neural AI (${id.removePrefix("NATIVE_NEURAL:")})"
            id.startsWith("HYBRID_NEURAL:") ->
                "Hybrid Assessment (${id.removePrefix("HYBRID_NEURAL:")})"
            id.startsWith("NEURAL_AI:") ->
                "Neural AI (${id.removePrefix("NEURAL_AI:")})"
            id == "DEMO_SYNTHETIC_FIXTURE" ->
                "Synthetic Demo Fixture (isolated sandbox)"
            id.equals("llama_3_2_1b_spinquant", ignoreCase = true) ->
                "Legacy record (unverified fallback label — deterministic check likely ran)"
            else -> id
        }
    }

    fun recordDirectInvestigationTrace(trace: AgentExecutionTrace) {
        synchronized(initLock) {
            if (isSubjectRevoked(trace.incidentId, trace.observation.sessionId)) return
            val origin = customModelClient?.capability?.originClassification
            recordTraceLocked(
                trace = trace,
                preferredModelId = resolveExecutedModelIdentity(trace, origin)
            )
        }
    }

    private fun recordTraceLocked(trace: AgentExecutionTrace, preferredModelId: String?) {
        if (_recentTraces.value.any { it.incidentId == trace.incidentId }) return
        if (trace.isAgenticVerified() && !preferredModelId.isNullOrBlank() &&
            !preferredModelId.startsWith("OFFLINE_DETERMINISTIC") &&
            !preferredModelId.startsWith("DETERMINISTIC_FALLBACK")
        ) {
            lastAgenticVerifiedModelId = preferredModelId
        }
        _recentTraces.value = (listOf(trace) + _recentTraces.value).take(24)
        persistTraceSummaryLocked(trace)
        refreshStatusLocked(trace)
        val tlIncId = trace.observation.sessionId.ifBlank { trace.incidentId }
        val tlModel = preferredModelId?.takeIf { it.isNotBlank() } ?: resolveExecutedModelIdentity(trace)
        val tlRisk = com.susagi.trustledger.TrustLedgerCanonicalizer.normalizeRiskBand(trace.canonicalAssessment.riskBand.name)
        val tlEvRefs = trace.registeredEvidence.map { it.evidenceId }
        val catClean = com.susagi.trustledger.TrustLedgerCanonicalizer.sanitizeFreeField(
            trace.canonicalAssessment.threatCategory.ifBlank { "UNSPECIFIED" }, 48
        )
        if (trace.toolCallsExecuted.isNotEmpty()) {
            com.susagi.trustledger.TrustLedgerRecorder.recordAsync(
                context = persistedAppContext,
                incidentId = tlIncId,
                sessionId = trace.observation.sessionId,
                eventType = com.susagi.trustledger.TrustLedgerEventType.TOOL_EXECUTED,
                actor = "GuardianAgentOrchestrator",
                modelIdentity = tlModel,
                riskBand = tlRisk,
                summary = "Executed tools (${trace.toolCallsExecuted.size}): ${trace.toolCallsExecuted.joinToString(",") { it.toolId }}",
                evidenceRefs = tlEvRefs
            )
        }
        com.susagi.trustledger.TrustLedgerRecorder.recordAsync(
            context = persistedAppContext,
            incidentId = tlIncId,
            sessionId = trace.observation.sessionId,
            eventType = com.susagi.trustledger.TrustLedgerEventType.AI_ASSESSMENT,
            actor = "SgiGuardianRuntime",
            modelIdentity = tlModel,
            riskBand = tlRisk,
            summary = "stage=DECISION_RECORDED risk=$tlRisk category=$catClean source=${trace.canonicalAssessment.explanationSource} evidence=${tlEvRefs.size}",
            evidenceRefs = tlEvRefs
        )
        if (tlRisk != "LOW" || trace.canonicalAssessment.recommendedProtectiveAction != com.susagi.intelligence.ProtectiveActionRecommendation.ALLOW_WITH_GUIDANCE) {
            val rawAct = trace.rawProposedProtectiveAction?.takeIf { it.isNotBlank() }
            val normAct = trace.proposedProtectiveAction?.takeIf { it.isNotBlank() }
                ?: trace.canonicalAssessment.recommendedProtectiveAction.name
            val actionNote = if (!rawAct.isNullOrBlank() && rawAct != normAct) {
                "rawAction=$rawAct normalizedAction=$normAct policyAction=${trace.canonicalAssessment.recommendedProtectiveAction.name}"
            } else {
                "action=${trace.canonicalAssessment.recommendedProtectiveAction.name}"
            }
            val authState = trace.communicationAuthorization?.let { if (it.authorized) "AUTHORIZED" else "DENIED(${it.reason})" } ?: "RECOMMENDATION_ONLY"
            val execState = trace.communicationExecutionOutcome?.rtcMediaStatus?.name ?: "NOT_EXECUTED"
            com.susagi.trustledger.TrustLedgerRecorder.recordAsync(
                context = persistedAppContext,
                incidentId = tlIncId,
                sessionId = trace.observation.sessionId,
                eventType = com.susagi.trustledger.TrustLedgerEventType.WARNING_PRESENTED,
                actor = "SgiGuardianRuntime",
                modelIdentity = tlModel,
                riskBand = tlRisk,
                summary = "stage=PROTECTIVE_ACTION_PROPOSED $actionNote policy=$authState exec=$execState risk=$tlRisk",
                evidenceRefs = tlEvRefs
            )
        }
    }

    private val activeSessions = mutableMapOf<String, TrustedSessionRecord>()
    private val revokedSubjects = mutableSetOf<String>()
    private val generationEpoch = AtomicLong(0L)

    @Volatile
    private var globalPermissionsRevoked: Boolean = false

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
    private var orchestratorHasAppContext: Boolean = false

    @Volatile
    private var customModelClient: AgentModelClient? = null

    @Volatile
    private var hostedResearchClient: com.susagi.agent.contracts.RemoteReferenceAgentModelClient? = null

    @Volatile
    private var lastSmokeVerifiedModelId: String? = null

    @Volatile
    private var lastAgenticVerifiedModelId: String? = null

    @Volatile
    private var communicationGateway: CommunicationExecutionGateway = defaultGatewayAdapter()

    @Volatile
    private var executorsAttachedFlag: Boolean = false

    @Volatile
    private var peakHeapUsedMb: Long = 0L

    private val initLock = Any()

    private fun defaultGatewayAdapter(): CommunicationExecutionGateway = RtcAndAlertGatewayAdapter(
        sessionActiveCheck = { sessId -> isSessionActive(sessId) },
        revokedCheck = { incId, sessId, target -> isSubjectRevoked(incId, sessId, target) }
    )

    fun registerCallSession(sessionId: String, participantConsentGranted: Boolean) {
        if (sessionId.isBlank()) return
        synchronized(initLock) {
            revokedSubjects.remove(sessionId)
            activeSessions[sessionId] = TrustedSessionRecord(
                sessionId = sessionId,
                participantConsentGranted = participantConsentGranted,
                isCallSession = true,
                active = true,
                revoked = false
            )
        }
    }

    fun isSessionActive(sessionId: String): Boolean = synchronized(initLock) {
        val rec = activeSessions[sessionId]
        if (rec != null) rec.active && !rec.revoked && !globalPermissionsRevoked
        else !globalPermissionsRevoked && sessionId !in revokedSubjects
    }

    fun isSubjectRevoked(incidentId: String, sessionId: String, target: String = ""): Boolean = synchronized(initLock) {
        globalPermissionsRevoked ||
            activeSessions[sessionId]?.revoked == true ||
            sessionId in revokedSubjects ||
            incidentId in revokedSubjects ||
            (target.isNotBlank() && target in revokedSubjects)
    }

    /**
     * Revokes active session or global autonomous protection consent immediately at runtime & execution time.
     */
    fun revokeSessionConsent(sessionId: String) {
        synchronized(initLock) {
            revokedSubjects.add(sessionId)
            activeSessions[sessionId] = activeSessions[sessionId]?.copy(active = false, revoked = true)
                ?: TrustedSessionRecord(sessionId, participantConsentGranted = false, isCallSession = false, active = false, revoked = true)
        }
        scheduler.cancelSession(sessionId)
        memorySystem.closeSessionAndPurge(sessionId)
    }

    fun revokeAllAutonomousPermissions() {
        synchronized(initLock) {
            globalPermissionsRevoked = true
            generationEpoch.incrementAndGet()
            activeSessions.keys.toList().forEach { sid ->
                activeSessions[sid] = activeSessions[sid]!!.copy(active = false, revoked = true)
                scheduler.cancelSession(sid)
            }
        }
    }

    fun restoreOwnerConsentDefaultsForTestOrSettings() {
        synchronized(initLock) {
            globalPermissionsRevoked = false
            revokedSubjects.clear()
        }
    }

    /**
     * Granular trusted authorization resolver (Directive 021 §4):
     * Never defaults sensitive actions (navigation block, call pause/end, SMS, outbound call, remote AI) to true.
     */
    fun resolveTrustedAuthorization(
        context: Context? = null,
        sessionId: String,
        isCallObservation: Boolean = false,
        explicitSubmissionByUser: Boolean = false
    ): AuthorizationContext = synchronized(initLock) {
        val revokedNow = globalPermissionsRevoked ||
            sessionId in revokedSubjects ||
            activeSessions[sessionId]?.revoked == true
        if (revokedNow) {
            return AuthorizationContext(
                explicitOwnerConsent = false,
                userConfirmedAction = false,
                sessionActive = false,
                protectionSettingEnabled = false,
                revoked = true
            )
        }

        val prefs = memorySystem.getVerifiedPreferences()
        val msgShieldSetting = context?.let {
            runCatching {
                it.applicationContext.getSharedPreferences("guardian_prefs", Context.MODE_PRIVATE)
                    .getBoolean("message_protection_enabled", false)
            }.getOrDefault(false)
        } ?: false

        val sessionRec = activeSessions[sessionId]
        val sessionActive = if (isCallObservation) {
            sessionRec != null && sessionRec.active && !sessionRec.revoked
        } else {
            true
        }
        val callConsent = isCallObservation &&
            sessionRec != null &&
            sessionRec.participantConsentGranted &&
            prefs.realTimeCallProtectionEnabled

        val effectiveProtectionSetting = if (isCallObservation) callConsent else msgShieldSetting
        val effectiveOwnerConsent = if (isCallObservation) callConsent else (msgShieldSetting && explicitSubmissionByUser)

        val activeOrigin = customModelClient?.capability?.originClassification
        val isResearchExperimental = activeOrigin == ModelOriginClassification.REMOTE_REFERENCE ||
            activeOrigin == ModelOriginClassification.FINE_TUNED_EXPERIMENTAL

        AuthorizationContext(
            explicitOwnerConsent = effectiveOwnerConsent,
            userConfirmedAction = false,
            sessionActive = sessionActive,
            protectionSettingEnabled = effectiveProtectionSetting,
            strictTerminationOptIn = isCallObservation && prefs.strictAutoTerminationOptIn && callConsent,
            automatedOutboundCallOptIn = prefs.automatedOutboundCallOptIn && prefs.trustedContactAlertsEnabled,
            recipientVerified = false,
            inspectSubmittedContentAllowed = explicitSubmissionByUser || msgShieldSetting,
            analyzeCallAudioAllowed = callConsent,
            retainIncidentEvidenceAllowed = effectiveProtectionSetting || explicitSubmissionByUser,
            pauseInAppCallAllowed = callConsent,
            remoteInferenceAllowed = prefs.explicitRemoteAiConsent && prefs.remoteAiActiveDisclaimerAccepted,
            revoked = false,
            researchModeExperimental = isResearchExperimental
        )
    }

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
        if (current != null && context == null) return current
        return synchronized(initLock) {
            val existing = sharedDispatcher
            if (existing != null && (!orchestratorHasAppContext && context != null).not()) {
                existing
            } else {
                ProtectedNavigationDispatcher(context?.applicationContext).also { sharedDispatcher = it }
            }
        }
    }

    fun getCommunicationGateway(): CommunicationExecutionGateway = communicationGateway

    fun attachCommunicationGateway(gateway: CommunicationExecutionGateway) {
        synchronized(initLock) {
            communicationGateway = gateway
            executorsAttachedFlag = true
            refreshStatusLocked(null)
        }
    }

    /**
     * Attaches Harsh's production RTC, Trusted-Contact SMS, and Trusted Outbound Calling executors
     * onto the canonical SGI gateway and runtime (Directive 023 §§2, 11).
     */
    fun attachHarshCommunicationExecutors(
        context: Context,
        rtcExecutor: com.susagi.rtc.RtcProtectiveActionExecutor? = null,
        backendUrl: String = com.guardian.app.BuildConfig.BACKEND_URL,
        authTokenProvider: (suspend () -> String?)? = null,
        smsTransportOverride: com.guardian.app.protect.advanced.TrustedContactSmsTransport? = null,
        outboundCallTransportOverride: com.guardian.app.protect.advanced.ProtectiveCallTransport? = null
    ) {
        val appCtx = context.applicationContext ?: context
        val tokenFn: suspend () -> String? = authTokenProvider ?: { null }
        val alertTransport = com.susagi.policy.HarshTrustedContactTransport(
            context = appCtx,
            backendUrlProvider = { backendUrl },
            bearerTokenProvider = tokenFn,
            transportOverride = smsTransportOverride
        )
        val ownerAlertOptIn = com.guardian.app.protect.advanced.TrustedContactManager.load(appCtx)?.ownerOptIn == true
        val alertCoord = com.susagi.policy.TrustedContactAlertCoordinator(
            config = com.susagi.policy.AlertPolicyConfig(ownerOptInEnabled = ownerAlertOptIn),
            transport = alertTransport
        )
        val callCoordinator = com.guardian.app.protect.advanced.ProtectiveCallCoordinator(
            store = com.guardian.app.protect.advanced.SharedPreferencesKeyValueStore(appCtx),
            transport = outboundCallTransportOverride ?: com.guardian.app.protect.advanced.OkHttpProtectiveCallTransport()
        )
        val outboundExec = com.susagi.policy.HarshOutboundCallExecutor(
            context = appCtx,
            coordinator = callCoordinator,
            backendUrlProvider = { backendUrl },
            bearerTokenProvider = tokenFn
        )
        val rtcBridge = rtcExecutor?.let {
            com.susagi.policy.HarshRtcInterventionBridge(
                executor = it,
                strictTerminationOptIn = { memorySystem.getVerifiedPreferences().strictAutoTerminationOptIn }
            )
        }
        val adapter = RtcAndAlertGatewayAdapter(
            rtcBridge = rtcBridge,
            alertCoordinator = alertCoord,
            outboundCallExecutor = outboundExec,
            recipientLookup = { alertTransport.loadVerifiedRecipient() },
            sessionActiveCheck = { sessId -> isSessionActive(sessId) },
            revokedCheck = { incId, sessId, target -> isSubjectRevoked(incId, sessId, target) }
        )
        attachCommunicationGateway(adapter)
    }

    /**
     * Exercises Harsh's joint communication executor bridge ([com.susagi.policy.HarshRtcInterventionBridgeAdapter],
     * [com.susagi.policy.HarshSmsTransportBridgeAdapter], [com.susagi.policy.HarshOutboundCallBridgeAdapter])
     * directly on the canonical SGI gateway (Directive 024-B Workstream 3).
     */
    fun attachJointCommunicationExecutors(
        context: Context? = null,
        rtcExecutor: com.susagi.rtc.RtcProtectiveActionExecutor? = null,
        smsTransport: com.guardian.app.protect.advanced.TrustedContactSmsTransport? = null,
        protectiveCaller: com.guardian.app.protect.advanced.ProtectiveCallCoordinator? = null,
        trustedContactProvider: () -> com.guardian.app.protect.advanced.TrustedContactManager.TrustedContact? = {
            context?.let { com.guardian.app.protect.advanced.TrustedContactManager.load(it) }
        },
        backendUrl: String = com.guardian.app.BuildConfig.BACKEND_URL,
        bearerTokenProvider: () -> String? = { null },
        ownerAlertOptIn: Boolean = false
    ) {
        val rtcBridge = rtcExecutor?.let { com.susagi.policy.HarshRtcInterventionBridgeAdapter(it) }
        val smsBridge = smsTransport?.let {
            com.susagi.policy.HarshSmsTransportBridgeAdapter(
                smsTransport = it,
                contactNameProvider = { trustedContactProvider()?.name ?: "Trusted Contact" },
                bearerTokenProvider = bearerTokenProvider
            )
        }
        val alertCoord = smsBridge?.let {
            com.susagi.policy.TrustedContactAlertCoordinator(
                config = com.susagi.policy.AlertPolicyConfig(ownerOptInEnabled = ownerAlertOptIn),
                transport = it
            )
        }
        val callBridge = protectiveCaller?.let {
            com.susagi.policy.HarshOutboundCallBridgeAdapter(
                protectiveCaller = it,
                trustedContactProvider = trustedContactProvider,
                backendUrlProvider = { backendUrl },
                bearerTokenProvider = bearerTokenProvider
            )
        }
        val adapter = RtcAndAlertGatewayAdapter(
            rtcBridge = rtcBridge,
            alertCoordinator = alertCoord,
            outboundCallExecutor = callBridge,
            recipientLookup = {
                val tc = trustedContactProvider()
                if (tc != null) {
                    com.susagi.policy.ConsentedTrustedRecipient(
                        recipientId = tc.phone,
                        displayName = tc.name.ifBlank { "Trusted Contact" },
                        verifiedConsent = tc.enabled && tc.ownerOptIn && tc.consentStatus == com.guardian.app.protect.advanced.ConsentStatus.VERIFIED,
                        revoked = !tc.enabled || tc.consentStatus == com.guardian.app.protect.advanced.ConsentStatus.REVOKED
                    )
                } else null
            },
            sessionActiveCheck = { sessId -> isSessionActive(sessId) },
            revokedCheck = { incId, sessId, target -> isSubjectRevoked(incId, sessId, target) }
        )
        attachCommunicationGateway(adapter)
    }

    @Volatile
    private var researchAiHealthVerified: Boolean = false

    @Volatile
    private var autoRecoveryJob: kotlinx.coroutines.Job? = null

    @Volatile
    private var autoRecoveryRunning: Boolean = false

    private val autoRecoveryLock = Any()

    fun cancelBoundedResearchAiAutoRecovery() {
        synchronized(autoRecoveryLock) {
            autoRecoveryJob?.cancel()
            autoRecoveryJob = null
            autoRecoveryRunning = false
        }
    }

    /**
     * Directive 025 Phase 8: Bounded single-flight automatic recovery with exponential backoff.
     * - Respects explicit persisted user consent; stops immediately on user disconnect or revoke.
     * - Preserves TLS certificate pinning and SHA-256 adapter verification on every attempt.
     * - Never claims NEURAL_AI_CONNECTED before an authenticated health check succeeds.
     */
    fun ensureAutoRecoveryRunning(context: Context) {
        val appCtx = context.applicationContext ?: context
        if (!hasPersistedResearchConsent(appCtx) || readStagedLocalResearchAiConfig(appCtx) == null) return
        if (researchAiHealthVerified && hostedResearchClient != null) return
        synchronized(autoRecoveryLock) {
            if (autoRecoveryRunning && autoRecoveryJob?.isActive == true) return
            autoRecoveryRunning = true
            autoRecoveryJob = runtimeScope.launch(Dispatchers.IO) {
                val backoffsMs = longArrayOf(2_000L, 4_000L, 8_000L, 15_000L, 30_000L, 30_000L)
                try {
                    for ((idx, waitMs) in backoffsMs.withIndex()) {
                        kotlinx.coroutines.delay(waitMs)
                        if (!hasPersistedResearchConsent(appCtx) || readStagedLocalResearchAiConfig(appCtx) == null) break
                        if (researchAiHealthVerified && hostedResearchClient != null) break
                        val res = connectStagedLocalResearchAi(appCtx, grantConsentNow = false)
                        if (res.isSuccess) break
                        val errMsg = res.exceptionOrNull()?.message.orEmpty()
                        if (errMsg.contains("MISMATCH", ignoreCase = true) ||
                            errMsg.contains("CERT", ignoreCase = true) ||
                            errMsg.contains("HTTP_401", ignoreCase = true)
                        ) {
                            // Fail closed immediately on auth/pin/SHA violations — do not spin!
                            break
                        }
                        if (idx == backoffsMs.lastIndex) {
                            synchronized(initLock) {
                                updateResearchAiStateLocked(
                                    NeuralAiConnectionState.AI_UNAVAILABLE,
                                    "Auto-recovery stopped after ${backoffsMs.size} attempts ($errMsg). Tap Retry AI."
                                )
                            }
                        }
                    }
                } finally {
                    synchronized(autoRecoveryLock) {
                        autoRecoveryRunning = false
                        autoRecoveryJob = null
                    }
                }
            }
        }
    }

    @Volatile
    private var lastResearchAiState: NeuralAiConnectionState = NeuralAiConnectionState.FAST_SCREENING_ONLY

    @Volatile
    private var lastResearchAiDetail: String = "Fast deterministic screening active (no neural model connected)."

    private fun updateResearchAiStateLocked(state: NeuralAiConnectionState, detail: String) {
        lastResearchAiState = state
        lastResearchAiDetail = detail
        _runtimeStatus.value = _runtimeStatus.value.copy(
            neuralAiConnectionState = state,
            neuralAiStateDetail = detail,
            hostedStatusLabel = when (state) {
                NeuralAiConnectionState.NEURAL_AI_CONNECTED -> detail
                NeuralAiConnectionState.AI_CONNECTING -> "AI CONNECTING: $detail"
                NeuralAiConnectionState.AI_UNAVAILABLE -> "AI UNAVAILABLE: $detail"
                NeuralAiConnectionState.AI_CONNECTION_FAILED -> "AI CONNECTION FAILED: $detail"
                NeuralAiConnectionState.FAST_SCREENING_ONLY -> "FAST SCREENING ONLY: $detail"
            }
        )
    }

    private fun persistResearchConsent(context: Context?, consented: Boolean) {
        val appCtx = context?.applicationContext ?: persistedAppContext ?: return
        runCatching {
            appCtx.getSharedPreferences("sgi_runtime_persistence", Context.MODE_PRIVATE)
                .edit()
                .putBoolean("explicit_remote_ai_consent", consented)
                .putBoolean("remote_ai_disclaimer_accepted", consented)
                .putLong("research_consent_ts", if (consented) System.currentTimeMillis() else 0L)
                .commit()
        }
    }

    fun hasPersistedResearchConsent(context: Context?): Boolean {
        val appCtx = context?.applicationContext ?: persistedAppContext ?: return false
        val sp = appCtx.getSharedPreferences("sgi_runtime_persistence", Context.MODE_PRIVATE)
        return sp.getBoolean("explicit_remote_ai_consent", false) &&
            sp.getBoolean("remote_ai_disclaimer_accepted", false)
    }

    fun disconnectRemoteReferenceModel(revokeConsent: Boolean = true) {
        synchronized(initLock) {
            hostedResearchClient = null
            researchAiHealthVerified = false
            _operatingMode.value = GuardianOperatingMode.NATIVE_ON_DEVICE
            if (revokeConsent) {
                cancelBoundedResearchAiAutoRecovery()
                val cur = memorySystem.getVerifiedPreferences()
                memorySystem.updateVerifiedPreferences(
                    cur.copy(explicitRemoteAiConsent = false, remoteAiActiveDisclaimerAccepted = false)
                )
                persistResearchConsent(persistedAppContext, consented = false)
                updateResearchAiStateLocked(
                    NeuralAiConnectionState.FAST_SCREENING_ONLY,
                    "Disconnected by user — deterministic fast screening active."
                )
            } else {
                updateResearchAiStateLocked(
                    NeuralAiConnectionState.AI_UNAVAILABLE,
                    "Research AI server unreachable — will auto-recover on next check."
                )
            }
            persistOperatingModeLocked()
        }
        replaceModelClient(null)
    }

    fun setOperatingMode(mode: GuardianOperatingMode, context: Context? = null): Boolean {
        synchronized(initLock) {
            persistedAppContext = persistedAppContext ?: context?.applicationContext
            if (mode == GuardianOperatingMode.NATIVE_ON_DEVICE) {
                _operatingMode.value = GuardianOperatingMode.NATIVE_ON_DEVICE
                persistOperatingModeLocked()
                replaceModelClient(null)
                return true
            }
            val remote = hostedResearchClient ?: (customModelClient as? com.susagi.agent.contracts.RemoteReferenceAgentModelClient)
            if (remote != null && remote.currentStatus() == InferenceStatus.READY) {
                _operatingMode.value = GuardianOperatingMode.HOSTED_RESEARCH
                persistOperatingModeLocked()
                replaceModelClient(remote)
                return true
            }
            refreshStatusLocked(null)
            return false
        }
    }

    fun restorePersistedStateIfNeeded(context: Context) {
        synchronized(initLock) {
            val appCtx = context.applicationContext ?: context
            persistedAppContext = appCtx
            if (persistenceRestoredForProcess) return
            persistenceRestoredForProcess = true
            runCatching {
                val sp = appCtx.getSharedPreferences("sgi_runtime_persistence", Context.MODE_PRIVATE)
                val persistedConsent = sp.getBoolean("explicit_remote_ai_consent", false) &&
                    sp.getBoolean("remote_ai_disclaimer_accepted", false)
                if (persistedConsent) {
                    val cur = memorySystem.getVerifiedPreferences()
                    memorySystem.updateVerifiedPreferences(
                        cur.copy(
                            explicitRemoteAiConsent = true,
                            remoteAiActiveDisclaimerAccepted = true
                        )
                    )
                }
                val savedMode = sp.getString("operating_mode", null)
                if (hostedResearchClient != null && _operatingMode.value == GuardianOperatingMode.HOSTED_RESEARCH) {
                    _operatingMode.value = GuardianOperatingMode.HOSTED_RESEARCH
                } else if (savedMode == GuardianOperatingMode.HOSTED_RESEARCH.name && hostedResearchClient != null) {
                    _operatingMode.value = GuardianOperatingMode.HOSTED_RESEARCH
                } else {
                    _operatingMode.value = GuardianOperatingMode.NATIVE_ON_DEVICE
                }
                val arrRaw = sp.getString("persisted_incidents_v1", null)
                if (!arrRaw.isNullOrBlank()) {
                    val arr = org.json.JSONArray(arrRaw)
                    val loadedSummaries = mutableListOf<String>()
                    for (i in 0 until arr.length()) {
                        val obj = arr.optJSONObject(i) ?: continue
                        val entitiesSet = mutableSetOf<String>()
                        val entArr = obj.optJSONArray("entities")
                        if (entArr != null) {
                            for (j in 0 until entArr.length()) entitiesSet.add(entArr.optString(j))
                        }
                        val findings = mutableListOf<String>()
                        val fArr = obj.optJSONArray("findings")
                        if (fArr != null) {
                            for (j in 0 until fArr.length()) findings.add(fArr.optString(j))
                        }
                        val actions = mutableListOf<String>()
                        val aArr = obj.optJSONArray("actions")
                        if (aArr != null) {
                            for (j in 0 until aArr.length()) actions.add(aArr.optString(j))
                        }
                        val incId = obj.optString("incidentId", "")
                        if (incId.isNotBlank()) {
                            memorySystem.recordIncident(
                                com.susagi.agent.memory.IncidentMemoryEntry(
                                    incidentId = incId,
                                    createdAtMs = obj.optLong("createdAtMs", System.currentTimeMillis()),
                                    threatCategory = obj.optString("threatCategory", "UNKNOWN"),
                                    entities = entitiesSet,
                                    confirmedFindings = findings,
                                    protectiveActionsTaken = actions,
                                    resolutionStatus = obj.optString("resolutionStatus", "LOGGED")
                                )
                            )
                            val sum = obj.optString("summary", "").trim()
                            if (sum.isNotBlank()) loadedSummaries.add(sum)
                        }
                    }
                    _persistedSummaries.value = loadedSummaries.take(24)
                }
            }
            refreshStatusLocked(null)
        }
    }

    private fun persistOperatingModeLocked() {
        val appCtx = persistedAppContext ?: return
        runCatching {
            appCtx.getSharedPreferences("sgi_runtime_persistence", Context.MODE_PRIVATE)
                .edit()
                .putString("operating_mode", _operatingMode.value.name)
                .apply()
        }
    }

    private fun persistTraceSummaryLocked(trace: AgentExecutionTrace) {
        val summaryLine = "${trace.canonicalAssessment.riskBand.name} • ${trace.canonicalAssessment.threatCategory} • ${trace.aiModelUsed} • ${trace.finalExplanation.take(120)}"
        val updated = (listOf(summaryLine) + _persistedSummaries.value).distinct().take(24)
        _persistedSummaries.value = updated
        val appCtx = persistedAppContext ?: return
        runCatching {
            val arr = org.json.JSONArray()
            val allMem = memorySystem.getAllIncidentsSnapshot().take(24)
            for ((idx, m) in allMem.withIndex()) {
                val obj = org.json.JSONObject().apply {
                    put("incidentId", m.incidentId)
                    put("createdAtMs", m.createdAtMs)
                    put("threatCategory", m.threatCategory)
                    put("entities", org.json.JSONArray(m.entities.toList()))
                    put("findings", org.json.JSONArray(m.confirmedFindings))
                    put("actions", org.json.JSONArray(m.protectiveActionsTaken))
                    put("resolutionStatus", m.resolutionStatus)
                    put("summary", updated.getOrNull(idx) ?: "${m.threatCategory}: ${m.confirmedFindings.firstOrNull().orEmpty()}")
                }
                arr.put(obj)
            }
            appCtx.getSharedPreferences("sgi_runtime_persistence", Context.MODE_PRIVATE)
                .edit()
                .putString("persisted_incidents_v1", arr.toString())
                .commit()
        }
    }

    fun clearPersistedState(context: Context? = null) {
        synchronized(initLock) {
            _persistedSummaries.value = emptyList()
            val appCtx = context?.applicationContext ?: persistedAppContext
            appCtx?.getSharedPreferences("sgi_runtime_persistence", Context.MODE_PRIVATE)
                ?.edit()?.clear()?.apply()
        }
    }

    data class StagedLocalResearchAiConfig(
        val endpointUrl: String,
        val bearerToken: String,
        val modelName: String,
        val pinnedCertPem: String,
        val adapterSha256: String?,
        val isSpecialized: Boolean,
        val modelLabel: String
    )

    fun readStagedLocalResearchAiConfig(context: Context?): StagedLocalResearchAiConfig? {
        val ctx = context?.applicationContext ?: return null
        val file = java.io.File(ctx.filesDir, "local_research_ai_config.json")
        if (!file.isFile) return null
        return runCatching {
            val obj = org.json.JSONObject(file.readText(Charsets.UTF_8))
            val url = obj.optString("endpointUrl", "").trim()
            val tok = obj.optString("bearerToken", "").trim()
            if (url.isBlank() || tok.isBlank()) return@runCatching null
            val sha = obj.optString("adapterSha256", "").trim().takeIf { it.length == 64 }
            val spec = obj.optBoolean("isSpecialized", sha != null)
            val modelName = obj.optString("modelName", "Qwen/Qwen2.5-1.5B-Instruct").trim()
            StagedLocalResearchAiConfig(
                endpointUrl = url,
                bearerToken = tok,
                modelName = modelName,
                pinnedCertPem = obj.optString("pinnedCertPem", "").trim(),
                adapterSha256 = sha,
                isSpecialized = spec,
                modelLabel = obj.optString("modelLabel", if (spec) modelName else "Qwen2.5-1.5B Base").trim()
            )
        }.getOrNull()
    }

    suspend fun restoreAuthorizedResearchAiIfConsented(context: Context): Result<String> {
        val appCtx = context.applicationContext ?: context
        restorePersistedStateIfNeeded(appCtx)
        val cfg = readStagedLocalResearchAiConfig(appCtx)
        if (cfg == null) {
            synchronized(initLock) {
                researchAiHealthVerified = false
                updateResearchAiStateLocked(
                    NeuralAiConnectionState.FAST_SCREENING_ONLY,
                    "No local research AI configured — deterministic fast screening active."
                )
            }
            return Result.failure(IllegalStateException("NO_STAGED_LOCAL_AI_CONFIG"))
        }
        if (!hasPersistedResearchConsent(appCtx)) {
            synchronized(initLock) {
                researchAiHealthVerified = false
                updateResearchAiStateLocked(
                    NeuralAiConnectionState.FAST_SCREENING_ONLY,
                    "Staged AI (${cfg.modelLabel}) awaits explicit consent."
                )
            }
            return Result.failure(IllegalStateException("CONSENT_REQUIRED"))
        }
        return connectStagedLocalResearchAi(appCtx, grantConsentNow = false)
    }

    suspend fun ensureResearchAiHealthyOrRecover(context: Context): Boolean {
        val appCtx = context.applicationContext ?: context
        val snap = activeRemoteReferenceClientSnapshot()
        if (snap != null && researchAiHealthVerified) {
            val h = snap.fetchServerHealth()
            if (h.isSuccess) return true
            synchronized(initLock) {
                researchAiHealthVerified = false
                updateResearchAiStateLocked(
                    NeuralAiConnectionState.AI_UNAVAILABLE,
                    "Health check lost (${h.exceptionOrNull()?.message ?: "UNREACHABLE"}) — falling back cleanly."
                )
            }
        }
        return if (hasPersistedResearchConsent(appCtx) && readStagedLocalResearchAiConfig(appCtx) != null) {
            connectStagedLocalResearchAi(appCtx, grantConsentNow = false).isSuccess
        } else {
            false
        }
    }

    suspend fun connectStagedLocalResearchAi(
        context: Context,
        grantConsentNow: Boolean
    ): Result<String> {
        val appCtx = context.applicationContext ?: context
        synchronized(initLock) { persistedAppContext = appCtx }
        val cfg = readStagedLocalResearchAiConfig(appCtx)
            ?: run {
                synchronized(initLock) {
                    researchAiHealthVerified = false
                    updateResearchAiStateLocked(
                        NeuralAiConnectionState.FAST_SCREENING_ONLY,
                        "No staged local AI config found."
                    )
                }
                return Result.failure(IllegalStateException("NO_STAGED_LOCAL_AI_CONFIG"))
            }
        if (grantConsentNow) {
            val cur = memorySystem.getVerifiedPreferences()
            memorySystem.updateVerifiedPreferences(
                cur.copy(
                    explicitRemoteAiConsent = true,
                    remoteAiActiveDisclaimerAccepted = true
                )
            )
            persistResearchConsent(appCtx, consented = true)
        } else {
            val persistedOk = hasPersistedResearchConsent(appCtx)
            val memPrefs = memorySystem.getVerifiedPreferences()
            if (!persistedOk && (!memPrefs.explicitRemoteAiConsent || !memPrefs.remoteAiActiveDisclaimerAccepted)) {
                synchronized(initLock) {
                    researchAiHealthVerified = false
                    updateResearchAiStateLocked(
                        NeuralAiConnectionState.FAST_SCREENING_ONLY,
                        "Consent required before connecting local Qwen AI."
                    )
                }
                return Result.failure(IllegalStateException("CONSENT_REQUIRED"))
            }
            if (persistedOk && (!memPrefs.explicitRemoteAiConsent || !memPrefs.remoteAiActiveDisclaimerAccepted)) {
                memorySystem.updateVerifiedPreferences(
                    memPrefs.copy(explicitRemoteAiConsent = true, remoteAiActiveDisclaimerAccepted = true)
                )
            }
        }
        val host = runCatching { java.net.URI(cfg.endpointUrl).host.orEmpty() }.getOrDefault("")
        if (host.isBlank()) {
            synchronized(initLock) {
                researchAiHealthVerified = false
                updateResearchAiStateLocked(
                    NeuralAiConnectionState.AI_CONNECTION_FAILED,
                    "Invalid endpoint host in staged config."
                )
            }
            return Result.failure(IllegalStateException("INVALID_STAGED_ENDPOINT_HOST"))
        }
        synchronized(initLock) {
            updateResearchAiStateLocked(
                NeuralAiConnectionState.AI_CONNECTING,
                "Verifying TLS pin & SHA-256 for ${cfg.modelLabel}…"
            )
        }
        configureApprovedRemoteReferenceModel(
            endpointUrl = cfg.endpointUrl,
            approvedHosts = setOf(host),
            apiKey = cfg.bearerToken,
            modelName = cfg.modelName,
            modelRevision = if (cfg.isSpecialized) cfg.modelLabel else "pretrained-local-ref",
            pinnedTlsCertificatePem = cfg.pinnedCertPem.takeIf { it.isNotBlank() },
            timeoutMs = 30_000L,
            overallDeadlineMs = 180_000L,
            isPretrainedOnly = !cfg.isSpecialized,
            adapterRevision = cfg.adapterSha256.orEmpty(),
            expectedAdapterSha256 = cfg.adapterSha256,
            useAsyncJobs = true,
            compactGroundedPrompt = true
        )
        val snap = activeRemoteReferenceClientSnapshot()
            ?: return Result.failure(IllegalStateException("CLIENT_NOT_INITIALIZED"))
        return snap.fetchServerHealth().mapCatching { h ->
            val shaShort = h.optString("adapter_sha256", "").take(12).ifBlank { "base" }
            val adpId = h.optString("adapter_id", "").ifBlank { cfg.modelLabel }
            val msg = "Hosted Research (Experimental): $adpId (sha256=$shaShort…)"
            synchronized(initLock) {
                researchAiHealthVerified = true
                cancelBoundedResearchAiAutoRecovery()
                _operatingMode.value = GuardianOperatingMode.HOSTED_RESEARCH
                persistOperatingModeLocked()
                updateResearchAiStateLocked(NeuralAiConnectionState.NEURAL_AI_CONNECTED, msg)
                refreshStatusLocked(null)
            }
            msg
        }.onFailure { err ->
            val reason = err.message ?: err.javaClass.simpleName
            val nextState = if (reason.contains("MISMATCH", ignoreCase = true) ||
                reason.contains("CERT", ignoreCase = true) ||
                reason.contains("HTTP_401", ignoreCase = true)
            ) NeuralAiConnectionState.AI_CONNECTION_FAILED else NeuralAiConnectionState.AI_UNAVAILABLE
            // Preserve consent & staged config so transient outages auto-recover cleanly!
            synchronized(initLock) {
                researchAiHealthVerified = false
                hostedResearchClient = null
                _operatingMode.value = GuardianOperatingMode.NATIVE_ON_DEVICE
                persistOperatingModeLocked()
                updateResearchAiStateLocked(nextState, reason)
            }
            replaceModelClient(null)
            if (nextState == NeuralAiConnectionState.AI_UNAVAILABLE && hasPersistedResearchConsent(appCtx)) {
                ensureAutoRecoveryRunning(appCtx)
            }
        }
    }

    const val APPROVED_V33_RESEARCH_MODEL_ID = "qwen2.5-1.5b-qlora-v33-dir011"
    const val APPROVED_V33_ADAPTER_SHA256 = "c9a85ffc2898e0bfb119480220dc8d0dfa1defa64ff14eb45bf8ac1a299168b1"
    const val APPROVED_V34_MODEL_ID = "qwen2.5-1.5b-qlora-v34-dir014"

    /**
     * Configures an authorized remote reference inference model cleanly while honoring explicit owner consent
     * and HTTPS/allowlist guards inside [com.susagi.agent.contracts.RemoteReferenceAgentModelClient].
     */
    fun configureApprovedRemoteReferenceModel(
        endpointUrl: String,
        approvedHosts: Set<String>,
        apiKey: String = "",
        modelName: String = "Qwen/Qwen2.5-1.5B-Instruct",
        modelRevision: String = "remote-reference",
        allowInsecureLocalhostForTesting: Boolean = false,
        allowUnauthenticatedLocalhostForTesting: Boolean = false,
        pinnedTlsCertificatePem: String? = null,
        timeoutMs: Long = 10_000L,
        overallDeadlineMs: Long = 180_000L,
        isPretrainedOnly: Boolean = true,
        adapterRevision: String = "",
        expectedAdapterSha256: String? = null,
        useAsyncJobs: Boolean = false,
        compactGroundedPrompt: Boolean = false
    ) {
        customRemoteDeadlineMs = overallDeadlineMs
        val requiresSpecializedIdentity = !isPretrainedOnly ||
            modelName.contains("v33", ignoreCase = true) ||
            modelName.contains("qlora", ignoreCase = true)
        val resolvedExpectedSha256 = expectedAdapterSha256?.trim()?.takeIf { it.isNotBlank() }
            ?: adapterRevision.trim().takeIf { it.length == 64 }
            ?: if (requiresSpecializedIdentity) APPROVED_V33_ADAPTER_SHA256 else null
        val client = com.susagi.agent.contracts.RemoteReferenceAgentModelClient(
            endpointUrl = endpointUrl,
            apiKey = apiKey,
            modelName = modelName,
            modelRevision = modelRevision,
            authorizationProvider = {
                val prefs = memorySystem.getVerifiedPreferences()
                prefs.explicitRemoteAiConsent && prefs.remoteAiActiveDisclaimerAccepted
            },
            approvedHosts = approvedHosts,
            allowInsecureLocalhostForTesting = allowInsecureLocalhostForTesting,
            allowUnauthenticatedLocalhostForTesting = allowUnauthenticatedLocalhostForTesting,
            pinnedTlsCertificatePem = pinnedTlsCertificatePem,
            timeoutMs = timeoutMs,
            expectedAdapterSha256 = resolvedExpectedSha256,
            isPretrainedOnly = isPretrainedOnly && resolvedExpectedSha256 == null,
            adapterRevision = resolvedExpectedSha256 ?: adapterRevision,
            useAsyncJobs = useAsyncJobs,
            compactGroundedPrompt = compactGroundedPrompt,
            asyncJobMaxWaitMs = overallDeadlineMs
        )
        synchronized(initLock) {
            hostedResearchClient = client
            _operatingMode.value = GuardianOperatingMode.HOSTED_RESEARCH
            persistOperatingModeLocked()
        }
        replaceModelClient(client)
    }

    fun recordModelSmokeTestResult(modelId: String, succeeded: Boolean) {
        synchronized(initLock) {
            lastSmokeVerifiedModelId = if (succeeded) modelId else null
            refreshStatusLocked(null)
        }
    }

    fun activeRemoteReferenceClientSnapshot(): com.susagi.agent.contracts.RemoteReferenceAgentModelClient? =
        synchronized(initLock) {
            hostedResearchClient ?: (customModelClient as? com.susagi.agent.contracts.RemoteReferenceAgentModelClient)
        }

    fun hasActiveAgentModel(context: Context? = null): Boolean = synchronized(initLock) {
        val effectiveCustom = if (
            _operatingMode.value == GuardianOperatingMode.NATIVE_ON_DEVICE &&
            customModelClient is com.susagi.agent.contracts.RemoteReferenceAgentModelClient
        ) {
            null
        } else {
            customModelClient
        }
        if (effectiveCustom != null && effectiveCustom.currentStatus() == InferenceStatus.READY) return true
        val llama = sharedLlamaEngine ?: context?.applicationContext?.let { getLlamaEngine(it) }
        llama?.canLazyInitialize() == true
    }

    fun replaceModelClient(client: AgentModelClient?) {
        synchronized(initLock) {
            customModelClient = client
            lastSmokeVerifiedModelId = null
            lastAgenticVerifiedModelId = null
            generationEpoch.incrementAndGet()
            orchestratorInstance = null
            refreshStatusLocked(null)
        }
    }

    fun getOrchestrator(
        context: Context? = null,
        modelClient: AgentModelClient? = null
    ): GuardianAgentOrchestrator {
        synchronized(initLock) {
            if (context != null) {
                restorePersistedStateIfNeeded(context)
            }
            val existing = orchestratorInstance
            val appCtx = context?.applicationContext
            // Prevent contextless initialization from permanently downgrading later Android Context access (§12)
            val needsContextUpgrade = existing != null && !orchestratorHasAppContext && appCtx != null && modelClient == null
            if (existing != null && modelClient == null && !needsContextUpgrade) {
                refreshStatusLocked(null)
                return existing
            }
            if (needsContextUpgrade) {
                scheduler.stopWorker()
                sharedDispatcher = null
                orchestratorInstance = null
            }

            val store = sharedHistoryStore ?: appCtx?.let {
                runCatching { IncidentHistoryStore.getInstance(it) }.getOrNull().also { s -> sharedHistoryStore = s }
            }
            val kb = sharedKnowledgeRetriever ?: CybersecKnowledgeRetriever(appCtx).also { sharedKnowledgeRetriever = it }
            val toolRouter = GuardianToolRouter(store)
            val dispatcher = getNavigationDispatcher(appCtx)
            val modeSafeCustomClient = if (
                _operatingMode.value == GuardianOperatingMode.NATIVE_ON_DEVICE &&
                customModelClient is com.susagi.agent.contracts.RemoteReferenceAgentModelClient
            ) {
                null
            } else {
                customModelClient
            }
            val resolvedClient = modelClient ?: modeSafeCustomClient ?: EdgeInferenceAgentModelAdapter(
                engine = appCtx?.let { getLlamaEngine(it) },
                capabilityProvider = appCtx?.let {
                    { getModelManager(it).resolveActiveModelCapability() }
                }
            )
            val isRemoteRef = resolvedClient.capability.originClassification == ModelOriginClassification.REMOTE_REFERENCE
            val isActiveLocalSpecialized = resolvedClient.currentStatus() == InferenceStatus.READY &&
                !isRemoteRef &&
                !resolvedClient.capability.isPretrainedOnly
            val orchConfig = when {
                isRemoteRef -> AgentInvestigationConfig(
                    maxIterations = 7,
                    maxToolCalls = 7,
                    maxMalformedRetries = 2,
                    maxReflectionCorrections = 2,
                    overallDeadlineMs = customRemoteDeadlineMs,
                    networkAvailable = true
                )
                isActiveLocalSpecialized -> AgentInvestigationConfig(
                    maxIterations = 5,
                    maxToolCalls = 6,
                    maxMalformedRetries = 2,
                    maxReflectionCorrections = 2,
                    overallDeadlineMs = 120_000L,
                    networkAvailable = false
                )
                else -> AgentInvestigationConfig()
            }
            val capturedEpoch = if (modelClient == null) generationEpoch.incrementAndGet() else generationEpoch.get()
            val orch = GuardianAgentOrchestrator(
                modelClient = resolvedClient,
                toolRegistry = SecurityToolRegistry(toolRouter, kb, store, memorySystem = memorySystem),
                knowledgeRetriever = kb,
                incidentHistoryStore = store,
                navigationExecutor = dispatcher,
                memorySystem = memorySystem,
                threatGraph = threatGraph,
                communicationGateway = object : CommunicationExecutionGateway {
                    override suspend fun executeAuthorizedAction(
                        request: com.susagi.policy.CommunicationExecutionRequest
                    ): com.susagi.policy.CommunicationExecutionOutcome =
                        getCommunicationGateway().executeAuthorizedAction(request)
                },
                communicationRecipientProvider = { appCtx?.let { com.guardian.app.protect.advanced.TrustedContactManager.load(it)?.phone } },
                config = orchConfig,
                onTraceCompleted = if (modelClient == null) { trace ->
                    synchronized(initLock) {
                        if (capturedEpoch != generationEpoch.get() ||
                            isSubjectRevoked(trace.incidentId, trace.observation.sessionId)
                        ) {
                            return@synchronized
                        }
                        recordTraceLocked(trace, resolveExecutedModelIdentity(trace, resolvedClient.capability.originClassification))
                    }
                } else null
            )
            if (modelClient == null) {
                orchestratorInstance = orch
                orchestratorHasAppContext = appCtx != null
                scheduler.startWorker(orch, runtimeScope) { task, trace ->
                    synchronized(initLock) {
                        // Reject stale trace emission after session cancellation, epoch change, or releaseResources (§12)
                        if (capturedEpoch != generationEpoch.get() || isSubjectRevoked(trace.incidentId, task.sessionId)) {
                            return@startWorker
                        }
                        recordTraceLocked(trace, resolveExecutedModelIdentity(trace, resolvedClient.capability.originClassification))
                    }
                }
            }
            refreshStatusLocked(null)
            return orch
        }
    }

    /**
     * Orderly async shutdown awaiting full cancellation of any in-flight scheduler worker.
     */
    suspend fun releaseResourcesAndAwait() {
        releaseResources()
        scheduler.stopWorkerAndAwait()
    }

    /**
     * Orderly shutdown: stops worker first, increments epoch so late callbacks cannot commit,
     * closes native Llama engine, clears stale UI trace buffers & session table (§12, §30).
     */
    fun releaseResources() {
        synchronized(initLock) {
            cancelBoundedResearchAiAutoRecovery()
            generationEpoch.incrementAndGet()
            persistenceRestoredForProcess = false
            scheduler.stopWorker()
            runCatching { sharedLlamaEngine?.close() }
            sharedLlamaEngine = null
            sharedModelManager = null
            sharedDispatcher = null
            orchestratorInstance = null
            orchestratorHasAppContext = false
            customModelClient = null
            hostedResearchClient = null
            researchAiHealthVerified = false
            _operatingMode.value = GuardianOperatingMode.NATIVE_ON_DEVICE
            lastSmokeVerifiedModelId = null
            lastAgenticVerifiedModelId = null
            activeSessions.clear()
            _assistantAutoOpenRequested.value = false
            _recentTraces.value = emptyList()
            _runtimeStatus.value = SgiRuntimeUiStatus(
                initialized = false,
                lifecycleState = SgiRuntimeLifecycleState.CONFIGURED,
                readinessStage = ModelReadinessStage.MODEL_UNPROVISIONED,
                activeEpoch = generationEpoch.get()
            )
        }
    }

    private fun refreshStatusLocked(latestTrace: AgentExecutionTrace?) {
        val rt = Runtime.getRuntime()
        val usedMb = ((rt.totalMemory() - rt.freeMemory()).coerceAtLeast(0L)) / (1024L * 1024L)
        if (usedMb > peakHeapUsedMb) peakHeapUsedMb = usedMb

        val tel = scheduler.telemetry()
        val llama = sharedLlamaEngine
        val mgr = sharedModelManager
        val llamaReady = llama?.isReady == true
        val integrityValid = mgr?.getModelIntegrity()?.isValid == true
        val nativeLifecycle = llama?.getLifecycleState() ?: mgr?.getLifecycleState() ?: ModelManager.ModelLifecycleState.NOT_INSTALLED
        val activeLocalCap = mgr?.resolveActiveModelCapability()
        val nativeIdentity = if (mgr?.modelFile?.exists() == true && mgr.isReady()) {
            activeLocalCap?.modelId ?: mgr.modelFile.name
        } else if (nativeLifecycle == ModelManager.ModelLifecycleState.FAILED) {
            mgr?.lastLifecycleError ?: "Native Integrity Failed"
        } else {
            "Native Model Not Installed"
        }
        val nativeShaShort = mgr?.modelFile?.takeIf { it.exists() && mgr.isReady() }?.let { f ->
            mgr.getModelIntegrity()?.sha256?.take(12).orEmpty()
        }.orEmpty()
        val remoteSnapshot = hostedResearchClient ?: (customModelClient as? com.susagi.agent.contracts.RemoteReferenceAgentModelClient)
        val hostedLabel = when {
            remoteSnapshot == null -> "Hosted Research: Not Connected"
            remoteSnapshot.currentStatus() == InferenceStatus.READY ->
                "Hosted TLS Ready (${remoteSnapshot.capability.modelId}${if (remoteSnapshot.capability.isSpecializedModel) " • V3.3 Verified" else ""})"
            else -> "Hosted Research: Disconnected/Unconsented (${remoteSnapshot.validateEndpointPolicy() ?: "Consent required"})"
        }
        val prev = _runtimeStatus.value

        val readiness = when {
            nativeLifecycle == ModelManager.ModelLifecycleState.FAILED && _operatingMode.value == GuardianOperatingMode.NATIVE_ON_DEVICE ->
                ModelReadinessStage.FAILED
            latestTrace?.inferenceStatus == InferenceStatus.READY &&
                lastAgenticVerifiedModelId != null &&
                (customModelClient?.capability?.originClassification == ModelOriginClassification.FINE_TUNED_VALIDATED ||
                    (_operatingMode.value == GuardianOperatingMode.NATIVE_ON_DEVICE && activeLocalCap?.isSpecializedModel == true)) ->
                ModelReadinessStage.FINE_TUNED_MODEL_VERIFIED
            lastAgenticVerifiedModelId != null -> ModelReadinessStage.AGENTIC_INFERENCE_VERIFIED
            lastSmokeVerifiedModelId != null -> ModelReadinessStage.INFERENCE_SMOKE_VERIFIED
            llamaReady -> ModelReadinessStage.RUNTIME_INITIALIZED // Init != Verified Inference (§7)
            integrityValid -> ModelReadinessStage.ARTIFACT_VALIDATED
            else -> ModelReadinessStage.MODEL_UNPROVISIONED
        }

        val origin = when {
            _operatingMode.value == GuardianOperatingMode.NATIVE_ON_DEVICE && llama?.isRealNativeJniActive == true &&
                (latestTrace?.inferenceTelemetry?.isNativeExecutionVerifiedForRequest() == true ||
                    lastAgenticVerifiedModelId != null ||
                    lastSmokeVerifiedModelId != null ||
                    llamaReady) ->
                ModelOriginClassification.NATIVE_RUNTIME_VERIFIED
            latestTrace != null && latestTrace.inferenceTelemetry?.isGenuineModelExecution == true ->
                (customModelClient?.capability?.originClassification ?: ModelOriginClassification.PRETRAINED_REFERENCE)
            customModelClient != null && customModelClient?.currentStatus() == InferenceStatus.READY ->
                customModelClient!!.capability.originClassification
            else -> ModelOriginClassification.DETERMINISTIC_FALLBACK
        }

        val capLabel = when {
            origin == ModelOriginClassification.NATIVE_RUNTIME_VERIFIED &&
                readiness in setOf(
                    ModelReadinessStage.INFERENCE_SMOKE_VERIFIED,
                    ModelReadinessStage.AGENTIC_INFERENCE_VERIFIED,
                    ModelReadinessStage.FINE_TUNED_MODEL_VERIFIED
                ) ->
                CapabilityTierLabel.GENUINE_NATIVE_INFERENCE
            origin == ModelOriginClassification.REMOTE_REFERENCE &&
                (latestTrace?.inferenceStatus == InferenceStatus.READY ||
                    lastAgenticVerifiedModelId != null ||
                    customModelClient?.currentStatus() == InferenceStatus.READY) ->
                CapabilityTierLabel.GENUINE_REMOTE_RESEARCH_INFERENCE
            llamaReady && !prev.modelReady ->
                CapabilityTierLabel.UNAVAILABLE_NATIVE_INTELLIGENCE
            else -> CapabilityTierLabel.DETERMINISTIC_PROTECTION
        }
        val commsStatus = if (executorsAttachedFlag) {
            "COMMUNICATION_EXECUTORS_ATTACHED (LIVE_MEDIA_OR_PROVIDER_GATED)"
        } else {
            "UNCONFIGURED_COMMUNICATION_SERVICES"
        }

        _runtimeStatus.value = prev.copy(
            initialized = orchestratorInstance != null,
            hasApplicationContext = orchestratorHasAppContext,
            operatingMode = _operatingMode.value,
            executionMode = latestTrace?.routingDecision?.mode ?: prev.executionMode,
            lifecycleState = IntelligenceModeRouter.currentLifecycleState(),
            readinessStage = readiness,
            nativeLifecycleState = nativeLifecycle,
            nativeModelIdentity = nativeIdentity,
            nativeSha256Short = nativeShaShort,
            hostedStatusLabel = when (lastResearchAiState) {
                NeuralAiConnectionState.NEURAL_AI_CONNECTED -> lastResearchAiDetail
                NeuralAiConnectionState.AI_CONNECTING -> "AI CONNECTING: $lastResearchAiDetail"
                NeuralAiConnectionState.AI_UNAVAILABLE -> "AI UNAVAILABLE: $lastResearchAiDetail"
                NeuralAiConnectionState.AI_CONNECTION_FAILED -> "AI CONNECTION FAILED: $lastResearchAiDetail"
                NeuralAiConnectionState.FAST_SCREENING_ONLY -> hostedLabel
            },
            hostedAdapterVerified = remoteSnapshot?.capability?.isSpecializedModel == true && researchAiHealthVerified,
            neuralAiConnectionState = lastResearchAiState,
            neuralAiStateDetail = lastResearchAiDetail,
            modelOrigin = origin,
            modelId = when (_operatingMode.value) {
                GuardianOperatingMode.HOSTED_RESEARCH -> {
                    if (latestTrace?.inferenceTelemetry?.isGenuineModelExecution == true) {
                        resolveExecutedModelIdentity(latestTrace, ModelOriginClassification.REMOTE_REFERENCE)
                    } else {
                        customModelClient?.capability?.modelId ?: "Hosted-Unconfigured"
                    }
                }
                GuardianOperatingMode.NATIVE_ON_DEVICE -> {
                    if (llamaReady) (activeLocalCap?.modelId ?: "ExecuTorch-Local")
                    else "Deterministic Screening (no neural model)"
                }
            },
            modelReady = readiness in setOf(
                ModelReadinessStage.INFERENCE_SMOKE_VERIFIED,
                ModelReadinessStage.AGENTIC_INFERENCE_VERIFIED,
                ModelReadinessStage.FINE_TUNED_MODEL_VERIFIED
            ),
            degradedActive = tel.degradedIntelligenceActive,
            queueDepth = tel.queueDepth,
            droppedObservations = tel.droppedObservations,
            lastLatencyMs = tel.lastLatencyMs,
            peakHeapUsedMb = peakHeapUsedMb,
            totalInvestigations = if (latestTrace != null) prev.totalInvestigations + 1 else prev.totalInvestigations,
            lastActionState = latestTrace?.destinationRecords?.firstOrNull()?.state ?: prev.lastActionState,
            lastIncidentSummary = latestTrace?.canonicalAssessment?.threatCategory ?: prev.lastIncidentSummary,
            activeEpoch = generationEpoch.get(),
            communicationExecutorsAttached = executorsAttachedFlag,
            capabilityTierLabel = capLabel,
            commsServicesStatus = commsStatus
        )
    }

    fun submitInputObservation(
        context: Context?,
        triggerType: ProactiveTriggerType,
        inputChannel: CanonicalInputType,
        rawContent: String,
        source: String,
        sessionId: String = "shield-${UUID.randomUUID().toString().take(8)}",
        extractedUrls: List<String> = emptyList(),
        extractedVpa: String? = null,
        language: String = "en",
        priority: SchedulerPriority = SchedulerPriority.CRITICAL_INVESTIGATION,
        authorizationContext: AuthorizationContext? = null
    ): ScheduledObservationTask? {
        if (rawContent.isBlank()) return null
        val isBackgroundNotification = triggerType == ProactiveTriggerType.NOTIFICATION_OBSERVATION
        val resolvedAuth = authorizationContext ?: resolveTrustedAuthorization(
            context = context,
            sessionId = sessionId,
            isCallObservation = false,
            explicitSubmissionByUser = !isBackgroundNotification
        )
        if (resolvedAuth.revoked || (!resolvedAuth.inspectSubmittedContentAllowed && !resolvedAuth.explicitOwnerConsent)) {
            return null
        }
        getOrchestrator(context)
        val obs = SecurityObservation(
            sessionId = sessionId,
            inputChannel = inputChannel,
            source = source,
            language = language,
            rawContent = rawContent.take(8192),
            extractedUrls = extractedUrls,
            extractedVpa = extractedVpa,
            authorizationContext = resolvedAuth
        )
        val effectiveTtlMs = resolveTaskTtlMs()
        val task = scheduler.submitObservation(triggerType, obs, priority, ttlMs = effectiveTtlMs)
        if (task != null) {
            val words = rawContent.trim().split(Regex("""\s+""")).count { it.isNotBlank() }
            val digest = com.susagi.trustledger.TrustLedgerCanonicalizer.sha256Prefix(rawContent, 12)
            com.susagi.trustledger.TrustLedgerRecorder.recordAsync(
                context = context ?: persistedAppContext,
                incidentId = sessionId,
                sessionId = sessionId,
                eventType = com.susagi.trustledger.TrustLedgerEventType.TRANSCRIPT_CAPTURED,
                actor = "SgiGuardianRuntime",
                riskBand = "UNKNOWN",
                summary = "stage=OBSERVATION_RECEIVED channel=${inputChannel.name} words=$words digest=$digest urls=${extractedUrls.size}"
            )
        }
        return task
    }

    private fun resolveTaskTtlMs(): Long {
        return if (customModelClient?.capability?.originClassification == ModelOriginClassification.REMOTE_REFERENCE) {
            customRemoteDeadlineMs.coerceAtLeast(60_000L)
        } else {
            60_000L
        }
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
        if (utterance.isBlank() || sessionId.isBlank()) return null
        val resolvedAuth = resolveTrustedAuthorization(
            context = context,
            sessionId = sessionId,
            isCallObservation = true,
            explicitSubmissionByUser = false
        )
        if (resolvedAuth.revoked || !resolvedAuth.sessionActive || !resolvedAuth.analyzeCallAudioAllowed) {
            return null
        }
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
        val mergedContext = (memorySystem.snapshotSessionSummary(sessionId) + recentWindow)
            .filter { it.isNotBlank() }
            .distinct()
            .takeLast(8)
        val obs = SecurityObservation(
            sessionId = sessionId,
            inputChannel = CanonicalInputType.CALL_TRANSCRIPT,
            source = "live_call_$speaker",
            language = language,
            rawContent = utterance.take(4096),
            conversationContext = mergedContext,
            authorizationContext = resolvedAuth
        )
        return scheduler.submitObservation(
            triggerType = ProactiveTriggerType.TRANSCRIPT_EVENT,
            observation = obs,
            priority = SchedulerPriority.TRANSCRIPT_EVENT,
            ttlMs = resolveTaskTtlMs()
        )
    }

    fun endCallSession(sessionId: String) {
        synchronized(initLock) {
            activeSessions[sessionId]?.let {
                activeSessions[sessionId] = it.copy(active = false, revoked = true)
            }
        }
        scheduler.cancelSession(sessionId)
        memorySystem.closeSessionAndPurge(sessionId)
    }

    data class NativeModelActivationOutcome(
        val verifiedNativeActive: Boolean,
        val rolledBackToBaseline: Boolean,
        val activeModelId: String,
        val readinessStage: ModelReadinessStage,
        val statusMessage: String,
        val latencyMs: Long = 0L
    )

    /**
     * Validates provisioned native `.pte` + tokenizer integrity, initializes ExecuTorch,
     * runs a 1-step structured SGI JSON smoke probe via [AgentResponseParser], and triggers
     * automatic rollback to the verified Llama baseline if a newly staged handover model fails.
     */
    suspend fun activateAndVerifyNativeModel(context: Context): NativeModelActivationOutcome {
        val appCtx = context.applicationContext ?: context
        val mgr = getModelManager(appCtx)
        val engine = getLlamaEngine(appCtx)
        val capability = mgr.resolveActiveModelCapability()

        val strictValidation = mgr.validateModelAsset(mgr.modelFile, verifySha256 = true)
        if (!mgr.isReady() ||
            strictValidation is com.susagi.edgeai.ModelManager.ModelValidationResult.Incompatible ||
            strictValidation is com.susagi.edgeai.ModelManager.ModelValidationResult.InvalidHeader ||
            strictValidation is com.susagi.edgeai.ModelManager.ModelValidationResult.Truncated ||
            strictValidation is com.susagi.edgeai.ModelManager.ModelValidationResult.NotFound
        ) {
            synchronized(initLock) { refreshStatusLocked(null) }
            return NativeModelActivationOutcome(
                verifiedNativeActive = false,
                rolledBackToBaseline = false,
                activeModelId = "Deterministic-Shield",
                readinessStage = _runtimeStatus.value.readinessStage,
                statusMessage = mgr.lastLifecycleError
                    ?: "Native model integrity/provisioning check failed (${mgr.getModelState().name}); deterministic shield active."
            )
        }

        val probePrompt = when (capability.chatTemplate) {
            com.susagi.agent.contracts.ModelChatTemplate.QWEN2_CHATML ->
                "<|im_start|>system\nReturn one JSON object only.<|im_end|>\n" +
                    "<|im_start|>user\nInspect https://sbi-demo.example.net<|im_end|>\n<|im_start|>assistant\n"
            else ->
                "<|begin_of_text|><|start_header_id|>system<|end_header_id|>\n\nReturn one JSON object only.<|eot_id|>" +
                    "<|start_header_id|>user<|end_header_id|>\n\nInspect https://sbi-demo.example.net<|eot_id|>" +
                    "<|start_header_id|>assistant<|end_header_id|>\n\n"
        }

        val bench = engine.generateRawInference(probePrompt, maxSeqLen = 512, stopOnBalancedJson = true)
        val parsedOk = bench.isModelLoaded && com.susagi.agent.contracts.AgentResponseParser.parseDecision(
            rawText = bench.generatedText,
            allowedTools = setOf("inspect_url", "analyze_message", "analyze_domain")
        ).isSuccess

        if (parsedOk) {
            recordModelSmokeTestResult(capability.modelId, true)
            return NativeModelActivationOutcome(
                verifiedNativeActive = engine.isRealNativeJniActive,
                rolledBackToBaseline = false,
                activeModelId = capability.modelId,
                readinessStage = _runtimeStatus.value.readinessStage,
                statusMessage = if (engine.isRealNativeJniActive) {
                    "Verified native ExecuTorch inference for ${capability.modelId} (${bench.totalLatencyMs} ms)."
                } else {
                    "Structured smoke probe executed on non-JNI test backend (${capability.modelId}); hardware JNI pending."
                },
                latencyMs = bench.totalLatencyMs
            )
        }

        val hasStagedManifest = java.io.File(mgr.modelsDir, com.susagi.edgeai.ModelManager.ACTIVE_HANDOVER_MANIFEST_NAME).exists()
        val rolledBack = if (hasStagedManifest) {
            val ok = mgr.rollbackToBaseline()
            if (ok) engine.reinitialize()
            ok
        } else {
            false
        }
        recordModelSmokeTestResult(capability.modelId, false)
        return NativeModelActivationOutcome(
            verifiedNativeActive = false,
            rolledBackToBaseline = rolledBack,
            activeModelId = if (rolledBack) mgr.resolveActiveModelCapability().modelId else capability.modelId,
            readinessStage = _runtimeStatus.value.readinessStage,
            statusMessage = "Native structured probe failed (${bench.error ?: "MALFORMED_OR_UNAVAILABLE"}); rolledBack=$rolledBack",
            latencyMs = bench.totalLatencyMs
        )
    }
}
