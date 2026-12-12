package com.susagi.agent.orchestration

import android.content.Context
import com.susagi.agent.memory.SgiMemorySystem
import com.susagi.agent.policy.AuthorizationContext
import com.susagi.correlation.LightweightThreatGraph
import com.susagi.intelligence.AstraDedicatedSecurityClassifier
import com.susagi.intelligence.CanonicalInputType
import com.susagi.intelligence.CanonicalSecurityAssessment
import com.susagi.intelligence.CanonicalSecurityEvaluator
import com.susagi.intelligence.PromptInjectionGuard
import com.susagi.intelligence.PromptInjectionInspection
import com.susagi.safety.Risk
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.atomic.AtomicLong

data class LayerLatencyStats(
    val count: Int = 0,
    val lastMs: Long = 0L,
    val medianMs: Long = 0L,
    val p95Ms: Long = 0L,
    val maxMs: Long = 0L
)

data class RealTimeProtectionTelemetry(
    val layer1Deterministic: LayerLatencyStats = LayerLatencyStats(),
    val layer2ContextualClassifier: LayerLatencyStats = LayerLatencyStats(),
    val layer3DeepAgentic: LayerLatencyStats = LayerLatencyStats(),
    val duplicatesSuppressed: Int = 0,
    val staleCancelled: Int = 0,
    val lateResponsesIgnored: Int = 0
)

enum class LateMergeStatus {
    PENDING_ASYNC,
    APPLIED,
    MERGED_WITH_DETERMINISTIC_FLOOR,
    IGNORED_STALE_OR_ENDED,
    TIMED_OUT_OR_SKIPPED
}

data class ImmediateProtectionSnapshot(
    val sessionId: String,
    val moduleKey: String,
    val sequenceId: Long,
    val inputChannel: CanonicalInputType,
    val riskBand: Risk,
    val threatCategory: String,
    val classifierScore: Int,
    val canonicalAssessment: CanonicalSecurityAssessment,
    val injectionInspection: PromptInjectionInspection,
    val correlatedHints: List<String>,
    val evidenceItems: List<String>,
    val urgentWarningRequired: Boolean,
    val familyEscalationRecommended: Boolean,
    val layer1DeterministicMs: Long,
    val layer2ClassifierMs: Long,
    val layer3TaskId: String?,
    val layer3Scheduled: Boolean
)

data class LayeredProtectionHandle(
    val immediate: ImmediateProtectionSnapshot,
    val asyncResult: CompletableDeferred<AsyncInvestigationUpdate>
)

data class AsyncInvestigationUpdate(
    val observationId: String?,
    val sequenceId: Long,
    val effectiveRiskBand: Risk,
    val modelInfluencedOutcome: Boolean,
    val mergeStatus: LateMergeStatus,
    val trace: AgentExecutionTrace?,
    val layer3LatencyMs: Long
)

/**
 * Real-Time Non-Blocking Layered Protection Coordinator (Directive 025 Phase 3).
 * - Layer 1: Immediate deterministic threat evaluation (zero LLM or network wait).
 * - Layer 2: Fast lightweight contextual classifier + cross-channel entity correlation.
 * - Layer 3: Asynchronous priority-scheduled deep SGI investigation with stale-task
 *   cancellation, duplicate suppression, and monotonic late-response safety.
 */
class RealTimeProtectionCoordinator(
    private val memorySystem: SgiMemorySystem,
    private val threatGraph: LightweightThreatGraph,
    private val scheduler: SgiProactiveScheduler,
    private val orchestratorProvider: (Context?) -> GuardianAgentOrchestrator,
    private val sessionActiveCheck: (String) -> Boolean,
    private val revokedCheck: (String) -> Boolean,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
) {
    private val lock = Any()
    private val sequenceCounter = AtomicLong(0L)
    private val latestSequenceBySession = mutableMapOf<String, Long>()
    private val inFlightObsByModuleSession = mutableMapOf<String, String>()

    private val layer1Samples = ArrayDeque<Long>()
    private val layer2Samples = ArrayDeque<Long>()
    private val layer3Samples = ArrayDeque<Long>()
    private var duplicatesSuppressed = 0
    private var staleCancelled = 0
    private var lateResponsesIgnored = 0

    private val _telemetry = MutableStateFlow(RealTimeProtectionTelemetry())
    val telemetry: StateFlow<RealTimeProtectionTelemetry> = _telemetry.asStateFlow()

    private fun riskRank(r: Risk): Int = when (r) {
        Risk.LOW -> 0
        Risk.UNKNOWN -> 1
        Risk.REVIEW -> 2
        Risk.HIGH -> 3
    }

    private fun maxRisk(a: Risk, b: Risk): Risk = if (riskRank(a) >= riskRank(b)) a else b

    private fun recordSampleLocked(queue: ArrayDeque<Long>, valueMs: Long) {
        queue.addLast(valueMs.coerceAtLeast(0L))
        if (queue.size > 64) queue.removeFirst()
    }

    private fun buildStatsLocked(queue: ArrayDeque<Long>): LayerLatencyStats {
        if (queue.isEmpty()) return LayerLatencyStats()
        val sorted = queue.sorted()
        val p95Idx = (((sorted.size - 1) * 95) / 100).coerceIn(0, sorted.size - 1)
        return LayerLatencyStats(
            count = sorted.size,
            lastMs = queue.last(),
            medianMs = sorted[sorted.size / 2],
            p95Ms = sorted[p95Idx],
            maxMs = sorted.last()
        )
    }

    private fun publishTelemetryLocked() {
        _telemetry.value = RealTimeProtectionTelemetry(
            layer1Deterministic = buildStatsLocked(layer1Samples),
            layer2ContextualClassifier = buildStatsLocked(layer2Samples),
            layer3DeepAgentic = buildStatsLocked(layer3Samples),
            duplicatesSuppressed = duplicatesSuppressed,
            staleCancelled = staleCancelled,
            lateResponsesIgnored = lateResponsesIgnored
        )
    }

    /**
     * Executes Layer 1 (Deterministic) & Layer 2 (Lightweight Contextual Classifier + Cross-Channel Memory)
     * immediately without waiting on LLM inference, and dispatches Layer 3 asynchronously.
     */
    suspend fun evaluateLayeredNonBlocking(
        context: Context?,
        moduleKey: String,
        triggerType: ProactiveTriggerType,
        inputChannel: CanonicalInputType,
        rawContent: String,
        source: String,
        sessionId: String,
        explicitUrls: List<String> = emptyList(),
        extractedVpa: String? = null,
        language: String = "en",
        conversationContext: List<String> = emptyList(),
        authorizationContext: AuthorizationContext? = null,
        asyncTtlMs: Long = 15_000L
    ): LayeredProtectionHandle {
        val seqId = sequenceCounter.incrementAndGet()
        val moduleSessionKey = "$moduleKey:$sessionId"

        // --- LAYER 1: Immediate Deterministic Safety Evaluation ---
        val l1StartNs = System.nanoTime()
        val injection = PromptInjectionGuard.inspectUntrustedInput(rawContent)
        val explicitUrl = explicitUrls.firstOrNull() ?: if (inputChannel == CanonicalInputType.URL) rawContent.trim() else null
        val canonical = CanonicalSecurityEvaluator.assess(
            inputType = inputChannel,
            rawText = rawContent,
            explicitUrl = explicitUrl,
            language = language
        )
        val layer1Ms = ((System.nanoTime() - l1StartNs) / 1_000_000L).coerceAtLeast(0L)

        // --- LAYER 2: Lightweight Contextual Classifier + Fast Cross-Channel Entity Correlation ---
        val l2StartNs = System.nanoTime()
        val finding = AstraDedicatedSecurityClassifier.classify(rawContent)
        val l2Risk = when {
            finding.confidenceStatus == "CONFIRMED_HIGH" || finding.modelScore >= 80 -> Risk.HIGH
            finding.confidenceStatus == "CAUTION_REVIEW" || finding.modelScore >= 45 -> Risk.REVIEW
            else -> Risk.LOW
        }
        val combinedImmediateRisk = maxRisk(canonical.riskBand, l2Risk)
        val combinedCategory = if (l2Risk == Risk.HIGH && canonical.riskBand != Risk.HIGH) {
            finding.threatCategory
        } else {
            canonical.threatCategory
        }
        val fastScore = maxOf(
            when (canonical.riskBand) {
                Risk.HIGH -> 88
                Risk.REVIEW -> 55
                Risk.UNKNOWN -> 45
                Risk.LOW -> 15
            },
            finding.modelScore
        )
        val correlated = memorySystem.correlateFastObservation(
            sessionId = sessionId,
            channel = inputChannel.name,
            rawText = rawContent,
            explicitUrls = explicitUrls,
            callerOrSender = source,
            observedRiskBand = combinedImmediateRisk.name,
            threatCategory = combinedCategory,
            findingSummary = canonical.explanationEn,
            threatGraph = threatGraph
        )
        val combinedEvidence = (canonical.detectedEvidence + finding.evidence +
            if (injection.detectedInjectionAttempt) {
                listOf("Prompt-injection directives neutralized: ${injection.matchedDirectives.joinToString()}")
            } else {
                emptyList()
            }).distinct()
        val layer2Ms = ((System.nanoTime() - l2StartNs) / 1_000_000L).coerceAtLeast(0L)

        // Cancel superseded in-flight Layer 3 investigation for the same (module, session)
        val prevObsToCancel: String?
        synchronized(lock) {
            latestSequenceBySession[sessionId] = seqId
            prevObsToCancel = inFlightObsByModuleSession[moduleSessionKey]
            recordSampleLocked(layer1Samples, layer1Ms)
            recordSampleLocked(layer2Samples, layer2Ms)
        }
        if (prevObsToCancel != null && scheduler.cancelObservation(prevObsToCancel)) {
            synchronized(lock) { staleCancelled++ }
        }

        // Priority scheduling: active HIGH sessions preempt low-priority background work
        val priority = when {
            combinedImmediateRisk == Risk.HIGH -> SchedulerPriority.FAST_CHECK
            inputChannel == CanonicalInputType.CALL_TRANSCRIPT && combinedImmediateRisk == Risk.REVIEW -> SchedulerPriority.FAST_CHECK
            combinedImmediateRisk == Risk.REVIEW -> SchedulerPriority.CRITICAL_INVESTIGATION
            inputChannel == CanonicalInputType.CALL_TRANSCRIPT -> SchedulerPriority.TRANSCRIPT_EVENT
            triggerType == ProactiveTriggerType.NOTIFICATION_OBSERVATION -> SchedulerPriority.BACKGROUND
            else -> SchedulerPriority.CRITICAL_INVESTIGATION
        }

        val resolvedAuth = authorizationContext ?: SgiGuardianRuntime.resolveTrustedAuthorization(
            context = context,
            sessionId = sessionId,
            isCallObservation = inputChannel == CanonicalInputType.CALL_TRANSCRIPT,
            explicitSubmissionByUser = triggerType != ProactiveTriggerType.NOTIFICATION_OBSERVATION
        )

        val asyncDeferred = CompletableDeferred<AsyncInvestigationUpdate>()
        var task: ScheduledObservationTask? = null
        if (rawContent.isNotBlank() && !resolvedAuth.revoked &&
            (resolvedAuth.inspectSubmittedContentAllowed || resolvedAuth.explicitOwnerConsent || resolvedAuth.analyzeCallAudioAllowed)
        ) {
            val orch = orchestratorProvider(context)
            val obs = SecurityObservation(
                sessionId = sessionId,
                inputChannel = inputChannel,
                source = source,
                language = language,
                rawContent = rawContent.take(8192),
                extractedUrls = explicitUrls,
                extractedVpa = extractedVpa,
                conversationContext = conversationContext,
                authorizationContext = resolvedAuth
            )
            task = scheduler.submitObservation(
                triggerType = triggerType,
                observation = obs,
                priority = priority,
                ttlMs = asyncTtlMs
            )
            if (task == null) {
                synchronized(lock) { duplicatesSuppressed++ }
                asyncDeferred.complete(
                    AsyncInvestigationUpdate(
                        observationId = null,
                        sequenceId = seqId,
                        effectiveRiskBand = combinedImmediateRisk,
                        modelInfluencedOutcome = false,
                        mergeStatus = LateMergeStatus.TIMED_OUT_OR_SKIPPED,
                        trace = null,
                        layer3LatencyMs = 0L
                    )
                )
            } else {
                synchronized(lock) {
                    inFlightObsByModuleSession[moduleSessionKey] = task.observationId
                }
                scope.launch {
                    val l3Start = System.nanoTime()
                    val trace = scheduler.awaitObservation(task.observationId, timeoutMs = asyncTtlMs + 500L)
                    val l3Ms = ((System.nanoTime() - l3Start) / 1_000_000L).coerceAtLeast(0L)
                    val merged = mergeAsyncTraceSafely(
                        moduleSessionKey = moduleSessionKey,
                        sessionId = sessionId,
                        observationId = task.observationId,
                        sequenceId = seqId,
                        immediateRisk = combinedImmediateRisk,
                        trace = trace,
                        layer3LatencyMs = l3Ms
                    )
                    asyncDeferred.complete(merged)
                }
            }
        } else {
            asyncDeferred.complete(
                AsyncInvestigationUpdate(
                    observationId = null,
                    sequenceId = seqId,
                    effectiveRiskBand = combinedImmediateRisk,
                    modelInfluencedOutcome = false,
                    mergeStatus = LateMergeStatus.TIMED_OUT_OR_SKIPPED,
                    trace = null,
                    layer3LatencyMs = 0L
                )
            )
        }

        synchronized(lock) { publishTelemetryLocked() }

        val immediate = ImmediateProtectionSnapshot(
            sessionId = sessionId,
            moduleKey = moduleKey,
            sequenceId = seqId,
            inputChannel = inputChannel,
            riskBand = combinedImmediateRisk,
            threatCategory = combinedCategory,
            classifierScore = fastScore,
            canonicalAssessment = canonical,
            injectionInspection = injection,
            correlatedHints = correlated.hints,
            evidenceItems = combinedEvidence,
            urgentWarningRequired = combinedImmediateRisk == Risk.HIGH,
            familyEscalationRecommended = fastScore >= 75 || (fastScore >= 60 && correlated.hints.isNotEmpty()),
            layer1DeterministicMs = layer1Ms,
            layer2ClassifierMs = layer2Ms,
            layer3TaskId = task?.observationId,
            layer3Scheduled = task != null
        )
        return LayeredProtectionHandle(immediate = immediate, asyncResult = asyncDeferred)
    }

    /**
     * Safely merges an asynchronous Layer 3 trace while ignoring late responses from
     * superseded sequences, ended call sessions, or revoked permissions, and never
     * downgrading urgent Layer 1/2 warnings.
     */
    fun mergeAsyncTraceSafely(
        moduleSessionKey: String,
        sessionId: String,
        observationId: String,
        sequenceId: Long,
        immediateRisk: Risk,
        trace: AgentExecutionTrace?,
        layer3LatencyMs: Long
    ): AsyncInvestigationUpdate {
        synchronized(lock) {
            if (inFlightObsByModuleSession[moduleSessionKey] == observationId) {
                inFlightObsByModuleSession.remove(moduleSessionKey)
            }
            val latestSeq = latestSequenceBySession[sessionId] ?: 0L
            val sessionStillActive = sessionActiveCheck(sessionId) && !revokedCheck(sessionId)
            val isStale = !sessionStillActive || sequenceId < latestSeq || trace == null

            recordSampleLocked(layer3Samples, layer3LatencyMs)

            if (trace == null && sessionStillActive && sequenceId == latestSeq) {
                publishTelemetryLocked()
                return AsyncInvestigationUpdate(
                    observationId = observationId,
                    sequenceId = sequenceId,
                    effectiveRiskBand = immediateRisk,
                    modelInfluencedOutcome = false,
                    mergeStatus = LateMergeStatus.TIMED_OUT_OR_SKIPPED,
                    trace = null,
                    layer3LatencyMs = layer3LatencyMs
                )
            }

            if (isStale) {
                lateResponsesIgnored++
                publishTelemetryLocked()
                return AsyncInvestigationUpdate(
                    observationId = observationId,
                    sequenceId = sequenceId,
                    effectiveRiskBand = immediateRisk,
                    modelInfluencedOutcome = false,
                    mergeStatus = LateMergeStatus.IGNORED_STALE_OR_ENDED,
                    trace = null,
                    layer3LatencyMs = layer3LatencyMs
                )
            }

            val traceRisk = trace!!.canonicalAssessment.riskBand
            val effectiveRisk = maxRisk(immediateRisk, traceRisk)
            val mergeStatus = if (riskRank(immediateRisk) > riskRank(traceRisk)) {
                LateMergeStatus.MERGED_WITH_DETERMINISTIC_FLOOR
            } else {
                LateMergeStatus.APPLIED
            }
            publishTelemetryLocked()
            return AsyncInvestigationUpdate(
                observationId = observationId,
                sequenceId = sequenceId,
                effectiveRiskBand = effectiveRisk,
                modelInfluencedOutcome = trace.modelInfluencedOutcome,
                mergeStatus = mergeStatus,
                trace = trace,
                layer3LatencyMs = layer3LatencyMs
            )
        }
    }

    fun resetTelemetryForTesting() {
        synchronized(lock) {
            latestSequenceBySession.clear()
            inFlightObsByModuleSession.clear()
            layer1Samples.clear()
            layer2Samples.clear()
            layer3Samples.clear()
            duplicatesSuppressed = 0
            staleCancelled = 0
            lateResponsesIgnored = 0
            publishTelemetryLocked()
        }
    }
}
