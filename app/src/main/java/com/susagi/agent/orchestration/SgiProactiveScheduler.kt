package com.susagi.agent.orchestration

import com.susagi.agent.contracts.ThreatRelevance
import com.susagi.agent.evidence.EvidenceRecord
import com.susagi.agent.evidence.EvidenceValidationResult
import com.susagi.agent.evidence.EvidenceVerificationStatus
import com.susagi.agent.policy.AuthorizationContext
import com.susagi.safety.Risk
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.withTimeoutOrNull
import java.security.MessageDigest
import java.util.UUID

enum class DynamicIncidentRiskState {
    LOW,
    REVIEW,
    HIGH,
    CRITICAL_CANDIDATE,
    UNKNOWN
}

enum class AcceptanceGateId {
    GATE_A_DETERMINISTIC_PROTECTION,
    GATE_B_NATIVE_MODEL_INFERENCE,
    GATE_C_LLM_TOOL_SELECTION,
    GATE_D_MULTI_STEP_AGENT_INVESTIGATION,
    GATE_E_VERIFIED_ANDROID_NAVIGATION,
    GATE_F_REAL_SPEECH_RECOGNITION,
    GATE_G_TWO_CLIENT_COMMUNICATION,
    GATE_H_ACTUAL_CALL_INTERVENTION,
    GATE_I_GENUINE_TRUSTED_SMS,
    GATE_J_AUTHORIZED_PROTECTIVE_CALL,
    GATE_K_CROSS_CHANNEL_INTELLIGENCE,
    GATE_L_REVIEWABLE_INCIDENT_REPORTING,
    GATE_M_FINE_TUNED_INTELLIGENCE
}

enum class AcceptanceGateStatus {
    VERIFIED_ON_TEST_HARNESS,
    EMULATOR_VERIFIED,
    PENDING_HARSH_MODEL_OR_CREDS,
    BLOCKED_EXTERNAL
}

enum class ProactiveTriggerType {
    SHARE_MESSAGE,
    SHARE_URL,
    LINK_HANDLED,
    QR_COMPLETED,
    UPI_INSPECTED,
    NOTIFICATION_OBSERVATION,
    TRANSCRIPT_EVENT,
    CORROBORATING_EVIDENCE,
    UNRESOLVED_INCIDENT_UPDATE
}

enum class SchedulerPriority(val rank: Int) {
    FAST_CHECK(0),
    CRITICAL_INVESTIGATION(1),
    TRANSCRIPT_EVENT(2),
    USER_EXPLANATION(3),
    BACKGROUND(4)
}

enum class ScheduledTaskStatus {
    QUEUED,
    RUNNING,
    COMPLETED,
    CANCELLED,
    EXPIRED,
    FAILED,
    DROPPED
}

data class ScheduledObservationTask(
    val keyDigest: String,
    val triggerType: ProactiveTriggerType,
    val priority: SchedulerPriority,
    val enqueuedAtMs: Long,
    val observationId: String = "obs-${UUID.randomUUID().toString().take(8)}",
    val sessionId: String = "default-session",
    val incidentId: String? = null,
    val observation: SecurityObservation? = null,
    val authorizationScope: AuthorizationContext = AuthorizationContext(),
    val createdMonotonicNs: Long = System.nanoTime(),
    val expiresAtMs: Long = enqueuedAtMs + 60_000L,
    val status: ScheduledTaskStatus = ScheduledTaskStatus.QUEUED,
    val error: String? = null,
    val queueWaitMs: Long = 0L
)

data class SchedulerTelemetry(
    val queueDepth: Int,
    val droppedObservations: Int,
    val deduplicatedSkips: Int,
    val completedExecutions: Int,
    val expiredSkips: Int,
    val cancelledTasks: Int,
    val failedExecutions: Int,
    val lastLatencyMs: Long,
    val degradedIntelligenceActive: Boolean
)

/**
 * Live bounded proactive observation scheduler (Directive 018 Parts 12 & 21 / Directive 019 §3):
 * - Session-scoped debouncing & bounded duplicate cache eviction.
 * - Priority preemption under queue saturation + monotonic deadline/expiry guards.
 * - Live coroutine execution worker dispatching observations to [GuardianAgentOrchestrator].
 * - Cancellation by session or observation ID and recoverable overload/degraded telemetry.
 */
class SgiProactiveScheduler(
    private val maxQueueDepth: Int = 16,
    private val debounceWindowMs: Long = 3_000L,
    private val defaultTaskTtlMs: Long = 60_000L,
    private val monotonicNs: () -> Long = { System.nanoTime() },
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) {
    private val lock = Any()
    private val queue = mutableListOf<ScheduledObservationTask>()
    private val taskRegistry = linkedMapOf<String, ScheduledObservationTask>()
    private val completionFutures = mutableMapOf<String, CompletableDeferred<AgentExecutionTrace?>>()
    private val recentDigestsMs = mutableMapOf<String, Long>()
    private val cancelledObservations = mutableSetOf<String>()
    private val cancelledSessions = mutableSetOf<String>()

    private var droppedCount = 0
    private var dedupSkips = 0
    private var completedCount = 0
    private var expiredCount = 0
    private var cancelledCount = 0
    private var failedCount = 0
    private var lastLatencyMs = 0L
    private var overloadRecent: Boolean = false
    private var cleanRunsSinceOverload: Int = 0

    private var workerScope: CoroutineScope? = null
    private var workerJob: Job? = null
    private var lastLaunchedWorkerJob: Job? = null
    private var activeTaskSessionId: String? = null
    private var activeTaskJob: Job? = null
    private var wakeSignal = Channel<Unit>(Channel.CONFLATED)

    @Volatile
    private var onTraceCompleted: ((ScheduledObservationTask, AgentExecutionTrace) -> Unit)? = null

    /**
     * Backward-compatible lightweight trigger queue API.
     */
    fun submitTrigger(
        triggerType: ProactiveTriggerType,
        normalizedContent: String,
        priority: SchedulerPriority = SchedulerPriority.CRITICAL_INVESTIGATION,
        sessionId: String = "default-session"
    ): Boolean = enqueueInternal(
        triggerType = triggerType,
        normalizedContent = normalizedContent,
        priority = priority,
        observation = null,
        sessionId = sessionId,
        incidentId = null,
        authorizationScope = AuthorizationContext(),
        ttlMs = defaultTaskTtlMs
    ) != null

    /**
     * Enqueues a live [SecurityObservation] for bounded execution by the coroutine worker.
     * Identical payloads across different sessions are NOT deduplicated against each other.
     */
    fun submitObservation(
        triggerType: ProactiveTriggerType,
        observation: SecurityObservation,
        priority: SchedulerPriority = SchedulerPriority.CRITICAL_INVESTIGATION,
        incidentId: String? = null,
        ttlMs: Long = defaultTaskTtlMs
    ): ScheduledObservationTask? = enqueueInternal(
        triggerType = triggerType,
        normalizedContent = observation.rawContent,
        priority = priority,
        observation = observation,
        sessionId = observation.sessionId,
        incidentId = incidentId,
        authorizationScope = observation.authorizationContext,
        ttlMs = ttlMs
    )

    private fun enqueueInternal(
        triggerType: ProactiveTriggerType,
        normalizedContent: String,
        priority: SchedulerPriority,
        observation: SecurityObservation?,
        sessionId: String,
        incidentId: String?,
        authorizationScope: AuthorizationContext,
        ttlMs: Long
    ): ScheduledObservationTask? {
        val queuedTask: ScheduledObservationTask?
        synchronized(lock) {
            cancelledSessions.remove(sessionId)
            val now = clockMs()
            val monoNow = monotonicNs()
            // Purge expired queued tasks before admission
            val expiredIt = queue.iterator()
            while (expiredIt.hasNext()) {
                val existing = expiredIt.next()
                if (now > existing.expiresAtMs || ((monoNow - existing.createdMonotonicNs) / 1_000_000L) > ttlMs) {
                    expiredIt.remove()
                    expiredCount++
                    markTerminalLocked(existing.copy(status = ScheduledTaskStatus.EXPIRED), null)
                }
            }

            // Session-scoped dedup key so identical text in two different sessions is analyzed independently
            val digest = sha256("${sessionId}:${triggerType.name}:${normalizedContent.trim()}")
            val prev = recentDigestsMs[digest]
            if (prev != null && (now - prev) < debounceWindowMs) {
                dedupSkips++
                return null
            }
            recentDigestsMs[digest] = now
            if (recentDigestsMs.size > 128) {
                val cutoff = now - debounceWindowMs * 4
                recentDigestsMs.entries.removeAll { it.value < cutoff }
                if (recentDigestsMs.size > 128) {
                    val toDrop = recentDigestsMs.keys.take(recentDigestsMs.size - 128)
                    toDrop.forEach { recentDigestsMs.remove(it) }
                }
            }

            if (queue.size >= maxQueueDepth) {
                val lowest = queue.maxByOrNull { it.priority.rank }
                if (lowest != null && priority.rank < lowest.priority.rank) {
                    queue.remove(lowest)
                    droppedCount++
                    overloadRecent = true
                    cleanRunsSinceOverload = 0
                    markTerminalLocked(lowest.copy(status = ScheduledTaskStatus.DROPPED), null)
                } else {
                    droppedCount++
                    overloadRecent = true
                    cleanRunsSinceOverload = 0
                    return null
                }
            }

            val task = ScheduledObservationTask(
                keyDigest = digest,
                triggerType = triggerType,
                priority = priority,
                enqueuedAtMs = now,
                observationId = observation?.observationId ?: "obs-${UUID.randomUUID().toString().take(8)}",
                sessionId = sessionId,
                incidentId = incidentId,
                observation = observation,
                authorizationScope = authorizationScope,
                createdMonotonicNs = monoNow,
                expiresAtMs = now + ttlMs,
                status = ScheduledTaskStatus.QUEUED
            )
            queue.add(task)
            queue.sortWith(compareBy<ScheduledObservationTask> { it.priority.rank }.thenBy { it.createdMonotonicNs })
            taskRegistry[task.observationId] = task
            completionFutures[task.observationId] = CompletableDeferred()
            pruneRegistryLocked()
            queuedTask = task
        }
        wakeSignal.trySend(Unit)
        return queuedTask
    }

    /**
     * Starts a bounded coroutine dispatcher consuming queued [ScheduledObservationTask]s via [orchestrator].
     */
    fun startWorker(
        orchestrator: GuardianAgentOrchestrator,
        scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default),
        onCompleted: ((ScheduledObservationTask, AgentExecutionTrace) -> Unit)? = null
    ) {
        val localSignal = Channel<Unit>(Channel.CONFLATED)
        synchronized(lock) {
            val prev = lastLaunchedWorkerJob
            workerJob?.cancel()
            wakeSignal = localSignal
            workerScope = scope
            onTraceCompleted = onCompleted
            val newJob = scope.launch {
                prev?.let { runCatching { it.cancelAndJoin() } }
                while (isActive) {
                    val nextTask = pollNextExecutableOrWait(localSignal)
                    if (nextTask == null) continue
                    executeTask(orchestrator, nextTask)
                }
            }
            workerJob = newJob
            lastLaunchedWorkerJob = newJob
        }
        localSignal.trySend(Unit)
    }

    private suspend fun pollNextExecutableOrWait(
        signal: Channel<Unit> = wakeSignal
    ): ScheduledObservationTask? {
        while (true) {
            synchronized(lock) {
                val task = queue.removeFirstOrNull()
                if (task != null) {
                    val now = clockMs()
                    val isCancelled = task.observationId in cancelledObservations || task.sessionId in cancelledSessions
                    val isExpired = now > task.expiresAtMs
                    when {
                        isCancelled -> {
                            cancelledCount++
                            markTerminalLocked(task.copy(status = ScheduledTaskStatus.CANCELLED), null)
                            return@synchronized null
                        }
                        isExpired -> {
                            expiredCount++
                            markTerminalLocked(task.copy(status = ScheduledTaskStatus.EXPIRED), null)
                            return@synchronized null
                        }
                        else -> {
                            val waitMs = (now - task.enqueuedAtMs).coerceAtLeast(0L)
                            val running = task.copy(status = ScheduledTaskStatus.RUNNING, queueWaitMs = waitMs)
                            taskRegistry[running.observationId] = running
                            return running
                        }
                    }
                }
            }
            signal.receive()
        }
    }

    private suspend fun executeTask(orchestrator: GuardianAgentOrchestrator, task: ScheduledObservationTask) {
        val obs = task.observation
        if (obs == null) {
            synchronized(lock) {
                completedCount++
                markTerminalLocked(task.copy(status = ScheduledTaskStatus.COMPLETED), null)
            }
            return
        }
        val startNs = monotonicNs()
        try {
            val remainingMs = (task.expiresAtMs - clockMs()).coerceAtLeast(100L)
            val trace = supervisorScope {
                val child = async {
                    withTimeoutOrNull(remainingMs) {
                        orchestrator.investigate(
                            observation = obs,
                            queueWaitMs = task.queueWaitMs,
                            schedulerExpirationMs = (task.expiresAtMs - task.enqueuedAtMs).coerceAtLeast(0L)
                        )
                    }
                }
                synchronized(lock) {
                    activeTaskSessionId = task.sessionId
                    activeTaskJob = child
                }
                try {
                    child.await()
                } finally {
                    synchronized(lock) {
                        if (activeTaskJob === child) {
                            activeTaskJob = null
                            activeTaskSessionId = null
                        }
                    }
                }
            }
            val elapsedMs = ((monotonicNs() - startNs) / 1_000_000L).coerceAtLeast(0L)
            val wasCancelled = synchronized(lock) {
                task.observationId in cancelledObservations || task.sessionId in cancelledSessions
            }
            if (!wasCancelled && trace != null) {
                onTraceCompleted?.invoke(task.copy(status = ScheduledTaskStatus.COMPLETED), trace)
            }
            synchronized(lock) {
                lastLatencyMs = elapsedMs
                val cancelledNow = wasCancelled || task.observationId in cancelledObservations || task.sessionId in cancelledSessions
                if (cancelledNow) {
                    cancelledCount++
                    markTerminalLocked(task.copy(status = ScheduledTaskStatus.CANCELLED), null)
                } else if (trace == null) {
                    expiredCount++
                    overloadRecent = true
                    cleanRunsSinceOverload = 0
                    markTerminalLocked(task.copy(status = ScheduledTaskStatus.EXPIRED, error = "EXECUTION_TIMEOUT"), null)
                } else {
                    completedCount++
                    if (elapsedMs <= 3_500L && queue.size <= (maxQueueDepth / 2).coerceAtLeast(1)) {
                        cleanRunsSinceOverload++
                        if (cleanRunsSinceOverload >= 2) {
                            overloadRecent = false
                        }
                    }
                    markTerminalLocked(task.copy(status = ScheduledTaskStatus.COMPLETED), trace)
                }
            }
        } catch (c: CancellationException) {
            synchronized(lock) {
                cancelledCount++
                markTerminalLocked(task.copy(status = ScheduledTaskStatus.CANCELLED), null)
            }
            if (!currentCoroutineContext().isActive) {
                throw c
            }
        } catch (t: Throwable) {
            synchronized(lock) {
                failedCount++
                lastLatencyMs = ((monotonicNs() - startNs) / 1_000_000L).coerceAtLeast(0L)
                markTerminalLocked(task.copy(status = ScheduledTaskStatus.FAILED, error = t.message), null)
            }
        }
    }

    suspend fun awaitObservation(observationId: String, timeoutMs: Long = 10_000L): AgentExecutionTrace? {
        val deferred = synchronized(lock) { completionFutures[observationId] } ?: return null
        return withTimeoutOrNull(timeoutMs) { deferred.await() }
    }

    fun getTaskStatus(observationId: String): ScheduledTaskStatus? = synchronized(lock) {
        taskRegistry[observationId]?.status
    }

    fun cancelObservation(observationId: String): Boolean = synchronized(lock) {
        cancelledObservations.add(observationId)
        val idx = queue.indexOfFirst { it.observationId == observationId }
        if (idx >= 0) {
            val removed = queue.removeAt(idx)
            cancelledCount++
            markTerminalLocked(removed.copy(status = ScheduledTaskStatus.CANCELLED), null)
            true
        } else {
            taskRegistry[observationId]?.status == ScheduledTaskStatus.RUNNING
        }
    }

    fun cancelSession(sessionId: String): Int = synchronized(lock) {
        cancelledSessions.add(sessionId)
        if (activeTaskSessionId == sessionId) {
            activeTaskJob?.cancel()
        }
        var removed = 0
        val it = queue.iterator()
        while (it.hasNext()) {
            val task = it.next()
            if (task.sessionId == sessionId) {
                it.remove()
                removed++
                cancelledCount++
                markTerminalLocked(task.copy(status = ScheduledTaskStatus.CANCELLED), null)
            }
        }
        removed
    }

    fun stopWorker() {
        synchronized(lock) {
            activeTaskJob?.cancel()
            activeTaskJob = null
            activeTaskSessionId = null
            workerJob?.cancel()
            workerJob = null
            while (queue.isNotEmpty()) {
                val leftover = queue.removeAt(0)
                markTerminalLocked(leftover.copy(status = ScheduledTaskStatus.CANCELLED), null)
            }
            cancelledObservations.clear()
            cancelledSessions.clear()
            recentDigestsMs.clear()
            wakeSignal.tryReceive()
        }
    }

    suspend fun stopWorkerAndAwait() {
        val jobToJoin = synchronized(lock) {
            activeTaskJob?.cancel()
            activeTaskJob = null
            activeTaskSessionId = null
            val prev = workerJob ?: lastLaunchedWorkerJob
            workerJob = null
            lastLaunchedWorkerJob = null
            while (queue.isNotEmpty()) {
                val leftover = queue.removeAt(0)
                markTerminalLocked(leftover.copy(status = ScheduledTaskStatus.CANCELLED), null)
            }
            cancelledObservations.clear()
            cancelledSessions.clear()
            recentDigestsMs.clear()
            wakeSignal.tryReceive()
            prev
        }
        jobToJoin?.cancelAndJoin()
    }

    fun pollNext(): ScheduledObservationTask? = synchronized(lock) {
        queue.removeFirstOrNull()
    }

    fun recordExecutionLatency(durationMs: Long) = synchronized(lock) {
        lastLatencyMs = durationMs
        if (durationMs > 3_500L) {
            overloadRecent = true
            cleanRunsSinceOverload = 0
        } else if (queue.size <= (maxQueueDepth / 2).coerceAtLeast(1)) {
            cleanRunsSinceOverload++
            if (cleanRunsSinceOverload >= 2) {
                overloadRecent = false
            }
        }
    }

    fun telemetry(): SchedulerTelemetry = synchronized(lock) {
        SchedulerTelemetry(
            queueDepth = queue.size,
            droppedObservations = droppedCount,
            deduplicatedSkips = dedupSkips,
            completedExecutions = completedCount,
            expiredSkips = expiredCount,
            cancelledTasks = cancelledCount,
            failedExecutions = failedCount,
            lastLatencyMs = lastLatencyMs,
            degradedIntelligenceActive = overloadRecent || lastLatencyMs > 3_500L
        )
    }

    private fun markTerminalLocked(task: ScheduledObservationTask, trace: AgentExecutionTrace?) {
        taskRegistry[task.observationId] = task
        completionFutures[task.observationId]?.complete(trace)
    }

    private fun pruneRegistryLocked() {
        if (taskRegistry.size > 128) {
            val oldest = taskRegistry.keys.first()
            taskRegistry.remove(oldest)
            completionFutures.remove(oldest)
        }
    }

    private fun sha256(s: String): String =
        MessageDigest.getInstance("SHA-256").digest(s.toByteArray()).joinToString("") { "%02x".format(it) }
}

data class ReflectionOutcome(
    val passed: Boolean,
    val contradictoryDowngradeBlocked: Boolean,
    val unsupportedClaims: List<String>,
    val correctionPromptFeedback: String? = null,
    val unsupportedEscalationBlocked: Boolean = false,
    val forgedOrStaleEvidenceBlocked: Boolean = false,
    val modelOutputDiscarded: Boolean = false,
    val discardReason: String? = null,
    val actionableHighThreatCount: Int = 0
)

/**
 * Semantic verification / reflection guard run before finalizing an agent decision (Directive 018 Part 6 / Directive 019 §5).
 * Replaces naive string-keyword matching with typed [ThreatRelevance], session/incident binding, expiry,
 * destination consistency, and corroboration checks.
 */
object AgentReflector {
    fun verifyCandidateAssessment(
        claimedRisk: Risk,
        claimedEvidenceIds: List<String>,
        invalidEvidenceIds: List<String>,
        registeredEvidence: List<EvidenceRecord>,
        sessionId: String? = null,
        nowMs: Long? = null,
        validationDetail: EvidenceValidationResult? = null,
        allowSpecializedSemanticCatch: Boolean = false
    ): ReflectionOutcome {
        val activeDeduplicated = registeredEvidence
            .filter {
                (nowMs == null || it.expiresAtMs >= nowMs) &&
                    (sessionId == null || it.sessionId == sessionId) &&
                    it.verificationStatus != EvidenceVerificationStatus.FAILED &&
                    it.verificationStatus != EvidenceVerificationStatus.STALE_OR_EXPIRED
            }
            .distinctBy { it.semanticDedupKey() }

        val actionableHighFindings = activeDeduplicated.filter { it.isActionableDangerFloor() }
        val effectiveRejected = (invalidEvidenceIds + validationDetail?.rejectedIds.orEmpty()).distinct()

        // 1. Refuse contradictory downgrade of active verified/corroborated HIGH threats
        if (claimedRisk == Risk.LOW && actionableHighFindings.isNotEmpty()) {
            return ReflectionOutcome(
                passed = false,
                contradictoryDowngradeBlocked = true,
                unsupportedClaims = effectiveRejected,
                correctionPromptFeedback = "Contradictory conclusion blocked: ${actionableHighFindings.size} verified high-threat findings cannot be downgraded to LOW/safe.",
                actionableHighThreatCount = actionableHighFindings.size
            )
        }

        // 2. Refuse forged, expired, cross-incident, cross-session, failed-tool, or destination-mismatched citations
        if (effectiveRejected.isNotEmpty()) {
            val detailText = validationDetail?.rejectionReasons
                ?.entries
                ?.joinToString { "${it.key}:${it.value}" }
                ?: effectiveRejected.joinToString()
            return ReflectionOutcome(
                passed = false,
                contradictoryDowngradeBlocked = false,
                unsupportedClaims = effectiveRejected,
                correctionPromptFeedback = "Rejected unregistered/stale/mismatched evidence ($detailText); cite only valid in-session evidence.",
                forgedOrStaleEvidenceBlocked = true,
                actionableHighThreatCount = actionableHighFindings.size
            )
        }

        // 3. Refuse unsupported HIGH/REVIEW escalations when cited evidence contains ONLY benign/informational/uncertain entries
        //    (Unless an authenticated specialized model genuinely flags semantic fraud over a succeeded non-failed observation.)
        if (claimedRisk == Risk.HIGH || claimedRisk == Risk.REVIEW) {
            val citedRecords = activeDeduplicated.filter { it.evidenceId in claimedEvidenceIds.toSet() }
            val hasThreatSupportingCitation = citedRecords.any {
                it.threatRelevance == ThreatRelevance.DANGEROUS_THREAT_FLOOR ||
                    it.threatRelevance == ThreatRelevance.SUSPICIOUS_REQUIRES_REVIEW
            }
            val hasValidSucceededCitation = allowSpecializedSemanticCatch &&
                citedRecords.isNotEmpty() &&
                citedRecords.none { it.verificationStatus == EvidenceVerificationStatus.FAILED } &&
                citedRecords.any {
                    it.verificationStatus != EvidenceVerificationStatus.FAILED &&
                        it.threatRelevance != ThreatRelevance.UNCERTAIN
                }
            if (activeDeduplicated.isNotEmpty() && (claimedEvidenceIds.isEmpty() || (!hasThreatSupportingCitation && !hasValidSucceededCitation))) {
                return ReflectionOutcome(
                    passed = false,
                    contradictoryDowngradeBlocked = false,
                    unsupportedClaims = claimedEvidenceIds,
                    correctionPromptFeedback = "Unsupported threat escalation: high/review verdict must cite actual dangerous/suspicious findings, not solely benign/informational evidence.",
                    unsupportedEscalationBlocked = true,
                    actionableHighThreatCount = actionableHighFindings.size
                )
            }
        }

        return ReflectionOutcome(
            passed = true,
            contradictoryDowngradeBlocked = false,
            unsupportedClaims = emptyList(),
            actionableHighThreatCount = actionableHighFindings.size
        )
    }
}
