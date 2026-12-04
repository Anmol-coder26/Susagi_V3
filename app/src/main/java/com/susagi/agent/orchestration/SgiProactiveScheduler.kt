package com.susagi.agent.orchestration

import com.susagi.agent.evidence.EvidenceRecord
import com.susagi.agent.evidence.EvidenceVerificationStatus
import com.susagi.safety.Risk
import java.security.MessageDigest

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

data class ScheduledObservationTask(
    val keyDigest: String,
    val triggerType: ProactiveTriggerType,
    val priority: SchedulerPriority,
    val enqueuedAtMs: Long
)

data class SchedulerTelemetry(
    val queueDepth: Int,
    val droppedObservations: Int,
    val deduplicatedSkips: Int,
    val lastLatencyMs: Long,
    val degradedIntelligenceActive: Boolean
)

/**
 * Bounded event-driven proactive trigger & scheduler with debouncing, duplicate suppression,
 * priority ordering, and backpressure (Directive 018 Parts 12 & 21).
 */
class SgiProactiveScheduler(
    private val maxQueueDepth: Int = 16,
    private val debounceWindowMs: Long = 3_000L,
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) {
    private val queue = mutableListOf<ScheduledObservationTask>()
    private val recentDigestsMs = mutableMapOf<String, Long>()
    private var droppedCount = 0
    private var dedupSkips = 0
    private var lastLatencyMs = 0L

    @Synchronized
    fun submitTrigger(
        triggerType: ProactiveTriggerType,
        normalizedContent: String,
        priority: SchedulerPriority = SchedulerPriority.CRITICAL_INVESTIGATION
    ): Boolean {
        val now = clockMs()
        val digest = sha256("${triggerType.name}:${normalizedContent.trim()}")
        val prev = recentDigestsMs[digest]
        if (prev != null && (now - prev) < debounceWindowMs) {
            dedupSkips++
            return false
        }
        recentDigestsMs[digest] = now
        if (recentDigestsMs.size > 128) {
            val cutoff = now - debounceWindowMs * 4
            recentDigestsMs.entries.removeAll { it.value < cutoff }
        }

        if (queue.size >= maxQueueDepth) {
            // Drop lowest-priority task only if incoming is strictly higher priority
            val lowest = queue.maxByOrNull { it.priority.rank }
            if (lowest != null && priority.rank < lowest.priority.rank) {
                queue.remove(lowest)
                droppedCount++
            } else {
                droppedCount++
                return false
            }
        }
        queue.add(ScheduledObservationTask(digest, triggerType, priority, now))
        queue.sortBy { it.priority.rank }
        return true
    }

    @Synchronized
    fun pollNext(): ScheduledObservationTask? = queue.removeFirstOrNull()

    @Synchronized
    fun recordExecutionLatency(durationMs: Long) {
        lastLatencyMs = durationMs
    }

    @Synchronized
    fun telemetry(): SchedulerTelemetry = SchedulerTelemetry(
        queueDepth = queue.size,
        droppedObservations = droppedCount,
        deduplicatedSkips = dedupSkips,
        lastLatencyMs = lastLatencyMs,
        degradedIntelligenceActive = droppedCount > 0 || lastLatencyMs > 3_500L
    )

    private fun sha256(s: String): String =
        MessageDigest.getInstance("SHA-256").digest(s.toByteArray()).joinToString("") { "%02x".format(it) }
}

data class ReflectionOutcome(
    val passed: Boolean,
    val contradictoryDowngradeBlocked: Boolean,
    val unsupportedClaims: List<String>,
    val correctionPromptFeedback: String? = null
)

/**
 * Deterministic verification / reflection guard run before finalizing an agent decision (Directive 018 Part 6).
 */
object AgentReflector {
    fun verifyCandidateAssessment(
        claimedRisk: Risk,
        claimedEvidenceIds: List<String>,
        invalidEvidenceIds: List<String>,
        registeredEvidence: List<EvidenceRecord>
    ): ReflectionOutcome {
        val deterministicHighPresent = registeredEvidence.any {
            it.verificationStatus == EvidenceVerificationStatus.VERIFIED_LOCAL ||
                (it.verificationStatus == EvidenceVerificationStatus.SUSPECTED &&
                    (it.finding.contains("OTP", ignoreCase = true) ||
                        it.finding.contains("APK", ignoreCase = true) ||
                        it.finding.contains("ARREST", ignoreCase = true) ||
                        it.finding.contains("UPI", ignoreCase = true) ||
                        it.finding.contains("BRAND", ignoreCase = true)))
        }
        if (claimedRisk == Risk.LOW && deterministicHighPresent) {
            return ReflectionOutcome(
                passed = false,
                contradictoryDowngradeBlocked = true,
                unsupportedClaims = invalidEvidenceIds,
                correctionPromptFeedback = "Contradictory conclusion blocked: verified dangerous local findings cannot be downgraded to LOW/safe."
            )
        }
        if (invalidEvidenceIds.isNotEmpty() || (claimedRisk != Risk.LOW && claimedEvidenceIds.isEmpty() && registeredEvidence.isNotEmpty())) {
            return ReflectionOutcome(
                passed = false,
                contradictoryDowngradeBlocked = false,
                unsupportedClaims = invalidEvidenceIds,
                correctionPromptFeedback = "Unsupported evidence IDs detected (${invalidEvidenceIds.joinToString()}); cite only registered evidence."
            )
        }
        return ReflectionOutcome(true, false, emptyList())
    }
}
