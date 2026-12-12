package com.susagi.agent.routing

import com.susagi.agent.contracts.InferenceStatus
import com.susagi.agent.contracts.ModelCapability

enum class SgiExecutionMode {
    FAST_PROTECTION,
    LOCAL_INTELLIGENCE,
    ADVANCED_INTELLIGENCE,
    DEGRADED_PROTECTION
}

enum class SgiRuntimeLifecycleState {
    CONFIGURED,
    AVAILABLE,
    LOADING,
    READY,
    EXECUTING,
    DEGRADED,
    FAILED
}

data class RoutingSignals(
    val localModelStatus: InferenceStatus,
    val localCapability: ModelCapability,
    val availableMemoryMb: Long,
    val minimumLocalModelRamMb: Long = 1800L,
    val incidentRequiresDeepContext: Boolean,
    val strictLowLatencyRequired: Boolean,
    val networkAvailable: Boolean,
    val explicitRemoteConsent: Boolean,
    val remoteEndpointConfigured: Boolean = false,
    val remoteClientAvailable: Boolean = remoteEndpointConfigured,
    val isRemoteModelClient: Boolean = false,
    val isSpecializedResearchModel: Boolean = false
)

data class ModelRoutingDecision(
    val mode: SgiExecutionMode,
    val reason: String,
    val isOfflineCapable: Boolean,
    val disclosureLabel: String,
    val lifecycleState: SgiRuntimeLifecycleState = SgiRuntimeLifecycleState.READY
)

/**
 * Capability- & runtime-state-based intelligent routing (Directive 018 Part 8 / Directive 019 §8).
 * - Inspects actual runtime JVM heap / OS headroom instead of trusting dummy RAM constants.
 * - Tracks explicit [SgiRuntimeLifecycleState] transitions.
 * - Never claims offline AI when invoking a remote model.
 * - Never selects ADVANCED_INTELLIGENCE unless remote client is actually configured AND user consented.
 */
object IntelligenceModeRouter {

    @Volatile
    private var currentLifecycleState: SgiRuntimeLifecycleState = SgiRuntimeLifecycleState.CONFIGURED

    @Volatile
    private var lastRoutingDecision: ModelRoutingDecision? = null

    fun currentLifecycleState(): SgiRuntimeLifecycleState = currentLifecycleState

    fun lastDecision(): ModelRoutingDecision? = lastRoutingDecision

    fun transitionLifecycleState(newState: SgiRuntimeLifecycleState) {
        currentLifecycleState = newState
    }

    /**
     * Reads real available JVM/Android heap headroom in MB plus Linux /proc/meminfo MemAvailable when readable.
     */
    fun probeAvailableMemoryMb(): Long {
        val rt = Runtime.getRuntime()
        val maxBytes = rt.maxMemory()
        val allocatedBytes = rt.totalMemory() - rt.freeMemory()
        val jvmFreeMb = ((maxBytes - allocatedBytes).coerceAtLeast(0L)) / (1024L * 1024L)

        val procMemAvailMb = runCatching {
            val file = java.io.File("/proc/meminfo")
            if (file.exists() && file.canRead()) {
                val line = file.bufferedReader().useLines { lines ->
                    lines.firstOrNull { it.startsWith("MemAvailable:") }
                }
                val kb = line?.split(Regex("""\s+"""))?.getOrNull(1)?.toLongOrNull()
                kb?.div(1024L)
            } else null
        }.getOrNull()

        return procMemAvailMb ?: jvmFreeMb
    }

    fun selectMode(signals: RoutingSignals): ModelRoutingDecision {
        val decision = when {
            signals.strictLowLatencyRequired || !signals.incidentRequiresDeepContext -> {
                currentLifecycleState = SgiRuntimeLifecycleState.READY
                ModelRoutingDecision(
                    mode = SgiExecutionMode.FAST_PROTECTION,
                    reason = "Low-latency or clear deterministic signal routed to FAST_PROTECTION.",
                    isOfflineCapable = true,
                    disclosureLabel = "Deterministic Fast Protection (Offline)",
                    lifecycleState = SgiRuntimeLifecycleState.READY
                )
            }

            !signals.isRemoteModelClient &&
                signals.localModelStatus == InferenceStatus.READY &&
                signals.availableMemoryMb >= signals.minimumLocalModelRamMb -> {
                currentLifecycleState = SgiRuntimeLifecycleState.READY
                ModelRoutingDecision(
                    mode = SgiExecutionMode.LOCAL_INTELLIGENCE,
                    reason = "On-device model READY with ${signals.availableMemoryMb} MB RAM headroom.",
                    isOfflineCapable = true,
                    disclosureLabel = if (signals.localCapability.isPretrainedOnly) {
                        "Local AI Baseline (${signals.localCapability.modelId})"
                    } else {
                        "Local SGI Specialized (${signals.localCapability.modelId})"
                    },
                    lifecycleState = SgiRuntimeLifecycleState.READY
                )
            }

            signals.explicitRemoteConsent &&
                signals.networkAvailable &&
                signals.remoteEndpointConfigured &&
                signals.remoteClientAvailable -> {
                currentLifecycleState = SgiRuntimeLifecycleState.AVAILABLE
                ModelRoutingDecision(
                    mode = SgiExecutionMode.ADVANCED_INTELLIGENCE,
                    reason = if (signals.isRemoteModelClient) {
                        "Authorized hosted inference endpoint active (${signals.localCapability.modelId})."
                    } else {
                        "Local model unavailable/constrained; user explicitly authorized remote advanced inference."
                    },
                    isOfflineCapable = false,
                    disclosureLabel = if (signals.isSpecializedResearchModel) {
                        "Hosted Specialized Research AI (Authorized Online)"
                    } else {
                        "Hosted Reference AI (Authorized Online)"
                    },
                    lifecycleState = SgiRuntimeLifecycleState.AVAILABLE
                )
            }

            signals.localModelStatus == InferenceStatus.TIMEOUT ||
                signals.localModelStatus == InferenceStatus.MALFORMED_OUTPUT -> {
                currentLifecycleState = SgiRuntimeLifecycleState.FAILED
                ModelRoutingDecision(
                    mode = SgiExecutionMode.DEGRADED_PROTECTION,
                    reason = "Local model timed out or returned malformed output; fallen back to deterministic shield.",
                    isOfflineCapable = true,
                    disclosureLabel = "Degraded Protection (Deterministic Fallback Only)",
                    lifecycleState = SgiRuntimeLifecycleState.FAILED
                )
            }

            else -> {
                currentLifecycleState = SgiRuntimeLifecycleState.DEGRADED
                ModelRoutingDecision(
                    mode = SgiExecutionMode.DEGRADED_PROTECTION,
                    reason = "Local model unavailable (${signals.localModelStatus.name}, RAM=${signals.availableMemoryMb}MB) and remote upload unconsented/unconfigured.",
                    isOfflineCapable = true,
                    disclosureLabel = "Degraded Protection (Deterministic Fallback Only)",
                    lifecycleState = SgiRuntimeLifecycleState.DEGRADED
                )
            }
        }
        lastRoutingDecision = decision
        return decision
    }
}
