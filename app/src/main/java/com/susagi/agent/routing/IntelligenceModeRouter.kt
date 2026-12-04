package com.susagi.agent.routing

import com.susagi.agent.contracts.InferenceStatus
import com.susagi.agent.contracts.ModelCapability

enum class SgiExecutionMode {
    FAST_PROTECTION,
    LOCAL_INTELLIGENCE,
    ADVANCED_INTELLIGENCE,
    DEGRADED_PROTECTION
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
    val remoteEndpointConfigured: Boolean = false
)

data class ModelRoutingDecision(
    val mode: SgiExecutionMode,
    val reason: String,
    val isOfflineCapable: Boolean,
    val disclosureLabel: String
)

/**
 * Capability-based intelligent routing (Directive 018 Part 8).
 * - Never claims offline AI when invoking a remote model.
 * - Never uploads private messages remotely without explicit remote-inference consent.
 */
object IntelligenceModeRouter {
    fun selectMode(signals: RoutingSignals): ModelRoutingDecision {
        if (signals.strictLowLatencyRequired || !signals.incidentRequiresDeepContext) {
            return ModelRoutingDecision(
                mode = SgiExecutionMode.FAST_PROTECTION,
                reason = "Low-latency or clear deterministic signal routed to FAST_PROTECTION.",
                isOfflineCapable = true,
                disclosureLabel = "Deterministic Fast Protection (Offline)"
            )
        }

        if (signals.localModelStatus == InferenceStatus.READY &&
            signals.availableMemoryMb >= signals.minimumLocalModelRamMb
        ) {
            return ModelRoutingDecision(
                mode = SgiExecutionMode.LOCAL_INTELLIGENCE,
                reason = "On-device model READY with ${signals.availableMemoryMb} MB RAM headroom.",
                isOfflineCapable = true,
                disclosureLabel = if (signals.localCapability.isPretrainedOnly) {
                    "Local AI Pretrained (${signals.localCapability.modelId})"
                } else {
                    "Local SGI Specialized (${signals.localCapability.modelId})"
                }
            )
        }

        if (signals.explicitRemoteConsent && signals.networkAvailable && signals.remoteEndpointConfigured) {
            return ModelRoutingDecision(
                mode = SgiExecutionMode.ADVANCED_INTELLIGENCE,
                reason = "Local model unavailable/constrained; user explicitly authorized remote advanced inference.",
                isOfflineCapable = false,
                disclosureLabel = "Remote Advanced AI (User-Authorized Online)"
            )
        }

        return ModelRoutingDecision(
            mode = SgiExecutionMode.DEGRADED_PROTECTION,
            reason = "Local model unavailable (${signals.localModelStatus.name}, RAM=${signals.availableMemoryMb}MB) and remote upload unconsented/unconfigured.",
            isOfflineCapable = true,
            disclosureLabel = "Degraded Protection (Deterministic Fallback Only)"
        )
    }
}
