package com.guardian.app.voip

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

enum class ValidationMilestone {
    RTC_CONFIGURATION_READY,
    BACKEND_REACHABLE,
    NATIVE_MODEL_VALID,
    NATIVE_MODEL_LOADED,
    FIRST_ASR_RESULT_RECEIVED,
    FIRST_LLM_TOKEN_RECEIVED,
    LOCAL_AUDIO_FRAMES_RECEIVED,
    REMOTE_AUDIO_FRAMES_RECEIVED,
    SESSION_TERMINATED
}

/**
 * Non-sensitive runtime milestone tracker for physical-device verification.
 * Never stores raw audio, transcripts, tokens, or API keys.
 */
object DeviceValidationHarness {
    private val _milestones = MutableStateFlow<Map<ValidationMilestone, Boolean>>(
        ValidationMilestone.values().associateWith { false }
    )
    val milestones: StateFlow<Map<ValidationMilestone, Boolean>> = _milestones.asStateFlow()

    @Synchronized
    fun record(milestone: ValidationMilestone, detail: String = "") {
        val updated = _milestones.value.toMutableMap()
        updated[milestone] = true
        _milestones.value = updated
        val suffix = if (detail.isNotBlank()) " ($detail)" else ""
        CallDiagnostics.log("HARNESS", "${milestone.name}=true$suffix")
    }

    fun isRecorded(milestone: ValidationMilestone): Boolean =
        _milestones.value[milestone] == true

    @Synchronized
    fun reset() {
        _milestones.value = ValidationMilestone.values().associateWith { false }
    }

    fun summary(): String =
        _milestones.value.entries.joinToString(", ") { "${it.key.name}=${it.value}" }
}
