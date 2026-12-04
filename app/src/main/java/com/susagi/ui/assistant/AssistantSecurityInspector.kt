package com.susagi.ui.assistant

import com.susagi.intelligence.CanonicalInputType
import com.susagi.intelligence.CanonicalSecurityAssessment
import com.susagi.intelligence.CanonicalSecurityEvaluator
import com.susagi.safety.Risk

data class AssistantToolInspection(
    val riskBand: String,
    val threatCategory: String,
    val evidence: List<String>,
    val explanation: String,
    val canonical: CanonicalSecurityAssessment? = null
)

/**
 * Canonical pure-Kotlin inspection facade for SuSagi Assistant security tools.
 * Delegates all evaluations to [CanonicalSecurityEvaluator] (backed by SafetyBarrier, LinkCheckActivity,
 * PaymentFields, and EducationalContentDetector).
 */
object AssistantSecurityInspector {

    suspend fun inspectUrl(rawUrl: String, language: String = "en"): AssistantToolInspection {
        val canonical = CanonicalSecurityEvaluator.assess(
            inputType = CanonicalInputType.URL,
            rawText = rawUrl.trim(),
            explicitUrl = rawUrl.trim(),
            language = language
        )
        return toToolInspection(canonical, language)
    }

    suspend fun inspectUpi(rawInput: String, language: String = "en"): AssistantToolInspection {
        val canonical = CanonicalSecurityEvaluator.assess(
            inputType = CanonicalInputType.UPI_PAYMENT,
            rawText = rawInput.trim(),
            language = language
        )
        return toToolInspection(canonical, language)
    }

    fun inspectMessageSync(rawInput: String, language: String = "en"): AssistantToolInspection {
        val canonical = CanonicalSecurityEvaluator.assess(
            inputType = CanonicalInputType.MESSAGE,
            rawText = rawInput.trim(),
            language = language
        )
        return toToolInspection(canonical, language)
    }

    private fun toToolInspection(canonical: CanonicalSecurityAssessment, language: String): AssistantToolInspection {
        val riskBand = when (canonical.riskBand) {
            Risk.HIGH -> "HIGH"
            Risk.UNKNOWN -> "UNKNOWN"
            Risk.REVIEW -> "REVIEW"
            Risk.LOW -> "LOW"
        }
        return AssistantToolInspection(
            riskBand = riskBand,
            threatCategory = canonical.threatCategory,
            evidence = canonical.detectedEvidence,
            explanation = canonical.explanationForLanguage(language),
            canonical = canonical
        )
    }
}
