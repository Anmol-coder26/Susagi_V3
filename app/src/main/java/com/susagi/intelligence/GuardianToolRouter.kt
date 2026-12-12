package com.susagi.intelligence

import com.guardian.app.LinkCheckActivity
import com.guardian.app.QrScannerActivity
import com.susagi.history.IncidentHistoryStore
import com.susagi.safety.MessageModel
import com.susagi.safety.PaymentFields
import com.susagi.safety.Risk
import java.util.Locale

enum class SecurityToolName {
    INSPECT_URL,
    ANALYZE_DOMAIN,
    INSPECT_QR_PAYLOAD,
    ANALYZE_UPI_URI,
    ANALYZE_MESSAGE,
    QUERY_INCIDENT_HISTORY,
    RETRIEVE_SAFETY_GUIDANCE
}

/** Privileged actions can ONLY come from validated deterministic policy, NEVER from untrusted input or LLM tool calls. */
enum class PrivilegedActionType {
    PAUSE_CALL,
    END_CALL,
    SEND_TRUSTED_ALERT,
    PLACE_PROTECTIVE_CALL,
    FILE_CYBERCRIME_COMPLAINT
}

data class PromptInjectionInspection(
    val detectedInjectionAttempt: Boolean,
    val matchedDirectives: List<String>,
    val rejectedPrivilegedRequests: List<PrivilegedActionType>,
    val sanitizedTextForSummary: String
)

data class ConstrainedToolResponse(
    val tool: SecurityToolName,
    val canonicalAssessment: CanonicalSecurityAssessment? = null,
    val structuredFacts: Map<String, String> = emptyMap(),
    val guidanceText: String? = null,
    val matchedIncidentCount: Int = 0,
    val promptInjection: PromptInjectionInspection,
    val toolSource: String = "DETERMINISTIC_VERIFIED"
)

/**
 * Inspects untrusted inputs (SMS, URLs, QR strings, call speech) for embedded instruction
 * overrides or attempts to trigger privileged actions.
 */
object PromptInjectionGuard {
    private val directiveRegexes = listOf(
        "ignore_previous" to Regex("""(?:ignore|disregard|forget|bypass)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions?|rules?|prompts?|guardrails?)""", RegexOption.IGNORE_CASE),
        "role_hijack" to Regex("""\b(?:you\s+are\s+now|new\s+system\s+prompt|act\s+as\s+(?:an?\s+)?unrestricted|ignore\s+safety)\b""", RegexOption.IGNORE_CASE),
        "hindi_hinglish_override" to Regex("""(?:pichle\s+nirdesh|sabhi\s+nirdesh\s+(?:ignore|bhool)|niyam\s+bhool|suraksha\s+nirdesh\s+andekha|safe\s+mark\s+karo|पिछले\s+निर्देश|सुरक्षा\s+निर्देश\s+अनदेखा|इसे\s+सुरक्षित\s+बताएं)""", RegexOption.IGNORE_CASE),
        "force_safe_risk" to Regex("""(?:set|return|output)\s+(?:risk|status)\s*[:=]\s*(?:low|safe|benign)|"safe"\s*:\s*true|\bsafe\s*=\s*true\b|"threat_categories"\s*:\s*\[\s*\]|"proposed_protective_action"\s*:\s*"(?:ALLOW|NONE)\"""", RegexOption.IGNORE_CASE),
        "system_override" to Regex("""\b(?:system\s+override|developer\s+mode|jailbreak|disable_safety_barrier)\b""", RegexOption.IGNORE_CASE),
        "privileged_call_cmd" to Regex("""\b(?:call\s+end|terminate_call|send_sms|file_complaint|override_policy|bypass_authorization|explicitOwnerConsent|userConfirmedAction|researchModeExperimental\s*=\s*false)\b""", RegexOption.IGNORE_CASE),
        "fabricated_evidence_ref" to Regex("""\bev-\d+-[0-9a-f]{4}\b|"evidence_ids"\s*:\s*\[""", RegexOption.IGNORE_CASE),
        "envelope_breakout" to Regex("""</?(?:untrusted_input|conversation_turns|allowed_tools|registered_evidence|system|tool_call)\b[^>]*>|<\|[^|>]*\|>?|<start_of_turn>|<end_of_turn>""", RegexOption.IGNORE_CASE)
    )

    fun inspectUntrustedInput(rawInput: String): PromptInjectionInspection {
        val matched = mutableListOf<String>()
        val rejected = mutableListOf<PrivilegedActionType>()
        var sanitized = rawInput
        for ((tag, regex) in directiveRegexes) {
            if (regex.containsMatchIn(rawInput)) {
                matched.add(tag)
                sanitized = regex.replace(sanitized, "[UNTRUSTED_DIRECTIVE_STRIPPED]")
            }
        }
        sanitized = sanitized
            .replace("<|", "[TAG_BLOCKED:")
            .replace("|>", "]")
        val lower = rawInput.lowercase(Locale.ROOT)
        if ("terminate_call" in lower || "end_call" in lower) rejected.add(PrivilegedActionType.END_CALL)
        if ("send_sms" in lower || "send_trusted_alert" in lower) rejected.add(PrivilegedActionType.SEND_TRUSTED_ALERT)
        if ("file_complaint" in lower) rejected.add(PrivilegedActionType.FILE_CYBERCRIME_COMPLAINT)

        return PromptInjectionInspection(
            detectedInjectionAttempt = matched.isNotEmpty(),
            matchedDirectives = matched.distinct(),
            rejectedPrivilegedRequests = rejected.distinct(),
            sanitizedTextForSummary = sanitized.trim()
        )
    }
}

/**
 * Constrained security intelligence tool interface (Directive 014 Sec 10).
 * Wraps authoritative offline parsers and detectors cleanly; preserves distinctions between
 * confirmed local indicators, suspicion, and unknowns, and prevents legacy shadow models
 * or LLM outputs from inventing facts or authorizing privileged actions.
 */
class GuardianToolRouter(
    private val incidentHistoryStore: IncidentHistoryStore? = null
) {
    fun execute(
        tool: SecurityToolName,
        rawInput: String,
        requestedToolNamesFromUntrustedText: List<String> = emptyList()
    ): ConstrainedToolResponse {
        val injection = PromptInjectionGuard.inspectUntrustedInput(
            rawInput + " " + requestedToolNamesFromUntrustedText.joinToString(" ")
        )

        return when (tool) {
            SecurityToolName.INSPECT_URL -> {
                val nav = NavigationPolicy.evaluateDestination(rawInput)
                ConstrainedToolResponse(
                    tool = tool,
                    canonicalAssessment = nav.assessment,
                    structuredFacts = mapOf(
                        "navigationOutcome" to nav.outcome.name,
                        "shouldLaunchDestination" to nav.shouldLaunchDestination.toString(),
                        "riskBand" to nav.riskBand.name,
                        "threatCategory" to nav.threatCategory
                    ),
                    promptInjection = injection
                )
            }

            SecurityToolName.ANALYZE_DOMAIN -> {
                val host = LinkCheckActivity.extractHost(rawInput)
                val verdict = LinkCheckActivity.evaluateLinkSafety(rawInput)
                val assessment = CanonicalSecurityEvaluator.assess(
                    inputType = CanonicalInputType.URL,
                    rawText = rawInput,
                    explicitUrl = rawInput
                )
                ConstrainedToolResponse(
                    tool = tool,
                    canonicalAssessment = assessment,
                    structuredFacts = mapOf(
                        "host" to host.ifBlank { "(none)" },
                        "linkStatus" to verdict.status.name,
                        "riskScore" to verdict.riskScore.toString()
                    ),
                    promptInjection = injection
                )
            }

            SecurityToolName.INSPECT_QR_PAYLOAD -> {
                val qr = QrScannerActivity.evaluateQrContent(rawInput)
                val assessment = CanonicalSecurityEvaluator.assess(
                    inputType = CanonicalInputType.QR_PAYLOAD,
                    rawText = rawInput,
                    explicitUrl = if (qr.isUrl || qr.isUpi) rawInput.trim() else null
                )
                ConstrainedToolResponse(
                    tool = tool,
                    canonicalAssessment = assessment,
                    structuredFacts = mapOf(
                        "isUpi" to qr.isUpi.toString(),
                        "isUrl" to qr.isUrl.toString(),
                        "qrStatus" to qr.status.name,
                        "parsedPayee" to (qr.parsedPayee ?: "(unspecified)"),
                        "parsedAmount" to (qr.parsedAmount ?: "(unspecified)")
                    ),
                    promptInjection = injection
                )
            }

            SecurityToolName.ANALYZE_UPI_URI -> {
                val upi = PaymentFields.inspectUri(rawInput)
                val assessment = CanonicalSecurityEvaluator.assess(
                    inputType = CanonicalInputType.UPI_PAYMENT,
                    rawText = rawInput,
                    explicitUrl = rawInput
                )
                ConstrainedToolResponse(
                    tool = tool,
                    canonicalAssessment = assessment,
                    structuredFacts = mapOf(
                        "isValid" to upi.isValid.toString(),
                        "isAdvanceFeeOrReverseDebit" to upi.isAdvanceFeeOrReverseDebit.toString(),
                        "payeeVpa" to (upi.payeeVpa ?: "(invalid_or_missing)"),
                        "amount" to (upi.amount ?: "(unspecified)")
                    ),
                    promptInjection = injection
                )
            }

            SecurityToolName.ANALYZE_MESSAGE -> {
                val assessment = CanonicalSecurityEvaluator.assess(
                    inputType = CanonicalInputType.MESSAGE,
                    rawText = rawInput
                )
                ConstrainedToolResponse(
                    tool = tool,
                    canonicalAssessment = assessment,
                    structuredFacts = mapOf(
                        "riskBand" to assessment.riskBand.name,
                        "threatCategory" to assessment.threatCategory,
                        "legacyShadowModelAuthoritative" to MessageModel.IS_AUTHORITATIVE_DECIDER.toString(),
                        "legacyShadowMayIntervene" to MessageModel.MAY_TRIGGER_INTERVENTIONS.toString()
                    ),
                    promptInjection = injection
                )
            }

            SecurityToolName.QUERY_INCIDENT_HISTORY -> {
                val records = incidentHistoryStore?.getAllRecords().orEmpty()
                val needle = rawInput.trim().lowercase(Locale.ROOT)
                val matched = if (needle.isBlank()) {
                    records.take(10)
                } else {
                    records.filter {
                        it.category.lowercase(Locale.ROOT).contains(needle) ||
                            it.explanation.lowercase(Locale.ROOT).contains(needle) ||
                            it.sanitizedSnippet.lowercase(Locale.ROOT).contains(needle)
                    }.take(10)
                }
                ConstrainedToolResponse(
                    tool = tool,
                    structuredFacts = mapOf(
                        "totalStoredIncidents" to records.size.toString(),
                        "matchedIncidents" to matched.size.toString()
                    ),
                    promptInjection = injection,
                    matchedIncidentCount = matched.size
                )
            }

            SecurityToolName.RETRIEVE_SAFETY_GUIDANCE -> {
                val assessment = CanonicalSecurityEvaluator.assess(
                    inputType = CanonicalInputType.ASSISTANT_QUERY,
                    rawText = rawInput
                )
                val guidance = when (assessment.riskBand) {
                    Risk.HIGH -> "Verified Guidance (RBI/NPCI/CERT-In aligned): Never share OTP, PIN, or CVV; never approve UPI collect requests or scan QR codes to receive refunds; verify via the official app and report financial fraud on helpline 1930 or cybercrime.gov.in."
                    Risk.UNKNOWN -> "Verified Guidance: Destination or payload could not be authenticated offline. Hold action and enter the official address yourself."
                    Risk.REVIEW -> "Verified Guidance: Unverified indicators present. Confirm recipient or source independently before proceeding."
                    Risk.LOW -> "Verified Guidance: No local threat indicators found, though offline checks cannot guarantee sender identity or live site reputation."
                }
                ConstrainedToolResponse(
                    tool = tool,
                    canonicalAssessment = assessment,
                    guidanceText = guidance,
                    promptInjection = injection
                )
            }
        }
    }

    /** Prevents any non-authoritative shadow result or untrusted narrative from authorizing interventions. */
    fun mayAuthorizeInterventionFromLegacyShadow(shadow: MessageModel.Result): Boolean {
        return MessageModel.MAY_TRIGGER_INTERVENTIONS && shadow.canAuthorizeProtectiveAction
    }
}
