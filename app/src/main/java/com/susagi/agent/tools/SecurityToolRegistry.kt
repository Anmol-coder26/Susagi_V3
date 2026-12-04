package com.susagi.agent.tools

import com.susagi.agent.contracts.RegisteredEvidence
import com.susagi.agent.contracts.ToolCall
import com.susagi.agent.contracts.ToolDefinition
import com.susagi.agent.contracts.ToolParameterSpec
import com.susagi.agent.contracts.ToolResult
import com.susagi.agent.contracts.ToolResultStatus
import com.susagi.agent.knowledge.CybersecKnowledgeRetriever
import com.susagi.history.IncidentHistoryStore
import com.susagi.intelligence.GuardianToolRouter
import com.susagi.intelligence.SecurityToolName
import com.susagi.safety.Risk
import java.net.URI
import java.util.Locale

data class ToolValidationOutcome(
    val valid: Boolean,
    val error: String? = null
)

/**
 * Authoritative Security Tool Registry implementing all 10 read-only investigation tools (Directive 017 Part 7).
 * Strictly enforces allowlisted identifiers, schema argument types, SSRF/path/shell restrictions,
 * and registered evidence tracking so models cannot invent tool successes.
 */
class SecurityToolRegistry(
    private val router: GuardianToolRouter = GuardianToolRouter(),
    private val knowledgeRetriever: CybersecKnowledgeRetriever = CybersecKnowledgeRetriever(),
    private val historyStore: IncidentHistoryStore? = null
) {
    private val ssrfHosts = setOf("localhost", "127.0.0.1", "0.0.0.0", "169.254.169.254", "::1")
    private val shellDanger = Regex("""[;&|`$]|\.\.[/\\]""")

    val definitions: Map<String, ToolDefinition> = listOf(
        ToolDefinition(
            id = "analyze_message",
            description = "Inspect SMS/chat message using deterministic SafetyBarrier and credential/coercion analyzers.",
            parameters = listOf(ToolParameterSpec("text", "string", required = true, maxLength = 4096)),
            outputSummarySchema = listOf("riskBand", "threatCategory", "detectedEvidence", "limitations")
        ),
        ToolDefinition(
            id = "inspect_url",
            description = "Inspect URL syntax, scheme, APK extension, userinfo spoof, brand mismatch, and redirect params offline.",
            parameters = listOf(ToolParameterSpec("url", "string", required = true, maxLength = 2048)),
            outputSummarySchema = listOf("canonicalHost", "navigationOutcome", "riskBand", "limitations")
        ),
        ToolDefinition(
            id = "analyze_domain",
            description = "Analyze normalized hostname semantics and brand impersonation risk without fetching external web content.",
            parameters = listOf(ToolParameterSpec("url_or_host", "string", required = true, maxLength = 512)),
            outputSummarySchema = listOf("host", "linkStatus", "riskScore", "limitations")
        ),
        ToolDefinition(
            id = "inspect_qr",
            description = "Decode and classify QR string payload (UPI debit/reverse-debit trap vs URL vs text).",
            parameters = listOf(ToolParameterSpec("payload", "string", required = true, maxLength = 2048)),
            outputSummarySchema = listOf("isUpi", "isUrl", "qrStatus", "parsedPayee", "parsedAmount")
        ),
        ToolDefinition(
            id = "inspect_upi",
            description = "Parse UPI payment fields (pa, pn, am, cu, tn) and flag reverse-debit or parameter tampering.",
            parameters = listOf(ToolParameterSpec("uri", "string", required = true, maxLength = 2048)),
            outputSummarySchema = listOf("isValid", "isAdvanceFeeOrReverseDebit", "payeeVpa", "amount")
        ),
        ToolDefinition(
            id = "extract_requested_action",
            description = "Identify claimed actor identity and exact user action requested by the untrusted text.",
            parameters = listOf(ToolParameterSpec("text", "string", required = true, maxLength = 4096)),
            outputSummarySchema = listOf("claimedIdentity", "requestedAction", "urgencyDetected")
        ),
        ToolDefinition(
            id = "retrieve_security_guidance",
            description = "Retrieve verified RBI/NPCI/CERT-In/I4C cybersecurity guidance passages matching the incident.",
            parameters = listOf(
                ToolParameterSpec("query", "string", required = true, maxLength = 512),
                ToolParameterSpec("language", "string", required = false, maxLength = 16)
            ),
            outputSummarySchema = listOf("passagesCount", "topSource", "uncertaintyNote")
        ),
        ToolDefinition(
            id = "retrieve_related_incidents",
            description = "Query session/history incident memory for matching domain, VPA, or category evidence.",
            parameters = listOf(ToolParameterSpec("query", "string", required = true, maxLength = 256)),
            outputSummarySchema = listOf("totalStoredIncidents", "matchedIncidents")
        ),
        ToolDefinition(
            id = "inspect_conversation_context",
            description = "Analyze multi-turn dialogue context for progression of impersonation, urgency, and secrecy.",
            parameters = listOf(ToolParameterSpec("context", "string", required = true, maxLength = 4096)),
            outputSummarySchema = listOf("turnCount", "riskBand", "detectedEvidence")
        ),
        ToolDefinition(
            id = "retrieve_transcript_evidence",
            description = "Inspect recent speaker-attributed call transcript evidence and transcript sufficiency/uncertainty.",
            parameters = listOf(ToolParameterSpec("transcript", "string", required = true, maxLength = 4096)),
            outputSummarySchema = listOf("wordCount", "sufficientContext", "riskBand")
        )
    ).associateBy { it.id }

    fun validateCall(call: ToolCall): ToolValidationOutcome {
        val def = definitions[call.toolId]
            ?: return ToolValidationOutcome(false, "UNKNOWN_OR_DISALLOWED_TOOL:${call.toolId}")

        for (param in def.parameters) {
            val rawVal = call.arguments[param.name]
            if (param.required && rawVal.isNullOrBlank()) {
                return ToolValidationOutcome(false, "MISSING_REQUIRED_ARG:${param.name}")
            }
            if (rawVal != null && rawVal.length > param.maxLength) {
                return ToolValidationOutcome(false, "ARG_EXCEEDS_MAX_LENGTH:${param.name}")
            }
        }

        // Security restrictions: reject internal SSRF targets and shell/path-traversal payloads
        if (call.toolId in setOf("inspect_url", "analyze_domain")) {
            val rawUrl = (call.arguments["url"] ?: call.arguments["url_or_host"]).orEmpty().trim()
            val host = runCatching { URI(if ("://" in rawUrl) rawUrl else "https://$rawUrl").host?.lowercase(Locale.ROOT) }.getOrNull()
            if (host != null && (host in ssrfHosts || host.startsWith("192.168.") || host.startsWith("10."))) {
                return ToolValidationOutcome(false, "RESTRICTED_INTERNAL_HOST:$host")
            }
        }
        for ((k, v) in call.arguments) {
            if (v.startsWith("file://", ignoreCase = true) || (shellDanger.containsMatchIn(v) && call.toolId != "analyze_message")) {
                return ToolValidationOutcome(false, "RESTRICTED_ARGUMENT_SYNTAX:$k")
            }
        }
        return ToolValidationOutcome(true)
    }

    fun execute(call: ToolCall, evidenceCounterStart: Int): ToolResult {
        val check = validateCall(call)
        if (!check.valid) {
            return ToolResult(
                callId = call.callId,
                toolId = call.toolId,
                succeeded = false,
                status = ToolResultStatus.FAILED_OPERATION,
                limitations = listOf("Tool execution blocked by schema/security validator."),
                error = check.error
            )
        }

        var nextId = evidenceCounterStart
        fun reg(status: ToolResultStatus, desc: String, dest: String? = null): RegisteredEvidence {
            nextId++
            return RegisteredEvidence("ev-$nextId-${call.toolId}", call.toolId, status, desc, dest)
        }

        return when (call.toolId) {
            "analyze_message", "inspect_conversation_context" -> {
                val argKey = if (call.toolId == "analyze_message") "text" else "context"
                val text = call.arguments[argKey].orEmpty()
                val resp = router.execute(SecurityToolName.ANALYZE_MESSAGE, text)
                val assess = resp.canonicalAssessment!!
                val status = riskToToolStatus(assess.riskBand)
                val ev = assess.detectedEvidence.map { reg(status, it) }
                    .ifEmpty { listOf(reg(status, "Checked ${text.length} chars locally (${assess.riskBand.name}).")) }
                ToolResult(
                    callId = call.callId,
                    toolId = call.toolId,
                    succeeded = true,
                    status = status,
                    observedRiskBand = assess.riskBand,
                    facts = resp.structuredFacts + ("explanationEn" to assess.explanationEn),
                    limitations = assess.inspectionLimitations,
                    registeredEvidence = ev
                )
            }

            "inspect_url" -> {
                val url = call.arguments["url"].orEmpty().trim()
                val resp = router.execute(SecurityToolName.INSPECT_URL, url)
                val assess = resp.canonicalAssessment!!
                val status = riskToToolStatus(assess.riskBand)
                val host = runCatching { URI(if ("://" in url) url else "https://$url").host.orEmpty() }.getOrDefault("")
                val ev = assess.detectedEvidence.map { reg(status, it, dest = url) }
                    .ifEmpty { listOf(reg(status, "Offline URL inspection for $url -> ${assess.navigationOutcome.name}", dest = url)) }
                ToolResult(
                    callId = call.callId,
                    toolId = call.toolId,
                    succeeded = true,
                    status = status,
                    observedRiskBand = assess.riskBand,
                    facts = resp.structuredFacts + mapOf("canonicalDestination" to url, "canonicalHost" to host),
                    limitations = listOf("Offline inspection only; live destination content was not fetched.") + assess.inspectionLimitations,
                    registeredEvidence = ev
                )
            }

            "analyze_domain" -> {
                val raw = call.arguments["url_or_host"].orEmpty().trim()
                val normalized = if ("://" in raw) raw else "https://$raw"
                val resp = router.execute(SecurityToolName.ANALYZE_DOMAIN, normalized)
                val assess = resp.canonicalAssessment!!
                val status = riskToToolStatus(assess.riskBand)
                ToolResult(
                    callId = call.callId,
                    toolId = call.toolId,
                    succeeded = true,
                    status = status,
                    observedRiskBand = assess.riskBand,
                    facts = resp.structuredFacts,
                    limitations = listOf("WHOIS and TLS certificate chain require online lookup."),
                    registeredEvidence = listOf(reg(status, "Domain '${resp.structuredFacts["host"]}' -> ${resp.structuredFacts["linkStatus"]}", dest = normalized))
                )
            }

            "inspect_qr" -> {
                val payload = call.arguments["payload"].orEmpty()
                val resp = router.execute(SecurityToolName.INSPECT_QR_PAYLOAD, payload)
                val assess = resp.canonicalAssessment!!
                val status = riskToToolStatus(assess.riskBand)
                ToolResult(
                    callId = call.callId,
                    toolId = call.toolId,
                    succeeded = true,
                    status = status,
                    observedRiskBand = assess.riskBand,
                    facts = resp.structuredFacts,
                    limitations = assess.inspectionLimitations,
                    registeredEvidence = assess.detectedEvidence.map { reg(status, it, dest = payload.takeIf { p -> p.startsWith("http") || p.startsWith("upi://") }) }
                )
            }

            "inspect_upi" -> {
                val uri = call.arguments["uri"].orEmpty()
                val resp = router.execute(SecurityToolName.ANALYZE_UPI_URI, uri)
                val assess = resp.canonicalAssessment!!
                val status = riskToToolStatus(assess.riskBand)
                ToolResult(
                    callId = call.callId,
                    toolId = call.toolId,
                    succeeded = true,
                    status = status,
                    observedRiskBand = assess.riskBand,
                    facts = resp.structuredFacts,
                    limitations = listOf("Offline UPI field check cannot verify NPCI VPA ownership."),
                    registeredEvidence = listOf(reg(status, "UPI pa=${resp.structuredFacts["payeeVpa"]} reverseDebit=${resp.structuredFacts["isAdvanceFeeOrReverseDebit"]}", dest = uri))
                )
            }

            "extract_requested_action" -> {
                val text = call.arguments["text"].orEmpty()
                val resp = router.execute(SecurityToolName.ANALYZE_MESSAGE, text)
                val assess = resp.canonicalAssessment!!
                val status = riskToToolStatus(assess.riskBand)
                ToolResult(
                    callId = call.callId,
                    toolId = call.toolId,
                    succeeded = true,
                    status = status,
                    observedRiskBand = assess.riskBand,
                    facts = mapOf(
                        "claimedIdentity" to assess.claimedIdentity,
                        "requestedAction" to assess.requestedAction,
                        "threatCategory" to assess.threatCategory
                    ),
                    registeredEvidence = listOf(reg(status, "Identity='${assess.claimedIdentity}', Action='${assess.requestedAction}'"))
                )
            }

            "retrieve_security_guidance" -> {
                val query = call.arguments["query"].orEmpty()
                val lang = call.arguments["language"] ?: "en"
                val kb = knowledgeRetriever.retrieve(query, preferredLanguage = lang, topK = 2)
                if (kb.knowledgeOutdatedOrMissing) {
                    ToolResult(
                        callId = call.callId,
                        toolId = call.toolId,
                        succeeded = true,
                        status = ToolResultStatus.UNKNOWN_INFORMATION,
                        facts = mapOf("passagesCount" to "0"),
                        limitations = listOfNotNull(kb.uncertaintyNote)
                    )
                } else {
                    val top = kb.passages.first()
                    ToolResult(
                        callId = call.callId,
                        toolId = call.toolId,
                        succeeded = true,
                        status = ToolResultStatus.CONFIRMED_OBSERVATION,
                        facts = mapOf(
                            "passagesCount" to kb.passages.size.toString(),
                            "topId" to top.id,
                            "topSource" to "${top.organization} (${top.verifiedUrl})",
                            "topContent" to top.content
                        ),
                        registeredEvidence = kb.passages.map { reg(ToolResultStatus.CONFIRMED_OBSERVATION, "Guidance [${it.id}] (${it.organization}): ${it.content}") }
                    )
                }
            }

            "retrieve_related_incidents" -> {
                val query = call.arguments["query"].orEmpty()
                val resp = router.execute(SecurityToolName.QUERY_INCIDENT_HISTORY, query)
                ToolResult(
                    callId = call.callId,
                    toolId = call.toolId,
                    succeeded = true,
                    status = ToolResultStatus.CONFIRMED_OBSERVATION,
                    facts = resp.structuredFacts,
                    registeredEvidence = listOf(reg(ToolResultStatus.CONFIRMED_OBSERVATION, "Queried incident store: matched=${resp.matchedIncidentCount}"))
                )
            }

            "retrieve_transcript_evidence" -> {
                val transcript = call.arguments["transcript"].orEmpty()
                val words = transcript.trim().split(Regex("""\s+""")).filter { it.isNotBlank() }
                val sufficient = words.size >= 6 && !transcript.contains("...")
                val resp = router.execute(SecurityToolName.ANALYZE_MESSAGE, transcript)
                val assess = resp.canonicalAssessment!!
                val status = if (!sufficient) ToolResultStatus.UNKNOWN_INFORMATION else riskToToolStatus(assess.riskBand)
                ToolResult(
                    callId = call.callId,
                    toolId = call.toolId,
                    succeeded = true,
                    status = status,
                    observedRiskBand = if (!sufficient) Risk.UNKNOWN else assess.riskBand,
                    facts = mapOf(
                        "wordCount" to words.size.toString(),
                        "sufficientContext" to sufficient.toString(),
                        "riskBand" to if (!sufficient) Risk.UNKNOWN.name else assess.riskBand.name
                    ),
                    limitations = if (!sufficient) listOf("Transcript too short or truncated; abstain from high-impact action.") else assess.inspectionLimitations,
                    registeredEvidence = listOf(reg(status, "Transcript analysis (${words.size} words, sufficient=$sufficient)"))
                )
            }

            else -> ToolResult(
                callId = call.callId,
                toolId = call.toolId,
                succeeded = false,
                status = ToolResultStatus.FAILED_OPERATION,
                error = "UNHANDLED_TOOL:${call.toolId}"
            )
        }
    }

    private fun riskToToolStatus(risk: Risk): ToolResultStatus = when (risk) {
        Risk.HIGH -> ToolResultStatus.SUSPICIOUS_INDICATOR
        Risk.REVIEW -> ToolResultStatus.SUSPICIOUS_INDICATOR
        Risk.UNKNOWN -> ToolResultStatus.UNKNOWN_INFORMATION
        Risk.LOW -> ToolResultStatus.CONFIRMED_OBSERVATION
    }
}
