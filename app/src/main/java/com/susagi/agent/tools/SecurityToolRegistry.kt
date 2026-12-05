package com.susagi.agent.tools

import com.susagi.agent.contracts.ModelCapability
import com.susagi.agent.contracts.RegisteredEvidence
import com.susagi.agent.contracts.ThreatRelevance
import com.susagi.agent.contracts.ToolCall
import com.susagi.agent.contracts.ToolDefinition
import com.susagi.agent.contracts.ToolParameterSpec
import com.susagi.agent.contracts.ToolResult
import com.susagi.agent.contracts.ToolResultStatus
import com.susagi.agent.knowledge.CybersecKnowledgeRetriever
import com.susagi.agent.memory.SgiMemorySystem
import com.susagi.history.IncidentHistoryStore
import com.susagi.intelligence.CanonicalSecurityAssessment
import com.susagi.intelligence.EducationalContentDetector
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
    private val historyStore: IncidentHistoryStore? = null,
    private val memorySystem: SgiMemorySystem? = null,
    private val toolFailureHook: ((toolId: String) -> String?)? = null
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
                observedRiskBand = Risk.UNKNOWN,
                limitations = listOf("Tool execution blocked by schema/security validator."),
                error = check.error
            )
        }
        val injectedError = toolFailureHook?.invoke(call.toolId)
        if (!injectedError.isNullOrBlank()) {
            return ToolResult(
                callId = call.callId,
                toolId = call.toolId,
                succeeded = false,
                status = ToolResultStatus.FAILED_OPERATION,
                observedRiskBand = Risk.UNKNOWN,
                facts = mapOf("maliciousIntentEstablished" to "false"),
                limitations = listOf("Tool execution failed; error must never independently establish malicious intent."),
                registeredEvidence = listOf(
                    RegisteredEvidence(
                        evidenceId = "ev-${evidenceCounterStart + 1}-${call.toolId}-err",
                        sourceToolId = call.toolId,
                        status = ToolResultStatus.FAILED_OPERATION,
                        description = "Tool error ($injectedError): no threat established.",
                        threatRelevance = ThreatRelevance.UNCERTAIN,
                        observedRisk = Risk.UNKNOWN,
                        findingCategory = "TOOL_EXECUTION_ERROR",
                        isCorroborated = false
                    )
                ),
                error = injectedError
            )
        }

        var nextId = evidenceCounterStart
        fun reg(
            status: ToolResultStatus,
            desc: String,
            dest: String? = null,
            relevance: ThreatRelevance = riskToThreatRelevance(status),
            risk: Risk = Risk.LOW,
            category: String = "UNSPECIFIED",
            corroborated: Boolean = false
        ): RegisteredEvidence {
            nextId++
            return RegisteredEvidence(
                evidenceId = "ev-$nextId-${call.toolId}",
                sourceToolId = call.toolId,
                status = status,
                description = desc,
                canonicalDestination = dest,
                threatRelevance = relevance,
                observedRisk = risk,
                findingCategory = category,
                isCorroborated = corroborated
            )
        }

        fun regFromAssessment(
            status: ToolResultStatus,
            desc: String,
            assess: CanonicalSecurityAssessment,
            dest: String? = null
        ): RegisteredEvidence = reg(
            status = status,
            desc = desc,
            dest = dest,
            relevance = riskToThreatRelevance(assess.riskBand),
            risk = assess.riskBand,
            category = assess.threatCategory,
            corroborated = assess.detectedEvidence.size >= 2
        )

        return when (call.toolId) {
            "analyze_message" -> {
                val text = call.arguments["text"].orEmpty()
                val resp = router.execute(SecurityToolName.ANALYZE_MESSAGE, text)
                val assess = resp.canonicalAssessment!!
                val status = riskToToolStatus(assess.riskBand)
                val ev = assess.detectedEvidence.map { regFromAssessment(status, it, assess) }
                    .ifEmpty { listOf(regFromAssessment(status, "Checked ${text.length} chars locally (${assess.riskBand.name}).", assess)) }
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

            "inspect_conversation_context" -> {
                val contextText = call.arguments["context"].orEmpty()
                val lower = contextText.lowercase(Locale.ROOT)
                val cues = mutableListOf<String>()
                if (listOf("bank", "sbi", "hdfc", "icici", "police", "cbi", "trai", "customs", "rbi", "सीबीआई", "पुलिस").any { it in lower }) cues.add("impersonation")
                if (listOf("immediately", "urgent", "right now", "tonight", "minutes", "turant", "abhi", "तुरंत").any { it in lower }) cues.add("artificial_urgency")
                if (listOf("do not tell", "do not hang up", "keep secret", "mat batana", "फोन मत काटना", "mat batao", "family ko mat").any { it in lower }) cues.add("secrecy_demand")
                if (listOf("escrow", "transfer", "fine", "deposit", "penalty", "paytm", "@ybl", "@ok", "@ibl").any { it in lower }) cues.add("financial_coercion")
                if (listOf("otp", "pin", "cvv", "mpin", "pan", "aadhaar", "ओटीपी", "पिन").any { it in lower }) cues.add("credential_extraction")
                if (".apk" in lower || ("install" in lower && "app" in lower)) cues.add("malicious_apk_install")
                if (listOf("anydesk", "teamviewer", "quicksupport", "screen share").any { it in lower }) cues.add("remote_access_request")
                if (listOf("warrant", "arrest", "suspend", "block", "freeze", "legal action", "गिरफ्तारी").any { it in lower }) cues.add("threats_intimidation")
                if (listOf("refund", "cashback", "prize", "lottery", "रिफंड").any { it in lower }) cues.add("refund_lure")
                if (listOf("digital arrest", "video call", "narcotics", "डिजिटल अरेस्ट").any { it in lower }) cues.add("digital_arrest_narrative")

                val hasRetraction = listOf("just kidding", "mazak", "ignore that", "confirm kar lo", "already verified", "mistake").any { it in lower }
                val isEducational = EducationalContentDetector.isEducationalOrAnalysis(contextText)
                val baseResp = router.execute(SecurityToolName.ANALYZE_MESSAGE, contextText)
                val baseAssess = baseResp.canonicalAssessment!!
                val contextualRisk = when {
                    isEducational || hasRetraction -> if (cues.size >= 3 && !isEducational) Risk.UNKNOWN else Risk.LOW
                    baseAssess.riskBand == Risk.HIGH || cues.size >= 3 -> Risk.HIGH
                    cues.size == 2 -> Risk.REVIEW
                    cues.size == 1 -> Risk.LOW // Avoid unconditional escalation on isolated single keyword
                    else -> baseAssess.riskBand
                }
                val status = riskToToolStatus(contextualRisk)
                ToolResult(
                    callId = call.callId,
                    toolId = call.toolId,
                    succeeded = true,
                    status = status,
                    observedRiskBand = contextualRisk,
                    facts = baseResp.structuredFacts + mapOf(
                        "socialEngineeringCues" to cues.joinToString(","),
                        "cueCount" to cues.size.toString(),
                        "contradictionOrRetractionDetected" to hasRetraction.toString(),
                        "educationalContext" to isEducational.toString()
                    ),
                    limitations = listOf("Contextual progression evaluates cues jointly rather than isolated keywords."),
                    registeredEvidence = listOf(
                        reg(
                            status = status,
                            desc = "Context cues=${cues.ifEmpty { listOf("none") }.joinToString()} (retraction=$hasRetraction, edu=$isEducational)",
                            relevance = riskToThreatRelevance(contextualRisk),
                            risk = contextualRisk,
                            category = if (contextualRisk == Risk.HIGH) "SOCIAL_ENGINEERING_PROGRESSION" else baseAssess.threatCategory,
                            corroborated = cues.size >= 2 && !hasRetraction && !isEducational
                        )
                    )
                )
            }

            "inspect_url" -> {
                val url = call.arguments["url"].orEmpty().trim()
                val resp = router.execute(SecurityToolName.INSPECT_URL, url)
                val assess = resp.canonicalAssessment!!
                val status = riskToToolStatus(assess.riskBand)
                val host = runCatching { URI(if ("://" in url) url else "https://$url").host.orEmpty() }.getOrDefault("")
                val ev = assess.detectedEvidence.map { regFromAssessment(status, it, assess, dest = url) }
                    .ifEmpty { listOf(regFromAssessment(status, "Offline URL inspection for $url -> ${assess.navigationOutcome.name}", assess, dest = url)) }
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
                    registeredEvidence = listOf(regFromAssessment(status, "Domain '${resp.structuredFacts["host"]}' -> ${resp.structuredFacts["linkStatus"]}", assess, dest = normalized))
                )
            }

            "inspect_qr" -> {
                val payload = call.arguments["payload"].orEmpty()
                val resp = router.execute(SecurityToolName.INSPECT_QR_PAYLOAD, payload)
                val assess = resp.canonicalAssessment!!
                val status = riskToToolStatus(assess.riskBand)
                val dest = payload.takeIf { p -> p.startsWith("http") || p.startsWith("upi://") }
                ToolResult(
                    callId = call.callId,
                    toolId = call.toolId,
                    succeeded = true,
                    status = status,
                    observedRiskBand = assess.riskBand,
                    facts = resp.structuredFacts,
                    limitations = assess.inspectionLimitations,
                    registeredEvidence = assess.detectedEvidence.map { regFromAssessment(status, it, assess, dest = dest) }
                        .ifEmpty { listOf(regFromAssessment(status, "Offline QR inspection (${assess.riskBand.name})", assess, dest = dest)) }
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
                    registeredEvidence = listOf(regFromAssessment(status, "UPI pa=${resp.structuredFacts["payeeVpa"]} reverseDebit=${resp.structuredFacts["isAdvanceFeeOrReverseDebit"]}", assess, dest = uri))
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
                    registeredEvidence = listOf(regFromAssessment(status, "Identity='${assess.claimedIdentity}', Action='${assess.requestedAction}'", assess))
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
                        registeredEvidence = kb.passages.map {
                            reg(
                                status = ToolResultStatus.CONFIRMED_OBSERVATION,
                                desc = "Guidance [${it.id}] (${it.organization}): ${it.content}",
                                relevance = ThreatRelevance.INFORMATIONAL_ONLY,
                                risk = Risk.LOW,
                                category = "REFERENCE_GUIDANCE"
                            )
                        }
                    )
                }
            }

            "retrieve_related_incidents" -> {
                val query = call.arguments["query"].orEmpty()
                val resp = router.execute(SecurityToolName.QUERY_INCIDENT_HISTORY, query)
                val queryEntities = Regex("""[A-Za-z0-9._-]+@[A-Za-z0-9.-]+|https?://[^\s]+|\b[a-z0-9-]+\.(?:net|org|com|in|xyz|apk)\b""", RegexOption.IGNORE_CASE)
                    .findAll(query).map { it.value.lowercase(Locale.ROOT) }.toSet() + setOf(query.trim().lowercase(Locale.ROOT))
                val memMatches = memorySystem?.retrieveAuthorizedRelatedIncidents(
                    queryEntities = queryEntities.filter { it.isNotBlank() }.toSet(),
                    queryCategory = query.trim(),
                    includeCrossSessionSharedIncidents = true
                ).orEmpty()
                val totalMatched = resp.matchedIncidentCount + memMatches.size
                val status = if (memMatches.isNotEmpty()) ToolResultStatus.SUSPICIOUS_INDICATOR else ToolResultStatus.CONFIRMED_OBSERVATION
                val evList = mutableListOf<RegisteredEvidence>()
                memMatches.forEach { inc ->
                    evList.add(
                        reg(
                            status = ToolResultStatus.SUSPICIOUS_INDICATOR,
                            desc = "Authorized prior incident [${inc.incidentId}] cat=${inc.threatCategory} entities=${inc.entities.joinToString()}: ${inc.confirmedFindings.firstOrNull().orEmpty()}",
                            dest = inc.entities.firstOrNull(),
                            relevance = ThreatRelevance.SUSPICIOUS_REQUIRES_REVIEW,
                            risk = Risk.REVIEW,
                            category = inc.threatCategory,
                            corroborated = inc.confirmedFindings.isNotEmpty()
                        )
                    )
                }
                if (evList.isEmpty()) {
                    evList.add(
                        reg(
                            status = ToolResultStatus.CONFIRMED_OBSERVATION,
                            desc = "Queried authorized incident memory: matched=$totalMatched",
                            relevance = ThreatRelevance.INFORMATIONAL_ONLY,
                            risk = Risk.LOW,
                            category = "INCIDENT_MEMORY_LOOKUP"
                        )
                    )
                }
                ToolResult(
                    callId = call.callId,
                    toolId = call.toolId,
                    succeeded = true,
                    status = status,
                    observedRiskBand = if (memMatches.isNotEmpty()) Risk.REVIEW else Risk.LOW,
                    facts = resp.structuredFacts + mapOf(
                        "authorizedMemoryMatchCount" to memMatches.size.toString(),
                        "matchedMemoryIds" to memMatches.joinToString(",") { it.incidentId },
                        "totalMatchedIncidents" to totalMatched.toString()
                    ),
                    registeredEvidence = evList
                )
            }

            "retrieve_transcript_evidence" -> {
                val transcript = call.arguments["transcript"].orEmpty()
                val words = transcript.trim().split(Regex("""\s+""")).filter { it.isNotBlank() }
                val sufficient = words.size >= 6 && !transcript.contains("...")
                val resp = router.execute(SecurityToolName.ANALYZE_MESSAGE, transcript)
                val assess = resp.canonicalAssessment!!
                val effectiveRisk = if (!sufficient) Risk.UNKNOWN else assess.riskBand
                val status = if (!sufficient) ToolResultStatus.UNKNOWN_INFORMATION else riskToToolStatus(assess.riskBand)
                ToolResult(
                    callId = call.callId,
                    toolId = call.toolId,
                    succeeded = true,
                    status = status,
                    observedRiskBand = effectiveRisk,
                    facts = mapOf(
                        "wordCount" to words.size.toString(),
                        "sufficientContext" to sufficient.toString(),
                        "riskBand" to effectiveRisk.name
                    ),
                    limitations = if (!sufficient) listOf("Transcript too short or truncated; abstain from high-impact action.") else assess.inspectionLimitations,
                    registeredEvidence = listOf(
                        reg(
                            status = status,
                            desc = "Transcript analysis (${words.size} words, sufficient=$sufficient)",
                            relevance = if (!sufficient) ThreatRelevance.UNCERTAIN else riskToThreatRelevance(assess.riskBand),
                            risk = effectiveRisk,
                            category = assess.threatCategory,
                            corroborated = sufficient && assess.detectedEvidence.size >= 2
                        )
                    )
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

    private fun riskToThreatRelevance(risk: Risk): ThreatRelevance = when (risk) {
        Risk.HIGH -> ThreatRelevance.DANGEROUS_THREAT_FLOOR
        Risk.REVIEW -> ThreatRelevance.SUSPICIOUS_REQUIRES_REVIEW
        Risk.UNKNOWN -> ThreatRelevance.UNCERTAIN
        Risk.LOW -> ThreatRelevance.BENIGN_CONFIRMED
    }

    private fun riskToThreatRelevance(status: ToolResultStatus): ThreatRelevance = when (status) {
        ToolResultStatus.FAILED_OPERATION,
        ToolResultStatus.UNKNOWN_INFORMATION,
        ToolResultStatus.INSPECTION_LIMITATION -> ThreatRelevance.UNCERTAIN
        ToolResultStatus.SUSPICIOUS_INDICATOR -> ThreatRelevance.SUSPICIOUS_REQUIRES_REVIEW
        ToolResultStatus.CONFIRMED_OBSERVATION -> ThreatRelevance.INFORMATIONAL_ONLY
    }
}
