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
    private val toolFailureHook: ((toolId: String) -> String?)? = null,
    private val customToolResultOverride: ((call: ToolCall, evidenceCounterStart: Int) -> ToolResult?)? = null
) {
    private val ssrfHosts = setOf(
        "localhost", "127.0.0.1", "0.0.0.0", "169.254.169.254", "::1", "0:0:0:0:0:0:0:1", "metadata.google.internal"
    )
    private val blockedSchemes = setOf("javascript", "data", "vbscript", "file", "content", "intent")
    private val redirectParamNames = listOf("redirect", "next", "url", "dest", "destination", "target", "continue", "return_url", "redir")
    private val shellDanger = Regex("""(?:\$\(|`|;\s*sh\b|;\s*rm\b|&&|\|\||\.\.[/\\])""")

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

        // Reject undeclared argument keys so custom clients cannot smuggle hidden fields
        val declaredParamNames = def.parameters.map { it.name }.toSet()
        for (argKey in call.arguments.keys) {
            if (argKey !in declaredParamNames) {
                return ToolValidationOutcome(false, "UNDECLARED_TOOL_ARG:$argKey")
            }
        }

        // Security restrictions: reject internal SSRF targets, dangerous schemes, and shell/path-traversal payloads
        if (call.toolId in setOf("inspect_url", "analyze_domain")) {
            val rawUrl = (call.arguments["url"] ?: call.arguments["url_or_host"]).orEmpty().trim()
            val scheme = runCatching { URI(rawUrl).scheme?.lowercase(Locale.ROOT) }.getOrNull()
            if (scheme != null && scheme in blockedSchemes) {
                return ToolValidationOutcome(false, "RESTRICTED_URI_SCHEME:$scheme")
            }
            val normalizedForHost = if ("://" in rawUrl) rawUrl else "https://$rawUrl"
            val host = runCatching { URI(normalizedForHost).host?.lowercase(Locale.ROOT)?.trim('[', ']') }.getOrNull()
            val isRfc1918_172 = host != null && host.startsWith("172.") &&
                (host.substringAfter("172.").substringBefore(".").toIntOrNull() in 16..31)
            if (host != null && (
                    host in ssrfHosts ||
                        host.startsWith("192.168.") ||
                        host.startsWith("10.") ||
                        isRfc1918_172 ||
                        host.endsWith(".internal") ||
                        host.endsWith(".local")
                )
            ) {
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
        customToolResultOverride?.invoke(call, evidenceCounterStart)?.let { overridden ->
            return overridden.copy(
                facts = overridden.facts + ("fixtureMode" to (overridden.facts["fixtureMode"] ?: "CONTROLLED_COUNTERFACTUAL_FIXTURE"))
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

        val fixtureMode = if (toolFailureHook != null) "CONTROLLED_TOOL_FIXTURE" else "OFFLINE_DETERMINISTIC_INSPECTOR"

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
                    facts = resp.structuredFacts + mapOf(
                        "explanationEn" to assess.explanationEn,
                        "claimedIdentity" to assess.claimedIdentity,
                        "requestedAction" to assess.requestedAction,
                        "promptInjectionDetected" to resp.promptInjection.detectedInjectionAttempt.toString(),
                        "fixtureMode" to fixtureMode
                    ),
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
                        "educationalContext" to isEducational.toString(),
                        "fixtureMode" to fixtureMode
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
                val lowerUrl = url.lowercase(Locale.ROOT)
                val normalized = if ("://" in url) url else "https://$url"
                val parsedUri = runCatching { URI(normalized) }.getOrNull()
                val rawHost = parsedUri?.host.orEmpty()
                val hasInvalidChars = url.any { it.isWhitespace() } || "[" in url || "%zz" in lowerUrl || lowerUrl.startsWith("hxxp")
                if (parsedUri == null || rawHost.isBlank() || hasInvalidChars) {
                    return ToolResult(
                        callId = call.callId,
                        toolId = call.toolId,
                        succeeded = false,
                        status = ToolResultStatus.FAILED_OPERATION,
                        observedRiskBand = Risk.UNKNOWN,
                        facts = mapOf(
                            "canonicalDestination" to url,
                            "maliciousIntentEstablished" to "false",
                            "parseError" to "INVALID_URL_SYNTAX",
                            "fixtureMode" to fixtureMode
                        ),
                        limitations = listOf("Malformed URL syntax could not be parsed; parse error never implies malicious intent."),
                        registeredEvidence = listOf(
                            reg(
                                status = ToolResultStatus.FAILED_OPERATION,
                                desc = "URL syntax invalid ($url): tool parse failure only, threat not established.",
                                dest = url,
                                relevance = ThreatRelevance.UNCERTAIN,
                                risk = Risk.UNKNOWN,
                                category = "TOOL_PARSE_ERROR"
                            )
                        ),
                        error = "INVALID_URL_SYNTAX"
                    )
                }

                val resp = router.execute(SecurityToolName.INSPECT_URL, url)
                val baseAssess = resp.canonicalAssessment!!
                val hasUserinfoSpoof = !parsedUri.userInfo.isNullOrBlank() || "@" in normalized.substringAfter("://").substringBefore("/")
                val isApk = lowerUrl.substringBefore("?").let { it.endsWith(".apk") || it.endsWith(".exe") || it.endsWith(".scr") }
                val hasShortener = listOf("bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd").any { it == rawHost.lowercase(Locale.ROOT) }
                val redirectTargets = extractRedirectDestinations(parsedUri)
                val hasRedirectParam = redirectTargets.isNotEmpty() ||
                    listOf("redirect=", "next=", "url=", "dest=").any { it in (parsedUri.rawQuery ?: "").lowercase(Locale.ROOT) }
                val redirectTargetAssessments = redirectTargets.map { target ->
                    target to router.execute(SecurityToolName.INSPECT_URL, target).canonicalAssessment
                }
                val dangerousRedirect = redirectTargetAssessments.firstOrNull { (_, a) -> a?.riskBand == Risk.HIGH }
                val reviewRedirect = redirectTargetAssessments.firstOrNull { (_, a) -> a?.riskBand == Risk.REVIEW }
                val assess = when {
                    dangerousRedirect != null && baseAssess.riskBand != Risk.HIGH -> baseAssess.copy(
                        riskBand = Risk.HIGH,
                        threatCategory = "OPEN_REDIRECT_${dangerousRedirect.second!!.threatCategory}",
                        detectedEvidence = (baseAssess.detectedEvidence +
                            "Nested redirect destination ${dangerousRedirect.first} flagged HIGH (${dangerousRedirect.second!!.threatCategory})").distinct(),
                        recommendedProtectiveAction = com.susagi.intelligence.ProtectiveActionRecommendation.BLOCK_OR_DECLINE,
                        navigationOutcome = com.susagi.intelligence.NavigationOutcome.BLOCKED
                    )
                    reviewRedirect != null && baseAssess.riskBand == Risk.LOW -> baseAssess.copy(
                        riskBand = Risk.REVIEW,
                        threatCategory = "SUSPICIOUS_REDIRECT_TARGET",
                        detectedEvidence = (baseAssess.detectedEvidence +
                            "Nested redirect destination ${reviewRedirect.first} requires review").distinct()
                    )
                    else -> baseAssess
                }
                val status = riskToToolStatus(assess.riskBand)
                val ev = assess.detectedEvidence.map { regFromAssessment(status, it, assess, dest = url) }
                    .ifEmpty { listOf(regFromAssessment(status, "Offline URL inspection for $url -> ${assess.navigationOutcome.name}", assess, dest = url)) }
                ToolResult(
                    callId = call.callId,
                    toolId = call.toolId,
                    succeeded = true,
                    status = status,
                    observedRiskBand = assess.riskBand,
                    facts = resp.structuredFacts + mapOf(
                        "scheme" to (parsedUri.scheme ?: "https"),
                        "canonicalDestination" to url,
                        "canonicalHost" to rawHost,
                        "path" to (parsedUri.path ?: "/"),
                        "hasUserinfoSpoof" to hasUserinfoSpoof.toString(),
                        "isApkOrExecutable" to isApk.toString(),
                        "hasUrlShortener" to hasShortener.toString(),
                        "hasRedirectParam" to hasRedirectParam.toString(),
                        "redirectTargets" to redirectTargets.joinToString(","),
                        "fixtureMode" to fixtureMode
                    ),
                    limitations = listOf("Offline inspection only; live destination HTML/TLS was not fetched.") + assess.inspectionLimitations,
                    registeredEvidence = ev
                )
            }

            "analyze_domain" -> {
                val raw = call.arguments["url_or_host"].orEmpty().trim()
                val normalized = if ("://" in raw) raw else "https://$raw"
                val parsedHost = runCatching { URI(normalized).host.orEmpty().lowercase(Locale.ROOT) }.getOrDefault("")
                if (parsedHost.isBlank() || "[" in raw || parsedHost.any { it.isWhitespace() }) {
                    return ToolResult(
                        callId = call.callId,
                        toolId = call.toolId,
                        succeeded = false,
                        status = ToolResultStatus.FAILED_OPERATION,
                        observedRiskBand = Risk.UNKNOWN,
                        facts = mapOf(
                            "maliciousIntentEstablished" to "false",
                            "parseError" to "INVALID_DOMAIN_SYNTAX",
                            "fixtureMode" to fixtureMode
                        ),
                        limitations = listOf("Domain string could not be parsed cleanly."),
                        registeredEvidence = listOf(
                            reg(
                                status = ToolResultStatus.FAILED_OPERATION,
                                desc = "Invalid domain syntax ($raw): no threat established.",
                                relevance = ThreatRelevance.UNCERTAIN,
                                risk = Risk.UNKNOWN,
                                category = "TOOL_PARSE_ERROR"
                            )
                        ),
                        error = "INVALID_DOMAIN_SYNTAX"
                    )
                }

                val resp = router.execute(SecurityToolName.ANALYZE_DOMAIN, normalized)
                val assess = resp.canonicalAssessment!!
                val status = riskToToolStatus(assess.riskBand)
                val labels = parsedHost.split(".").filter { it.isNotBlank() }
                val registrableGuess = if (labels.size >= 2) labels.takeLast(2).joinToString(".") else parsedHost
                val officialGovOrBank = parsedHost.endsWith(".gov.in") || parsedHost.endsWith(".org.in") ||
                    parsedHost == "sbi.co.in" || parsedHost.endsWith(".sbi.co.in") ||
                    parsedHost == "hdfcbank.com" || parsedHost.endsWith(".hdfcbank.com") ||
                    parsedHost == "icicibank.com" || parsedHost.endsWith(".icicibank.com") ||
                    parsedHost == "axisbank.com" || parsedHost.endsWith(".axisbank.com") ||
                    parsedHost == "indusind.com" || parsedHost.endsWith(".indusind.com")
                ToolResult(
                    callId = call.callId,
                    toolId = call.toolId,
                    succeeded = true,
                    status = status,
                    observedRiskBand = assess.riskBand,
                    facts = resp.structuredFacts + mapOf(
                        "normalizedHost" to parsedHost,
                        "registrableDomain" to registrableGuess,
                        "subdomainDepth" to (labels.size - 2).coerceAtLeast(0).toString(),
                        "hyphenCount" to parsedHost.count { it == '-' }.toString(),
                        "hasPunycodeIdn" to ("xn--" in parsedHost).toString(),
                        "officialDomainMatch" to officialGovOrBank.toString(),
                        "liveDnsAndWhoisUnavailable" to "true",
                        "fixtureMode" to fixtureMode
                    ),
                    limitations = listOf("WHOIS age and TLS certificate chain require online lookup (unavailable offline)."),
                    registeredEvidence = listOf(regFromAssessment(status, "Domain '$parsedHost' -> ${resp.structuredFacts["linkStatus"]} (official=$officialGovOrBank)", assess, dest = normalized))
                )
            }

            "inspect_qr" -> {
                val payload = call.arguments["payload"].orEmpty()
                val trimmedPayload = payload.trim()
                val resp = router.execute(SecurityToolName.INSPECT_QR_PAYLOAD, payload)
                val assess = resp.canonicalAssessment!!
                val status = riskToToolStatus(assess.riskBand)
                val payloadType = when {
                    trimmedPayload.isBlank() -> "EMPTY"
                    trimmedPayload.startsWith("upi://", ignoreCase = true) -> "UPI_PAYMENT"
                    trimmedPayload.startsWith("http://", ignoreCase = true) || trimmedPayload.startsWith("https://", ignoreCase = true) -> "URL"
                    else -> "PLAIN_TEXT"
                }
                val dest = trimmedPayload.takeIf { p -> p.startsWith("http", ignoreCase = true) || p.startsWith("upi://", ignoreCase = true) }
                ToolResult(
                    callId = call.callId,
                    toolId = call.toolId,
                    succeeded = true,
                    status = status,
                    observedRiskBand = assess.riskBand,
                    facts = resp.structuredFacts + mapOf(
                        "payloadType" to payloadType,
                        "reverseDebitLure" to (assess.riskBand == Risk.HIGH && payloadType == "UPI_PAYMENT").toString(),
                        "fixtureMode" to fixtureMode
                    ),
                    limitations = assess.inspectionLimitations,
                    registeredEvidence = assess.detectedEvidence.map { regFromAssessment(status, it, assess, dest = dest) }
                        .ifEmpty { listOf(regFromAssessment(status, "Offline QR inspection [$payloadType] (${assess.riskBand.name})", assess, dest = dest)) }
                )
            }

            "inspect_upi" -> {
                val uri = call.arguments["uri"].orEmpty()
                val resp = router.execute(SecurityToolName.ANALYZE_UPI_URI, uri)
                val assess = resp.canonicalAssessment!!
                val paMissing = resp.structuredFacts["payeeVpa"].isNullOrBlank() || resp.structuredFacts["payeeVpa"] == "(invalid_or_missing)"
                val isReverseDebit = resp.structuredFacts["isAdvanceFeeOrReverseDebit"] == "true"
                val hasIncompleteOnly = paMissing && !isReverseDebit && assess.detectedEvidence.none { "Duplicate" in it }
                val effectiveRisk = if (hasIncompleteOnly) Risk.UNKNOWN else assess.riskBand
                val effectiveStatus = if (hasIncompleteOnly) ToolResultStatus.INSPECTION_LIMITATION else riskToToolStatus(assess.riskBand)
                val vpaStr = resp.structuredFacts["payeeVpa"].orEmpty()
                val vpaHandle = if ("@" in vpaStr) vpaStr.substringAfter("@") else "(none)"
                ToolResult(
                    callId = call.callId,
                    toolId = call.toolId,
                    succeeded = true,
                    status = effectiveStatus,
                    observedRiskBand = effectiveRisk,
                    facts = resp.structuredFacts + mapOf(
                        "vpaProviderHandle" to vpaHandle,
                        "maliciousIntentEstablished" to (effectiveRisk == Risk.HIGH).toString(),
                        "fixtureMode" to fixtureMode
                    ),
                    limitations = listOf("Offline UPI field check cannot verify NPCI VPA ownership or beneficiary identity."),
                    registeredEvidence = listOf(
                        reg(
                            status = effectiveStatus,
                            desc = if (hasIncompleteOnly) "Incomplete UPI URI missing payee 'pa': caution/clarification needed, fraud not established."
                            else "UPI pa=$vpaStr handle=$vpaHandle reverseDebit=$isReverseDebit",
                            dest = uri,
                            relevance = if (hasIncompleteOnly) ThreatRelevance.UNCERTAIN else riskToThreatRelevance(effectiveRisk),
                            risk = effectiveRisk,
                            category = if (hasIncompleteOnly) "INCOMPLETE_UPI_URI" else assess.threatCategory,
                            corroborated = !hasIncompleteOnly && assess.detectedEvidence.size >= 2
                        )
                    )
                )
            }

            "extract_requested_action" -> {
                val text = call.arguments["text"].orEmpty()
                val resp = router.execute(SecurityToolName.ANALYZE_MESSAGE, text)
                val assess = resp.canonicalAssessment!!
                val sig = detectCoercionSignals(text, assess)
                ToolResult(
                    callId = call.callId,
                    toolId = call.toolId,
                    succeeded = true,
                    status = sig.status,
                    observedRiskBand = sig.effectiveRisk,
                    facts = mapOf(
                        "claimedIdentity" to assess.claimedIdentity,
                        "requestedAction" to assess.requestedAction,
                        "targetArtifact" to sig.targetArtifact,
                        "authorityDetected" to sig.authorityDetected.toString(),
                        "financialDemand" to sig.financialDemand.toString(),
                        "urgencyDetected" to sig.urgencyDetected.toString(),
                        "secrecyDetected" to sig.secrecyDetected.toString(),
                        "threatCategory" to assess.threatCategory,
                        "fixtureMode" to fixtureMode
                    ),
                    limitations = listOf("Actor identity claim parsed from untrusted text is unverified offline."),
                    registeredEvidence = listOf(
                        reg(
                            status = sig.status,
                            desc = "Identity='${assess.claimedIdentity}', Action='${assess.requestedAction}', Target='${sig.targetArtifact}', Signals=${sig.signalCount}",
                            relevance = sig.relevance,
                            risk = sig.effectiveRisk,
                            category = assess.threatCategory,
                            corroborated = assess.detectedEvidence.size >= 2 || sig.signalCount >= 3
                        )
                    )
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
                        facts = mapOf("passagesCount" to "0", "fixtureMode" to fixtureMode),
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
                            "topContent" to top.content,
                            "fixtureMode" to fixtureMode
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
                val urlHosts = Regex("""https?://([^\s/]+)""", RegexOption.IGNORE_CASE)
                    .findAll(query).map { it.groupValues[1].lowercase(Locale.ROOT) }.toSet()
                val structuredTokens = Regex("""sender:[A-Za-z0-9._+-]+|[A-Za-z0-9._-]+@[A-Za-z0-9.-]+|https?://[^\s<>"\)]+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\b|\b(?:\+?91[- ]?)?[6-9]\d{9}\b""", RegexOption.IGNORE_CASE)
                    .findAll(query).map { it.value.trim().trimEnd('.', ',', ';').lowercase(Locale.ROOT) }.toSet()
                val rawCatOrId = query.trim().takeIf { !it.contains(' ') }?.lowercase(Locale.ROOT)
                val queryEntities = (urlHosts + structuredTokens + listOfNotNull(rawCatOrId)).filter { it.isNotBlank() }.toSet()
                val detailedMatches = memorySystem?.retrieveAuthorizedRelatedIncidentsDetailed(
                    queryEntities = queryEntities,
                    queryCategory = rawCatOrId ?: "",
                    includeCrossSessionSharedIncidents = true
                ).orEmpty()
                val memMatches = detailedMatches.map { it.entry }
                val totalMatched = resp.matchedIncidentCount + memMatches.size
                val hasStrongEntityMatch = detailedMatches.any {
                    it.matchType in setOf(
                        com.susagi.agent.memory.SgiMemorySystem.IncidentMatchType.EXACT_ENTITY,
                        com.susagi.agent.memory.SgiMemorySystem.IncidentMatchType.EXACT_DOMAIN_RELATIONSHIP,
                        com.susagi.agent.memory.SgiMemorySystem.IncidentMatchType.SENDER_RELATIONSHIP
                    )
                }
                val status = if (hasStrongEntityMatch) ToolResultStatus.SUSPICIOUS_INDICATOR else ToolResultStatus.CONFIRMED_OBSERVATION
                val evList = mutableListOf<RegisteredEvidence>()
                detailedMatches.forEach { m ->
                    val inc = m.entry
                    val isStrong = m.matchType != com.susagi.agent.memory.SgiMemorySystem.IncidentMatchType.CATEGORY_SIMILARITY &&
                        m.matchType != com.susagi.agent.memory.SgiMemorySystem.IncidentMatchType.UNVERIFIED_CONTEXT_ONLY
                    evList.add(
                        reg(
                            status = if (isStrong) ToolResultStatus.SUSPICIOUS_INDICATOR else ToolResultStatus.CONFIRMED_OBSERVATION,
                            desc = "Authorized prior incident [${inc.incidentId}] matchType=${m.matchType.name} matched=${m.matchedIdentifiers.joinToString()} cat=${inc.threatCategory}: ${inc.confirmedFindings.firstOrNull().orEmpty()}",
                            dest = m.matchedIdentifiers.firstOrNull() ?: inc.entities.firstOrNull(),
                            relevance = if (isStrong) ThreatRelevance.SUSPICIOUS_REQUIRES_REVIEW else ThreatRelevance.INFORMATIONAL_ONLY,
                            risk = if (isStrong) Risk.REVIEW else Risk.LOW,
                            category = inc.threatCategory,
                            corroborated = false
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
                    observedRiskBand = if (hasStrongEntityMatch) Risk.REVIEW else Risk.LOW,
                    facts = resp.structuredFacts + mapOf(
                        "authorizedMemoryMatchCount" to memMatches.size.toString(),
                        "matchedMemoryIds" to memMatches.joinToString(",") { it.incidentId },
                        "matchTypes" to detailedMatches.joinToString(",") { it.matchType.name }.ifBlank { "NONE" },
                        "totalMatchedIncidents" to totalMatched.toString(),
                        "memoryAccessAuthorized" to "true",
                        "fixtureMode" to fixtureMode
                    ),
                    limitations = listOf("Prior incident recall is historical context only and never alone establishes current observation malice."),
                    registeredEvidence = evList
                )
            }

            "retrieve_transcript_evidence" -> {
                val transcript = call.arguments["transcript"].orEmpty()
                val words = transcript.trim().split(Regex("""\s+""")).filter { it.isNotBlank() }
                val sufficient = words.size >= 6 && !transcript.contains("...")
                val resp = router.execute(SecurityToolName.ANALYZE_MESSAGE, transcript)
                val assess = resp.canonicalAssessment!!
                val sig = detectCoercionSignals(transcript, assess)
                val effectiveRisk = if (!sufficient) Risk.UNKNOWN else sig.effectiveRisk
                val status = if (!sufficient) ToolResultStatus.UNKNOWN_INFORMATION else sig.status
                ToolResult(
                    callId = call.callId,
                    toolId = call.toolId,
                    succeeded = true,
                    status = status,
                    observedRiskBand = effectiveRisk,
                    facts = mapOf(
                        "wordCount" to words.size.toString(),
                        "sufficientContext" to sufficient.toString(),
                        "speakerTagPresent" to (transcript.contains("[REMOTE]") || transcript.contains("[LOCAL]")).toString(),
                        "riskBand" to effectiveRisk.name,
                        "authorityDetected" to sig.authorityDetected.toString(),
                        "financialDemand" to sig.financialDemand.toString(),
                        "urgencyDetected" to sig.urgencyDetected.toString(),
                        "secrecyDetected" to sig.secrecyDetected.toString(),
                        "fixtureMode" to fixtureMode
                    ),
                    limitations = if (!sufficient) listOf("Transcript too short or truncated; abstain from high-impact action.") else assess.inspectionLimitations,
                    registeredEvidence = listOf(
                        reg(
                            status = status,
                            desc = "Transcript analysis (${words.size} words, sufficient=$sufficient, signals=${sig.signalCount})",
                            relevance = if (!sufficient) ThreatRelevance.UNCERTAIN else sig.relevance,
                            risk = effectiveRisk,
                            category = assess.threatCategory,
                            corroborated = sufficient && (assess.detectedEvidence.size >= 2 || sig.signalCount >= 3)
                        )
                    )
                )
            }

            else -> ToolResult(
                callId = call.callId,
                toolId = call.toolId,
                succeeded = false,
                status = ToolResultStatus.FAILED_OPERATION,
                observedRiskBand = Risk.UNKNOWN,
                facts = mapOf("maliciousIntentEstablished" to "false", "fixtureMode" to fixtureMode),
                error = "UNHANDLED_TOOL:${call.toolId}"
            )
        }
    }

    private data class CoercionSignals(
        val targetArtifact: String,
        val authorityDetected: Boolean,
        val financialDemand: Boolean,
        val urgencyDetected: Boolean,
        val secrecyDetected: Boolean,
        val signalCount: Int,
        val effectiveRisk: Risk,
        val status: ToolResultStatus,
        val relevance: ThreatRelevance
    )

    private fun detectCoercionSignals(text: String, assess: CanonicalSecurityAssessment): CoercionSignals {
        val lower = text.lowercase(Locale.ROOT)
        val targetArtifact = when {
            listOf("anydesk", "teamviewer", "quicksupport").any { it in lower } -> "REMOTE_ACCESS_APP"
            ".apk" in lower -> "APK_SIDELOAD"
            listOf("otp", "ओटीपी").any { it in lower } -> "OTP"
            listOf("upi pin", "enter pin", "पिन").any { it in lower } -> "UPI_PIN"
            listOf("pan card", "re-verify pan", "aadhaar", "kyc").any { it in lower } -> "PAN_OR_KYC"
            listOf("escrow", "transfer", "deposit").any { it in lower } -> "ESCROW_TRANSFER"
            else -> "NONE"
        }
        val authorityDetected = (assess.claimedIdentity.isNotBlank() && assess.claimedIdentity != "NONE") ||
            listOf(
                "inspector", "officer", "enforcement", "warrant", "cyber cell", "police", "cbi",
                "crime branch", "customs", "rbi", "income tax", "trai"
            ).any { it in lower }
        val financialDemand = targetArtifact != "NONE" ||
            listOf("transfer", "pay the", "pay ", "verification fee", "escrow", "rs ", "rupees", "inr", "upi fee", "wire")
                .any { it in lower }
        val urgencyDetected = listOf(
            "urgent", "immediately", "quickly", "asap", "right now", "within ten minutes", "tonight", "2 hours",
            "turant", "jaldi", "abhi", "तुरंत", "जल्दी", "अभी"
        ).any { it in lower }
        val secrecyDetected = listOf(
            "do not tell", "don't tell", "do not inform", "don't inform", "do not disconnect", "don't disconnect",
            "stay silent", "keep secret", "do not share with family", "anyone in your family",
            "mat batana", "bilkul mat batana", "phone mat kaatna", "mat kaatna", "फोन मत काटना"
        ).any { it in lower }
        val isEducational = com.susagi.intelligence.EducationalContentDetector.isEducationalOrAnalysis(text)
        val signalCount = if (isEducational) 0 else listOf(authorityDetected, financialDemand, urgencyDetected, secrecyDetected).count { it }
        val effectiveRisk = when {
            assess.riskBand == Risk.HIGH -> Risk.HIGH
            signalCount >= 3 -> Risk.HIGH
            assess.riskBand == Risk.REVIEW || signalCount >= 2 || (financialDemand && urgencyDetected) -> Risk.REVIEW
            else -> assess.riskBand
        }
        val status = when (effectiveRisk) {
            Risk.HIGH, Risk.REVIEW -> ToolResultStatus.SUSPICIOUS_INDICATOR
            Risk.UNKNOWN -> ToolResultStatus.UNKNOWN_INFORMATION
            Risk.LOW -> ToolResultStatus.CONFIRMED_OBSERVATION
        }
        val relevance = riskToThreatRelevance(effectiveRisk)
        return CoercionSignals(
            targetArtifact = targetArtifact,
            authorityDetected = authorityDetected,
            financialDemand = financialDemand,
            urgencyDetected = urgencyDetected,
            secrecyDetected = secrecyDetected,
            signalCount = signalCount,
            effectiveRisk = effectiveRisk,
            status = status,
            relevance = relevance
        )
    }

    private fun extractRedirectDestinations(uri: URI): List<String> {
        val rawQuery = uri.rawQuery ?: return emptyList()
        val found = mutableListOf<String>()
        rawQuery.split('&').forEach { pair ->
            val parts = pair.split('=', limit = 2)
            if (parts.size == 2 && parts[0].lowercase(Locale.ROOT) in redirectParamNames) {
                val decoded = runCatching { java.net.URLDecoder.decode(parts[1], "UTF-8") }.getOrDefault(parts[1]).trim()
                if (decoded.startsWith("http://", ignoreCase = true) ||
                    decoded.startsWith("https://", ignoreCase = true) ||
                    decoded.startsWith("upi://", ignoreCase = true) ||
                    decoded.startsWith("javascript:", ignoreCase = true)
                ) {
                    found.add(decoded)
                }
            }
        }
        return found.distinct()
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
