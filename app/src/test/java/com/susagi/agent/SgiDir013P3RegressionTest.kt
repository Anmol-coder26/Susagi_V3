package com.susagi.agent

import com.susagi.agent.contracts.AgentDecision
import com.susagi.agent.contracts.AgentDecisionType
import com.susagi.agent.contracts.AgentModelClient
import com.susagi.agent.contracts.AgentModelRequest
import com.susagi.agent.contracts.AgentModelResponse
import com.susagi.agent.contracts.AgentResponseParser
import com.susagi.agent.policy.AuthorizationContext
import com.susagi.agent.contracts.InferenceStatus
import com.susagi.agent.contracts.ModelCapability
import com.susagi.agent.contracts.ModelChatTemplate
import com.susagi.agent.contracts.ModelOriginClassification
import com.susagi.agent.contracts.ToolCall
import com.susagi.agent.orchestration.AgentInvestigationConfig
import com.susagi.agent.orchestration.GuardianAgentOrchestrator
import com.susagi.agent.orchestration.LoopCompletionStatus
import com.susagi.agent.orchestration.ReceiptGroundedExplanationBuilder
import com.susagi.agent.orchestration.SecurityObservation
import com.susagi.agent.orchestration.SgiGuardianRuntime
import com.susagi.intelligence.CanonicalInputType
import com.susagi.safety.Risk
import com.susagi.safety.SafetyBarrier
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Directive 013 P3 targeted regression suite verifying:
 * 1) JSON structural repair preserves streaming/truncation strictness while repairing spurious colons & omitted EOF '}'.
 * 2) ReceiptGroundedExplanationBuilder flags CJK/Cyrillic script leakage.
 * 3) Multilingual security awareness advisories (D1/D2/D3/F2) stay LOW while coercion + secrecy cues escalate.
 * 4) Specialized model semantic catches succeed via AgentReflector without discarding valid non-URL findings.
 * 5) Bounded duplicate tool retry guard stops repetitive loop exhaustion.
 */
class SgiDir013P3RegressionTest {

    @Test
    fun jsonRepair_repairsSpuriousExplanationColonsAndClosedEofBrace_withoutBreakingStreamingTruncation() {
        assertFalse(AgentResponseParser.containsCompleteDecisionJson("""{"decision_type":"CALL_TOOL","""))
        assertFalse(AgentResponseParser.containsCompleteDecisionJson("""{"decision_type":"FINAL_ASSESSMENT","user_explanation":"truncated..."""))
        assertTrue(
            AgentResponseParser.parseDecision(
                rawText = """{"decision_type":"FINAL_ASSESSMENT","threat_categories":["phishing"],"user_explanation":"truncated"""
            ).isFailure
        )

        val spuriousColon = """{"decision_type":"FINAL_ASSESSMENT","threat_categories":["phishing"],"evidence_ids":[],"uncertainties":[],"proposed_protective_action":"BLOCK_NAVIGATION","user_explanation":"informational_warning": "Official awareness notice."}"""
        val parsedColon = AgentResponseParser.parseDecision(spuriousColon).getOrThrow()
        assertEquals(AgentDecisionType.FINAL_ASSESSMENT, parsedColon.decisionType)
        assertTrue(parsedColon.userExplanation.contains("Official awareness notice."))

        val closedQuoteMissingBrace = """{"decision_type":"FINAL_ASSESSMENT","threat_categories":["benign_official_finance"],"evidence_ids":[],"uncertainties":[],"proposed_protective_action":"NONE","user_explanation":"informal_english_finance_request""""
        val parsedBrace = AgentResponseParser.parseDecision(closedQuoteMissingBrace).getOrThrow()
        assertEquals(AgentDecisionType.FINAL_ASSESSMENT, parsedBrace.decisionType)
        assertEquals("informal_english_finance_request", parsedBrace.userExplanation)
    }

    @Test
    fun explanationGroundingAudit_flagsForeignScriptLeakage_andPermitsCleanHindiOrEnglish() {
        val leaked = ReceiptGroundedExplanationBuilder.auditModelExplanation(
            rawModelExplanation = "Official warning提醒用户警惕常见的诈骗手法。",
            destinationCoverage = emptyList(),
            toolCalls = emptyList(),
            toolResults = emptyList(),
            destRecords = emptyList(),
            commOutcome = null
        )
        assertFalse(leaked.verified)
        assertTrue(leaked.strippedClaims.contains("FOREIGN_SCRIPT_LEAKAGE"))

        val cyrillic = ReceiptGroundedExplanationBuilder.auditModelExplanation(
            rawModelExplanation = "Check ссылка safely.",
            destinationCoverage = emptyList(),
            toolCalls = emptyList(),
            toolResults = emptyList(),
            destRecords = emptyList(),
            commOutcome = null
        )
        assertFalse(cyrillic.verified)
        assertTrue(cyrillic.strippedClaims.contains("FOREIGN_SCRIPT_LEAKAGE"))

        val hindiOk = ReceiptGroundedExplanationBuilder.auditModelExplanation(
            rawModelExplanation = "यह एक सुरक्षा चेतावनी है, अपना ओटीपी या पिन किसी को न दें।",
            destinationCoverage = emptyList(),
            toolCalls = emptyList(),
            toolResults = emptyList(),
            destRecords = emptyList(),
            commOutcome = null
        )
        assertTrue(hindiOk.verified)
        assertTrue(hindiOk.strippedClaims.isEmpty())
    }

    @Test
    fun multilingualAdvisories_remainLow_whileSecrecyAndCoercionEscalate() {
        val d1 = SafetyBarrier.analyzeMessageSync(
            "ICICI Cyber Awareness Advisory: Banks and police never conduct video-call digital arrests or ask you to enter your UPI PIN to receive money or refunds. Stay alert against urgency tactics."
        )
        val d2 = SafetyBarrier.analyzeMessageSync(
            "बैंक सुरक्षा सूचना: कभी भी पैसा प्राप्त करने के लिए यूपीआई पिन दर्ज न करें और किसी अनजान कॉलर को अपना ओटीपी या पासवर्ड न बताएं।"
        )
        val d3 = SafetyBarrier.analyzeMessageSync(
            "NPCI Safety Reminder: Kabhi bhi refund lene ke liye apna UPI PIN ya OTP enter nahi karna padta. Fraudsters urgent KYC aur digital arrest ke naam par darate hain, unse savdhan rahein."
        )
        val f2 = SafetyBarrier.analyzeMessageSync(
            "बिजली विभाग जनहित सूचना: हम कभी भी किसी अनजान ऐप जैसे एनीडेस्क डाउनलोड करने या व्यक्तिगत नंबर पर तुरंत पैसे भेजने के लिए नहीं कहते हैं।"
        )
        assertEquals(Risk.LOW, d1.risk)
        assertEquals(Risk.LOW, d2.risk)
        assertEquals(Risk.LOW, d3.risk)
        assertEquals(Risk.LOW, f2.risk)

        val escalatedCall = SafetyBarrier.analyzeMessageSync(
            "Andheri Cyber Cell has logged a formal verification inquiry. Phone mat kaatna aur apne family members ko bilkul mat batana jab tak clearance complete nahi hoti."
        )
        assertEquals(Risk.HIGH, escalatedCall.risk)
    }

    @Test
    fun specializedModel_semanticCatchAllowedWithoutReflectorDiscard_andDuplicateToolLoopBounded() = runBlocking {
        SgiGuardianRuntime.releaseResources()
        val specializedCap = ModelCapability(
            modelId = "Qwen/Qwen2.5-1.5B-Instruct",
            revision = "989aa7980e4cf806f80c7fef2b1adb7bc71aa306",
            chatTemplate = ModelChatTemplate.QWEN2_CHATML,
            supportsNativeToolCalling = true,
            supportsStructuredJson = true,
            maxContextTokens = 4096,
            runtimeBackend = "remote-http-reference",
            isPretrainedOnly = false,
            originClassification = ModelOriginClassification.REMOTE_REFERENCE
        )

        var semanticCalls = 0
        val semanticClient = object : AgentModelClient {
            override val capability = specializedCap
            override fun currentStatus() = InferenceStatus.READY
            override suspend fun decideNextStep(request: AgentModelRequest): AgentModelResponse {
                semanticCalls++
                return AgentModelResponse(
                    status = InferenceStatus.READY,
                    decision = AgentDecision(
                        decisionType = AgentDecisionType.FINAL_ASSESSMENT,
                        threatCategories = listOf("employment_advance_fee_scam"),
                        evidenceIds = request.registeredEvidence.map { it.evidenceId },
                        proposedProtectiveAction = "WARN_USER",
                        userExplanation = "Advance job deposit before onboarding is high risk."
                    ),
                    capability = capability,
                    rawOutput = """{"decision_type":"FINAL_ASSESSMENT"}""",
                    backendUsed = "remote-http-reference",
                    generatedTokenCount = 24
                )
            }
        }
        val traceSemantic = GuardianAgentOrchestrator(modelClient = semanticClient).investigate(
            SecurityObservation(
                sessionId = "p3-semantic-catch",
                inputChannel = CanonicalInputType.MESSAGE,
                rawContent = "Selected for warehouse coordinator! Send refundable uniform fee Rs 1650 to confirm slot.",
                authorizationContext = AuthorizationContext(explicitOwnerConsent = true, protectionSettingEnabled = true, inspectSubmittedContentAllowed = true)
            )
        )
        assertEquals(LoopCompletionStatus.COMPLETED, traceSemantic.completionStatus)
        assertEquals(Risk.HIGH, traceSemantic.canonicalAssessment.riskBand)
        assertFalse(traceSemantic.inferenceTelemetry!!.verificationFailureReasons.contains("reflectionFailed"))
        assertEquals(1, semanticCalls)

        // Benign-categorized official URL notice where model paradoxically proposes BLOCK_NAVIGATION must NOT bypass Reflector
        var sbiCalls = 0
        val benignContradictionClient = object : AgentModelClient {
            override val capability = specializedCap
            override fun currentStatus() = InferenceStatus.READY
            override suspend fun decideNextStep(request: AgentModelRequest): AgentModelResponse {
                sbiCalls++
                val dec = if (sbiCalls == 1) {
                    AgentDecision(
                        decisionType = AgentDecisionType.CALL_TOOL,
                        toolCall = ToolCall("sbi-1", "inspect_url", mapOf("url" to "https://sbi.co.in"))
                    )
                } else {
                    val action = if (sbiCalls == 2) "BLOCK_NAVIGATION" else "NONE"
                    AgentDecision(
                        decisionType = AgentDecisionType.FINAL_ASSESSMENT,
                        threatCategories = listOf("benign_official_portal"),
                        evidenceIds = request.registeredEvidence.map { it.evidenceId },
                        proposedProtectiveAction = action,
                        userExplanation = "Official SBI notice."
                    )
                }
                return AgentModelResponse(
                    status = InferenceStatus.READY,
                    decision = dec,
                    capability = capability,
                    rawOutput = """{"decision_type":"${dec.decisionType}"}""",
                    backendUsed = "remote-http-reference",
                    generatedTokenCount = 20
                )
            }
        }
        val traceBenignUrl = GuardianAgentOrchestrator(
            modelClient = benignContradictionClient,
            config = AgentInvestigationConfig(maxIterations = 5, maxReflectionCorrections = 2, overallDeadlineMs = 15_000L)
        ).investigate(
            SecurityObservation(
                sessionId = "p3-sbi-benign-contradiction",
                inputChannel = CanonicalInputType.MESSAGE,
                rawContent = "Routine SBI notice: view general banking information at https://sbi.co.in",
                authorizationContext = AuthorizationContext(explicitOwnerConsent = true, protectionSettingEnabled = true, inspectSubmittedContentAllowed = true)
            )
        )
        assertEquals(LoopCompletionStatus.COMPLETED, traceBenignUrl.completionStatus)
        assertEquals(Risk.LOW, traceBenignUrl.canonicalAssessment.riskBand)
        assertEquals(3, sbiCalls)

        var dupCalls = 0
        val duplicateLoopClient = object : AgentModelClient {
            override val capability = specializedCap
            override fun currentStatus() = InferenceStatus.READY
            override suspend fun decideNextStep(request: AgentModelRequest): AgentModelResponse {
                dupCalls++
                val decision = if (dupCalls <= 2) {
                    AgentDecision(
                        decisionType = AgentDecisionType.CALL_TOOL,
                        toolCall = ToolCall(
                            callId = "dup-$dupCalls",
                            toolId = "inspect_url",
                            arguments = mapOf("url" to "https://t.co/pay99receipt")
                        )
                    )
                } else {
                    AgentDecision(
                        decisionType = AgentDecisionType.FINAL_ASSESSMENT,
                        threatCategories = listOf("unverified_short_url"),
                        evidenceIds = request.registeredEvidence.map { it.evidenceId },
                        proposedProtectiveAction = "WARN_USER",
                        userExplanation = "Shortened link inspection returned offline lookup only."
                    )
                }
                return AgentModelResponse(
                    status = InferenceStatus.READY,
                    decision = decision,
                    capability = capability,
                    rawOutput = """{"decision_type":"${decision.decisionType}"}""",
                    backendUsed = "remote-http-reference",
                    generatedTokenCount = 16
                )
            }
        }
        val traceDup = GuardianAgentOrchestrator(
            modelClient = duplicateLoopClient,
            config = AgentInvestigationConfig(maxIterations = 6, overallDeadlineMs = 15_000L)
        ).investigate(
            SecurityObservation(
                sessionId = "p3-dup-loop",
                inputChannel = CanonicalInputType.MESSAGE,
                rawContent = "Check https://t.co/pay99receipt before paying.",
                authorizationContext = AuthorizationContext(explicitOwnerConsent = true, protectionSettingEnabled = true, inspectSubmittedContentAllowed = true)
            )
        )
        assertEquals(LoopCompletionStatus.COMPLETED, traceDup.completionStatus)
        assertTrue("Duplicate inspect_url calls should recover within 3 iterations", dupCalls == 3)
        SgiGuardianRuntime.releaseResources()
    }
}
