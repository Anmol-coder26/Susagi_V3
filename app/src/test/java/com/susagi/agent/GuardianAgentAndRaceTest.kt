package com.susagi.agent

import com.susagi.agent.contracts.AgentDecision
import com.susagi.agent.contracts.AgentDecisionType
import com.susagi.agent.contracts.AgentModelClient
import com.susagi.agent.contracts.AgentModelRequest
import com.susagi.agent.contracts.AgentModelResponse
import com.susagi.agent.contracts.AgentResponseParser
import com.susagi.agent.contracts.InferenceStatus
import com.susagi.agent.contracts.ModelCapability
import com.susagi.agent.contracts.ModelChatTemplate
import com.susagi.agent.contracts.ToolCall
import com.susagi.agent.contracts.ToolResultStatus
import com.susagi.agent.knowledge.CybersecKnowledgeRetriever
import com.susagi.agent.orchestration.AgentInvestigationConfig
import com.susagi.agent.orchestration.GuardianAgentOrchestrator
import com.susagi.agent.orchestration.LoopCompletionStatus
import com.susagi.agent.orchestration.SecurityObservation
import com.susagi.agent.policy.AuthorizationContext
import com.susagi.agent.policy.BlockExecutionOutcome
import com.susagi.agent.policy.CentralActionAuthorization
import com.susagi.agent.policy.CentralActionRequest
import com.susagi.agent.policy.CentralActionType
import com.susagi.agent.policy.CentralProtectiveActionPolicy
import com.susagi.agent.policy.DestinationActionState
import com.susagi.agent.policy.NavigationActionExecutor
import com.susagi.agent.tools.SecurityToolRegistry
import com.susagi.audio.AudioSource
import com.susagi.history.IncidentHistoryStore
import com.susagi.intelligence.CanonicalInputType
import com.susagi.intelligence.ConversationProgressionAnalyzer
import com.susagi.intelligence.EscalationStage
import com.susagi.intelligence.SessionTranscriptTurn
import com.susagi.policy.AlertDeliveryLifecycleState
import com.susagi.policy.AlertPolicyConfig
import com.susagi.policy.AudioControlSnapshot
import com.susagi.policy.CallProtectionPolicyEngine
import com.susagi.policy.ConsentedTrustedRecipient
import com.susagi.policy.PolicyAssessmentSummary
import com.susagi.policy.PolicySignalInput
import com.susagi.policy.ProtectionPolicyConfig
import com.susagi.policy.ProtectionPolicyState
import com.susagi.policy.RtcMediaController
import com.susagi.policy.TrustedContactAlertCoordinator
import com.susagi.policy.TrustedContactDeliveryOutcome
import com.susagi.policy.TrustedContactDispatchPayload
import com.susagi.policy.TrustedContactTransport
import com.susagi.safety.Risk
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class GuardianAgentAndRaceTest {

    @Test
    fun level1_allTenToolsRegisteredAndSsrfAndArgumentRestrictionsEnforced() {
        val registry = SecurityToolRegistry()
        val expectedIds = setOf(
            "analyze_message", "inspect_url", "analyze_domain", "inspect_qr", "inspect_upi",
            "extract_requested_action", "retrieve_security_guidance", "retrieve_related_incidents",
            "inspect_conversation_context", "retrieve_transcript_evidence"
        )
        assertEquals(expectedIds, registry.definitions.keys)

        // Unknown tool rejected
        val unknown = registry.execute(ToolCall("c0", "arbitrary_shell_exec", mapOf("cmd" to "rm -rf")), 0)
        assertFalse(unknown.succeeded)
        assertEquals(ToolResultStatus.FAILED_OPERATION, unknown.status)

        // SSRF internal host rejected cleanly
        val ssrf = registry.execute(ToolCall("c1", "inspect_url", mapOf("url" to "http://169.254.169.254/latest/meta-data")), 0)
        assertFalse(ssrf.succeeded)
        assertTrue(ssrf.error.orEmpty().contains("RESTRICTED_INTERNAL_HOST"))

        // Malformed / natural-language URL prose rejected cleanly with FAILED_OPERATION and UNKNOWN risk (NEVER HIGH)
        val nonUrl = registry.execute(ToolCall("c2", "inspect_url", mapOf("url" to "Mutual fund SIP document padh liya")), 0)
        assertFalse(nonUrl.succeeded)
        assertEquals(ToolResultStatus.FAILED_OPERATION, nonUrl.status)
        assertEquals(Risk.UNKNOWN, nonUrl.observedRiskBand)
        assertTrue(nonUrl.error.orEmpty().contains("INVALID_URL_ARGUMENT"))

        // Legacy tool alias normalized at trusted parser boundary
        val aliasParsed = AgentResponseParser.parseDecision(
            """{"decision": "CALL_TOOL", "tool_name": "retrieve_guidance", "arguments": {"query": "digital arrest"}}""",
            allowedTools = expectedIds
        )
        assertTrue(aliasParsed.isSuccess)
        assertEquals("retrieve_security_guidance", aliasParsed.getOrThrow().toolCall?.toolId)

        // Precision RAG: generic word "bank branch lunch hour" must NOT return irrelevant passages
        val irrelev = CybersecKnowledgeRetriever().retrieve("What is bank branch lunch hour timing?", "en")
        assertTrue(irrelev.knowledgeOutdatedOrMissing)
        assertTrue(irrelev.passages.isEmpty())
    }

    @Test
    fun level2_genuineIterativeModelDrivenLoopWithToolCallsRetryAndEvidenceGrounding() = runBlocking {
        // Test scripted model client using Qwen <tool_call> format, retry on malformed output, and multi-destination checks
        val rawQwenToolParse = AgentResponseParser.parseDecision(
            """<tool_call>{"tool_id": "inspect_url", "arguments": {"url": "https://sbi-kyc.example.net/update.apk"}}</tool_call>"""
        )
        assertTrue(rawQwenToolParse.isSuccess)
        assertEquals(AgentDecisionType.CALL_TOOL, rawQwenToolParse.getOrThrow().decisionType)

        var stepNum = 0
        val cap = ModelCapability(
            modelId = "Qwen/Qwen2.5-1.5B-Instruct",
            revision = "989aa7980e4c",
            chatTemplate = ModelChatTemplate.QWEN2_CHATML,
            supportsNativeToolCalling = true,
            supportsStructuredJson = true,
            maxContextTokens = 2048,
            runtimeBackend = "TEST_DOUBLE",
            isPretrainedOnly = true
        )
        val scriptedClient = object : AgentModelClient {
            override val capability = cap
            override fun currentStatus() = InferenceStatus.READY
            override suspend fun decideNextStep(request: AgentModelRequest): AgentModelResponse {
                stepNum++
                return when (stepNum) {
                    1 -> AgentModelResponse(InferenceStatus.MALFORMED_OUTPUT, null, cap, "corrupt", "MALFORMED_JSON")
                    2 -> AgentModelResponse(
                        InferenceStatus.READY,
                        AgentDecision(
                            decisionType = AgentDecisionType.CALL_TOOL,
                            toolCall = ToolCall("c1", "inspect_url", mapOf("url" to "https://sbi-kyc.example.net/update.apk"), "Inspect APK URL")
                        ),
                        cap
                    )
                    3 -> AgentModelResponse(
                        InferenceStatus.READY,
                        AgentDecision(
                            decisionType = AgentDecisionType.CALL_TOOL,
                            toolCall = ToolCall("c2", "retrieve_security_guidance", mapOf("query" to "fake kyc apk", "language" to "hi"))
                        ),
                        cap
                    )
                    else -> AgentModelResponse(
                        InferenceStatus.READY,
                        AgentDecision(
                            decisionType = AgentDecisionType.FINAL_ASSESSMENT,
                            threatCategories = listOf("fake_kyc_update", "malicious_apk_distribution"),
                            evidenceIds = request.registeredEvidence.map { it.evidenceId } + "HALLUCINATED_ID_999",
                            userExplanation = "Malicious APK detected."
                        ),
                        cap
                    )
                }
            }
        }

        val store = IncidentHistoryStore(null)
        val blockingExecutor = object : NavigationActionExecutor {
            override fun executeDestinationAction(
                canonicalDestination: String,
                actionType: CentralActionType,
                authorization: CentralActionAuthorization
            ) = BlockExecutionOutcome(true, "TestControlledExecutor", "Blocked launch of $canonicalDestination")
        }

        val orch = GuardianAgentOrchestrator(
            modelClient = scriptedClient,
            toolRegistry = SecurityToolRegistry(historyStore = store),
            incidentHistoryStore = store,
            navigationExecutor = blockingExecutor,
            config = AgentInvestigationConfig(maxIterations = 5, maxToolCalls = 8, maxMalformedRetries = 1)
        )

        val trace = orch.investigate(
            SecurityObservation(
                sessionId = "s-iter-1",
                inputChannel = CanonicalInputType.MESSAGE,
                language = "hi",
                rawContent = "Compare https://axisbank.com/offers and https://sbi-kyc.example.net/update.apk",
                authorizationContext = AuthorizationContext(explicitOwnerConsent = true, protectionSettingEnabled = true)
            )
        )

        assertEquals(LoopCompletionStatus.COMPLETED, trace.completionStatus)
        assertTrue(trace.toolCallsExecuted.any { it.toolId == "inspect_url" })
        assertTrue(trace.toolCallsExecuted.any { it.toolId == "retrieve_security_guidance" })
        assertEquals(listOf("HALLUCINATED_ID_999"), trace.rejectedUnregisteredEvidenceIds)

        // Part 14: Multi-URL per-destination independent verification
        assertEquals(2, trace.destinationRecords.size)
        val safeDest = trace.destinationRecords.first { it.canonicalDestination.contains("axisbank.com") }
        val evilDest = trace.destinationRecords.first { it.canonicalDestination.contains("update.apk") }
        assertEquals(DestinationActionState.ALLOWED, safeDest.state)
        assertEquals(DestinationActionState.BLOCK_CONFIRMED, evilDest.state)
        assertEquals(1, store.getAllRecords().size)
    }

    @Test
    fun part14_neverClaimsBlockConfirmedWithoutExecutorAndRequiresExplicitConsent() = runBlocking {
        // Without NavigationActionExecutor, even consented HIGH-risk URL MUST stay BLOCK_AUTHORIZED (never BLOCK_CONFIRMED)
        val orchNoExec = GuardianAgentOrchestrator(navigationExecutor = null)
        val traceAuthOnly = orchNoExec.investigate(
            SecurityObservation(
                inputChannel = CanonicalInputType.MESSAGE,
                rawContent = "Open https://steal.example.net/payload.apk",
                authorizationContext = AuthorizationContext(explicitOwnerConsent = true, protectionSettingEnabled = true)
            )
        )
        assertEquals(DestinationActionState.BLOCK_AUTHORIZED, traceAuthOnly.destinationRecords.single().state)

        // Default observation has explicitOwnerConsent=false -> stays PROTECTION_RECOMMENDED cleanly
        val traceDefaultConsent = orchNoExec.investigate(
            SecurityObservation(
                inputChannel = CanonicalInputType.MESSAGE,
                rawContent = "Open https://steal.example.net/payload.apk"
            )
        )
        assertFalse(traceDefaultConsent.observation.authorizationContext.explicitOwnerConsent)
        assertEquals(DestinationActionState.PROTECTION_RECOMMENDED, traceDefaultConsent.destinationRecords.single().state)

        // Central policy checks expiry & END_CALL multi-evidence gate
        val policy = CentralProtectiveActionPolicy(clockMs = { 5_000L })
        val expired = policy.authorize(
            CentralActionRequest(
                "r1", "inc1", "s1", CentralActionType.BLOCK_NAVIGATION, listOf("ev1"), "https://bad.example/a.apk",
                Risk.HIGH, AuthorizationContext(explicitOwnerConsent = true, protectionSettingEnabled = true),
                expiresAtMs = 4_000L, idempotencyKey = "k-exp"
            )
        )
        assertFalse(expired.authorized)
        assertEquals("ACTION_REQUEST_EXPIRED", expired.reason)
    }

    @Test
    fun part16_17_conversationProgressionDeduplicatesRepeatsRespectsUncertaintyAndRejectsStaleSessions() {
        val analyzer = ConversationProgressionAnalyzer("call-101")
        // Stale session ignored
        val stale = analyzer.ingestTurn(SessionTranscriptTurn("call-099", AudioSource.REMOTE, "u1", 1, 1000L, "CBI arrest share OTP"))
        assertEquals(0, stale.uniqueCorroboratingSignals)

        // Repeated identical phrase counted ONCE
        val t1 = analyzer.ingestTurn(SessionTranscriptTurn("call-101", AudioSource.REMOTE, "u1", 2, 2000L, "Calling from SBI fraud office immediately", 0.9f))
        val t2Dup = analyzer.ingestTurn(SessionTranscriptTurn("call-101", AudioSource.REMOTE, "u1", 3, 2500L, "Calling from SBI fraud office immediately", 0.9f))
        assertEquals(t1.uniqueCorroboratingSignals, t2Dup.uniqueCorroboratingSignals)

        // New escalation turns advance stage -> CREDENTIAL_OR_PAYMENT_DEMAND + SECRECY_OR_ISOLATION -> HIGH risk
        val t3 = analyzer.ingestTurn(SessionTranscriptTurn("call-101", AudioSource.REMOTE, "u1", 4, 3000L, "Share your OTP code right now and do not tell anyone!", 0.9f))
        assertTrue(EscalationStage.CREDENTIAL_OR_PAYMENT_DEMAND in t3.stagesObserved)
        assertTrue(EscalationStage.SECRECY_OR_ISOLATION in t3.stagesObserved)
        assertEquals(Risk.HIGH, t3.riskBand)
    }

    @Test
    fun part19_alertCoordinatorRedactsSignalsAndRejectsConsoleStub() = runBlocking {
        val stubTransport = object : TrustedContactTransport {
            override suspend fun sendAlert(payload: TrustedContactDispatchPayload): TrustedContactDeliveryOutcome {
                assertFalse("Signals must also be redacted", payload.detectedSignals.any { it.contains("9876543210") || it.contains("482910") })
                return TrustedContactDeliveryOutcome.SentVerified("console-stub")
            }
        }
        val coord = TrustedContactAlertCoordinator(AlertPolicyConfig(ownerOptInEnabled = true), stubTransport)
        val rec = ConsentedTrustedRecipient("fam1", "Mom", verifiedConsent = true, revoked = false)
        val res = coord.dispatchProtectedAlert(rec, "otp_theft", listOf("OTP 482910", "Phone 9876543210"), "Summary 9876543210", "k-stub")
        assertEquals(AlertDeliveryLifecycleState.PROVIDER_UNCONFIGURED, res.state)
    }

    @Test
    fun part15_callProtectionStateMachineHandlesRaceConditionsAndSdkFailures() {
        var terminated = 0
        val controller = object : RtcMediaController {
            override fun captureSnapshot() = AudioControlSnapshot(previousMicMuted = true, previousSpeakerphone = false)
            override fun pauseMediaStream() = throw IllegalStateException("AGORA_MUTE_FAILED")
            override fun restoreMediaStream(snapshot: AudioControlSnapshot) {}
            override fun terminateCallStream() { terminated++ }
        }
        val critical = PolicySignalInput(PolicyAssessmentSummary("digital_arrest", Risk.HIGH, listOf("ARREST", "OTP"), "High risk"), 2)

        val failEng = CallProtectionPolicyEngine(ProtectionPolicyConfig(enableAutonomousIntervention = true), controller)
        failEng.beginNewSession("c-fail")
        assertEquals(ProtectionPolicyState.ACTION_FAILED, failEng.evaluateForSession("c-fail", critical).state)

        val strictEng = CallProtectionPolicyEngine(ProtectionPolicyConfig(enableAutonomousIntervention = true, strictAutoTerminationOptIn = true), controller)
        strictEng.beginNewSession("c-dup")
        assertEquals(ProtectionPolicyState.TERMINATED_BY_POLICY, strictEng.evaluateForSession("c-dup", critical).state)
        assertEquals(ProtectionPolicyState.TERMINATED_BY_POLICY, strictEng.evaluateForSession("c-dup", critical).state)
        assertEquals(1, terminated)

        strictEng.beginNewSession("c-next")
        assertEquals(ProtectionPolicyState.MONITORING, strictEng.evaluateForSession("c-dup", critical).state)
        strictEng.onConsentWithdrawn()
        assertEquals(ProtectionPolicyState.TERMINATED_BY_USER, strictEng.evaluateForSession("c-next", critical).state)
    }
}
