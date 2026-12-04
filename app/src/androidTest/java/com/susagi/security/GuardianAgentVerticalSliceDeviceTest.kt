package com.susagi.security

import android.content.Context
import android.test.InstrumentationTestCase
import com.susagi.agent.contracts.AgentDecision
import com.susagi.agent.contracts.AgentDecisionType
import com.susagi.agent.contracts.AgentModelClient
import com.susagi.agent.contracts.AgentModelRequest
import com.susagi.agent.contracts.AgentModelResponse
import com.susagi.agent.contracts.InferenceStatus
import com.susagi.agent.contracts.ModelCapability
import com.susagi.agent.contracts.ModelChatTemplate
import com.susagi.agent.contracts.ToolCall
import com.susagi.agent.knowledge.CybersecKnowledgeRetriever
import com.susagi.agent.orchestration.GuardianAgentOrchestrator
import com.susagi.agent.orchestration.LoopCompletionStatus
import com.susagi.agent.orchestration.SecurityObservation
import com.susagi.agent.policy.AuthorizationContext
import com.susagi.agent.policy.BlockExecutionOutcome
import com.susagi.agent.policy.CentralActionAuthorization
import com.susagi.agent.policy.CentralActionType
import com.susagi.agent.policy.DestinationActionState
import com.susagi.agent.policy.NavigationActionExecutor
import com.susagi.agent.tools.SecurityToolRegistry
import com.susagi.history.IncidentHistoryStore
import com.susagi.intelligence.CanonicalInputType
import com.susagi.intelligence.GuardianToolRouter
import com.susagi.intelligence.NavigationPolicy
import com.susagi.safety.Risk
import kotlinx.coroutines.runBlocking
import org.junit.Test

/**
 * Android Level-B instrumentation acceptance tests cleanly separated by verification level (Directive 017 Part 25):
 * - LEVEL 1 (`level1_deterministicToolsAndUnattachedExecutorSafety`): proves deterministic tools & asset KB
 *   work offline AND without a navigation executor state remains BLOCK_AUTHORIZED (never falsely BLOCK_CONFIRMED).
 * - LEVEL 2+6 (`level2_6_modelDrivenVerticalSliceWithControlledExecutor`): proves iterative tool selection
 *   using a test-double AgentModelClient + real Android NavigationPolicy/SafeBrowsing gate across safe & malicious URLs.
 * Note: Level 3/4/5 (live native ExecuTorch LLM tool selection) stays separate until trained/quantized model assets are provisioned.
 */
class GuardianAgentVerticalSliceDeviceTest : InstrumentationTestCase() {

    @Test
    fun level1_deterministicToolsAndUnattachedExecutorSafety() = runBlocking {
        val context: Context = instrumentation.targetContext
        val store = IncidentHistoryStore.getInstance(context)
        store.clearAll()

        val retriever = CybersecKnowledgeRetriever(context)
        val orchestrator = GuardianAgentOrchestrator(
            toolRouter = GuardianToolRouter(store),
            knowledgeRetriever = retriever,
            incidentHistoryStore = store,
            navigationExecutor = null
        )

        val trace = orchestrator.investigate(
            SecurityObservation(
                sessionId = "emu-l1-001",
                inputChannel = CanonicalInputType.MESSAGE,
                source = "emulator_level1",
                language = "hinglish",
                rawContent = "Aapka SBI account band ho jayega, abhi KYC verify karen https://sbi-verify.example.net/update.apk",
                authorizationContext = AuthorizationContext(explicitOwnerConsent = true, protectionSettingEnabled = true)
            )
        )

        assertEquals(InferenceStatus.UNAVAILABLE, trace.inferenceStatus)
        assertTrue(trace.knowledgePassages.isNotEmpty())
        assertEquals(Risk.HIGH, trace.canonicalAssessment.riskBand)
        assertEquals(DestinationActionState.BLOCK_AUTHORIZED, trace.destinationRecords.single().state)
        assertTrue(store.getAllRecords().isNotEmpty())
    }

    @Test
    fun level2_6_modelDrivenVerticalSliceWithControlledExecutor() = runBlocking {
        val context: Context = instrumentation.targetContext
        val store = IncidentHistoryStore.getInstance(context)
        store.clearAll()

        var turn = 0
        val cap = ModelCapability(
            modelId = "TEST_DOUBLE_SGI_PLANNER",
            revision = "level2-double",
            chatTemplate = ModelChatTemplate.QWEN2_CHATML,
            supportsNativeToolCalling = true,
            supportsStructuredJson = true,
            maxContextTokens = 2048,
            runtimeBackend = "ANDROID_TEST_DOUBLE",
            isPretrainedOnly = true
        )
        val scriptedClient = object : AgentModelClient {
            override val capability = cap
            override fun currentStatus() = InferenceStatus.READY
            override suspend fun decideNextStep(request: AgentModelRequest): AgentModelResponse {
                turn++
                return when (turn) {
                    1 -> AgentModelResponse(
                        InferenceStatus.READY,
                        AgentDecision(AgentDecisionType.CALL_TOOL, ToolCall("t1", "inspect_url", mapOf("url" to "https://sbi-verify.example.net/update.apk"))),
                        cap
                    )
                    2 -> AgentModelResponse(
                        InferenceStatus.READY,
                        AgentDecision(AgentDecisionType.CALL_TOOL, ToolCall("t2", "retrieve_security_guidance", mapOf("query" to "fake kyc apk", "language" to "hi"))),
                        cap
                    )
                    else -> AgentModelResponse(
                        InferenceStatus.READY,
                        AgentDecision(
                            decisionType = AgentDecisionType.FINAL_ASSESSMENT,
                            threatCategories = listOf("fake_kyc_update", "malicious_apk_distribution"),
                            evidenceIds = request.registeredEvidence.map { it.evidenceId },
                            userExplanation = "Sideloaded APK phishing link blocked."
                        ),
                        cap
                    )
                }
            }
        }

        val controlledExecutor = object : NavigationActionExecutor {
            override fun executeDestinationAction(
                canonicalDestination: String,
                actionType: CentralActionType,
                authorization: CentralActionAuthorization
            ): BlockExecutionOutcome {
                val nav = NavigationPolicy.evaluateDestination(canonicalDestination)
                return BlockExecutionOutcome(
                    confirmedBlocked = !nav.shouldLaunchDestination,
                    executorMechanism = "AndroidNavigationPolicyGate",
                    details = nav.reason
                )
            }
        }

        val orchestrator = GuardianAgentOrchestrator(
            modelClient = scriptedClient,
            toolRegistry = SecurityToolRegistry(GuardianToolRouter(store), CybersecKnowledgeRetriever(context), store),
            knowledgeRetriever = CybersecKnowledgeRetriever(context),
            incidentHistoryStore = store,
            navigationExecutor = controlledExecutor
        )

        val trace = orchestrator.investigate(
            SecurityObservation(
                sessionId = "emu-l2-6",
                inputChannel = CanonicalInputType.MESSAGE,
                language = "hinglish",
                rawContent = "Valid link https://axisbank.com/offers vs scam https://sbi-verify.example.net/update.apk",
                authorizationContext = AuthorizationContext(explicitOwnerConsent = true, protectionSettingEnabled = true)
            )
        )

        assertEquals(LoopCompletionStatus.COMPLETED, trace.completionStatus)
        assertTrue(trace.toolCallsExecuted.any { it.toolId == "inspect_url" })
        assertTrue(trace.toolCallsExecuted.any { it.toolId == "retrieve_security_guidance" })
        assertEquals(2, trace.destinationRecords.size)
        val safeRec = trace.destinationRecords.first { it.canonicalDestination.contains("axisbank.com") }
        val scamRec = trace.destinationRecords.first { it.canonicalDestination.contains("update.apk") }
        assertEquals(DestinationActionState.ACTION_NOT_EXECUTED, safeRec.state)
        assertEquals(DestinationActionState.BLOCK_CONFIRMED, scamRec.state)
        assertNotNull(trace.cybercrimeReport)
        assertFalse(trace.cybercrimeReport!!.autoSubmitSupported)
    }
}
