package com.susagi.security

import android.content.Context
import android.test.InstrumentationTestCase
import com.susagi.agent.knowledge.CybersecKnowledgeRetriever
import com.susagi.agent.orchestration.GuardianAgentOrchestrator
import com.susagi.agent.orchestration.ProposedActionType
import com.susagi.agent.orchestration.SecurityObservation
import com.susagi.agent.orchestration.VerifiedExecutionStatus
import com.susagi.history.IncidentHistoryStore
import com.susagi.intelligence.CanonicalInputType
import com.susagi.intelligence.GuardianToolRouter
import com.susagi.intelligence.NavigationOutcome
import com.susagi.intelligence.SecurityToolName
import com.susagi.safety.Risk
import kotlinx.coroutines.runBlocking
import org.junit.Test

/**
 * Android on-device Level-B acceptance test for SGI Agentic Vertical Slice (Directive 016 Part 25).
 * Runs inside hosted x86_64 API 34 emulator (`package com.susagi.security`):
 * verifies asset KB loading (`assets/security/sgi_knowledge_v1.json`), tool invocations,
 * controlled navigation blocking, Hinglish grounded warning, and SharedPreferences incident storage.
 */
class GuardianAgentVerticalSliceDeviceTest : InstrumentationTestCase() {

    @Test
    fun testAgenticPhishingVerticalSlice_onAndroidRuntime() = runBlocking {
        val context: Context = instrumentation.targetContext
        val store = IncidentHistoryStore.getInstance(context)
        store.clearAll()

        val retriever = CybersecKnowledgeRetriever(context)
        val orchestrator = GuardianAgentOrchestrator(
            toolRouter = GuardianToolRouter(store),
            knowledgeRetriever = retriever,
            incidentHistoryStore = store
        )

        val trace = orchestrator.investigate(
            SecurityObservation(
                sessionId = "emu-sgi-001",
                inputChannel = CanonicalInputType.MESSAGE,
                source = "emulator_vertical_slice",
                language = "hinglish",
                rawContent = "Aapka SBI account band ho jayega, abhi KYC verify karen https://sbi-verify.example.net/update.apk"
            )
        )

        assertTrue("Agent must invoke ANALYZE_MESSAGE", trace.toolCalls.any { it.toolName == SecurityToolName.ANALYZE_MESSAGE && it.succeeded })
        assertTrue("Agent must invoke INSPECT_URL", trace.toolCalls.any { it.toolName == SecurityToolName.INSPECT_URL && it.succeeded })
        assertTrue("Knowledge base asset must load from APK assets", trace.knowledgePassages.isNotEmpty())
        assertEquals(Risk.HIGH, trace.canonicalAssessment.riskBand)
        assertEquals(ProposedActionType.PROPOSE_NAVIGATION_BLOCK, trace.proposal.actionType)
        assertTrue(trace.authorization.authorized)
        assertEquals(VerifiedExecutionStatus.BLOCKED_NAVIGATION_VERIFIED, trace.executionResult.status)
        assertEquals(NavigationOutcome.BLOCKED, trace.executionResult.navigationOutcome)
        assertNotNull("Reviewable cybercrime report must be attached", trace.executionResult.cybercrimeReport)
        assertTrue("Hinglish verified suffix expected", trace.finalExplanation.contains("Verified Action:"))
        assertTrue("Incident must persist in IncidentHistoryStore", store.getAllRecords().isNotEmpty())
    }
}
