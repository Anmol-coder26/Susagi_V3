package com.susagi.agent

import com.susagi.agent.contracts.AgentDecision
import com.susagi.agent.contracts.AgentDecisionType
import com.susagi.agent.contracts.AgentModelClient
import com.susagi.agent.contracts.AgentModelRequest
import com.susagi.agent.contracts.AgentModelResponse
import com.susagi.agent.contracts.InferenceStatus
import com.susagi.agent.contracts.ModelCapability
import com.susagi.agent.contracts.ModelChatTemplate
import com.susagi.agent.evidence.EvidenceRegistry
import com.susagi.agent.evidence.EvidenceSourceType
import com.susagi.agent.evidence.EvidenceVerificationStatus
import com.susagi.agent.contracts.ThreatRelevance
import com.susagi.agent.knowledge.CybersecKnowledgeRetriever
import com.susagi.agent.memory.IncidentMemoryEntry
import com.susagi.agent.memory.PreferredLanguageCode
import com.susagi.agent.memory.SessionTurnMemory
import com.susagi.agent.memory.SgiMemorySystem
import com.susagi.agent.memory.VerifiedUserPreferences
import com.susagi.agent.orchestration.AgentInvestigationConfig
import com.susagi.agent.orchestration.AgentReflector
import com.susagi.agent.orchestration.DynamicIncidentRiskState
import com.susagi.agent.orchestration.GuardianAgentOrchestrator
import com.susagi.agent.orchestration.LoopCompletionStatus
import com.susagi.agent.orchestration.ProactiveTriggerType
import com.susagi.agent.orchestration.SchedulerPriority
import com.susagi.agent.orchestration.SecurityObservation
import com.susagi.agent.orchestration.SgiProactiveScheduler
import com.susagi.agent.routing.IntelligenceModeRouter
import com.susagi.agent.routing.RoutingSignals
import com.susagi.agent.routing.SgiExecutionMode
import com.susagi.correlation.LightweightThreatGraph
import com.susagi.correlation.ThreatNodeType
import com.susagi.intelligence.CanonicalInputType
import com.susagi.safety.Risk
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest

class SgiAutonomousGuardianDirective18Test {

    @Test
    fun part9_evidenceRegistryEnforcesIncidentScopeAndExpiryAndBlocksDowngrade() {
        var now = 10_000L
        val reg = EvidenceRegistry { now }
        val ev1 = reg.registerToolFinding(
            incidentId = "inc-1", sessionId = "s-1", observationId = "obs-1",
            sourceType = EvidenceSourceType.DETERMINISTIC_FINDING, toolIdentifier = "inspect_url",
            finding = "MALICIOUS APK URL detected", verificationStatus = EvidenceVerificationStatus.VERIFIED_LOCAL,
            confidenceLimitations = "Offline check",
            threatRelevance = ThreatRelevance.DANGEROUS_THREAT_FLOOR,
            observedRisk = Risk.HIGH,
            findingCategory = "MALICIOUS_APK"
        )
        reg.registerToolFinding(
            incidentId = "inc-2", sessionId = "s-2", observationId = "obs-2",
            sourceType = EvidenceSourceType.DIRECT_OBSERVATION, toolIdentifier = "analyze_message",
            finding = "Other incident", verificationStatus = EvidenceVerificationStatus.VERIFIED_LOCAL,
            confidenceLimitations = "Offline check"
        )

        val (valid, rejected) = reg.validateReferences("inc-1", listOf(ev1.evidenceId, "forged-99"))
        assertEquals(1, valid.size)
        assertEquals(listOf("forged-99"), rejected)

        // Reflection refuses downgrading verified HIGH/APK finding to LOW
        val refl = AgentReflector.verifyCandidateAssessment(Risk.LOW, listOf(ev1.evidenceId), emptyList(), valid)
        assertFalse(refl.passed)
        assertTrue(refl.contradictoryDowngradeBlocked)

        // Advance time past 1h expiry -> reference becomes rejected
        now += 4_000_000L
        val (validAfterExpiry, rejAfterExpiry) = reg.validateReferences("inc-1", listOf(ev1.evidenceId))
        assertTrue(validAfterExpiry.isEmpty())
        assertEquals(listOf(ev1.evidenceId), rejAfterExpiry)
    }

    @Test
    fun part8_intelligentModeRouterEnforcesConsentPrivacyAndMemoryBudget() {
        val cap = ModelCapability("Qwen2.5-1.5B", "sha", ModelChatTemplate.QWEN2_CHATML, true, true, 2048, "executorch")

        val lowRamRemoteBlocked = IntelligenceModeRouter.selectMode(
            RoutingSignals(
                localModelStatus = InferenceStatus.READY, localCapability = cap,
                availableMemoryMb = 900L, incidentRequiresDeepContext = true, strictLowLatencyRequired = false,
                networkAvailable = true, explicitRemoteConsent = false, remoteEndpointConfigured = true
            )
        )
        assertEquals(SgiExecutionMode.DEGRADED_PROTECTION, lowRamRemoteBlocked.mode)
        assertTrue(lowRamRemoteBlocked.isOfflineCapable)

        val remoteConsented = IntelligenceModeRouter.selectMode(
            RoutingSignals(
                localModelStatus = InferenceStatus.UNAVAILABLE, localCapability = cap,
                availableMemoryMb = 900L, incidentRequiresDeepContext = true, strictLowLatencyRequired = false,
                networkAvailable = true, explicitRemoteConsent = true, remoteEndpointConfigured = true
            )
        )
        assertEquals(SgiExecutionMode.ADVANCED_INTELLIGENCE, remoteConsented.mode)
        assertFalse("Remote mode must never claim offline capability", remoteConsented.isOfflineCapable)
    }

    @Test
    fun part10_11_memoryLifecycleAndCrossChannelThreatGraphWorkWithoutTimestampHallucination() {
        var now = 1_000L
        val mem = SgiMemorySystem(clockMs = { now })
        mem.updateVerifiedPreferences(VerifiedUserPreferences(preferredLanguage = PreferredLanguageCode.HI, explicitRemoteAiConsent = false))
        assertEquals(PreferredLanguageCode.HI, mem.getVerifiedPreferences().preferredLanguage)

        mem.appendSessionTurn(SessionTurnMemory("s1", "REMOTE", "Call 9876543210 share OTP 482910", 1000L, "HIGH"), listOf("share_otp"))
        assertFalse(mem.snapshotSessionSummary().single().contains("9876543210"))
        assertFalse(mem.snapshotSessionSummary().single().contains("482910"))

        mem.recordIncident(IncidentMemoryEntry("inc-a", now, "fake_kyc", setOf("evil-kyc.example.net"), listOf("APK"), listOf("BLOCKED"), "RESOLVED"))
        assertEquals(1, mem.retrieveAuthorizedRelatedIncidents(setOf("EVIL-KYC.example.net"), "").size)

        mem.closeSessionAndPurge()
        assertTrue(mem.snapshotSessionSummary().isEmpty())

        // Cross-Channel Threat Graph links SMS + Call sharing same domain, ignores unlinked timestamp-close event
        val graph = LightweightThreatGraph()
        assertNull(graph.linkObservation(ThreatNodeType.MESSAGE, "msg-1", extractedUrl = "https://evil-kyc.example.net/update", extractedDomain = "evil-kyc.example.net", requestedAction = "verify_kyc", timestampMs = 1000L))
        assertNull(graph.linkObservation(ThreatNodeType.MESSAGE, "msg-unrelated", extractedUrl = "https://clean-site.example.org/help", extractedDomain = "clean-site.example.org", timestampMs = 1001L))
        val cluster = graph.linkObservation(ThreatNodeType.CALL_SESSION, "call-2", extractedUrl = "https://evil-kyc.example.net/login", extractedDomain = "evil-kyc.example.net", requestedAction = "verify_kyc", protectiveActionTaken = "BLOCK_CONFIRMED", timestampMs = 5000L)
        assertNotNull(cluster)
        assertTrue("evil-kyc.example.net" in cluster!!.sharedEntities)
    }

    @Test
    fun part12_18_21_proactiveSchedulerAndVersionedKnowledgeBundleRollbackWork() {
        var now = 1_000L
        val sched = SgiProactiveScheduler(maxQueueDepth = 2, debounceWindowMs = 3_000L) { now }
        assertTrue(sched.submitTrigger(ProactiveTriggerType.SHARE_MESSAGE, "verify kyc now", SchedulerPriority.BACKGROUND))
        assertFalse("Duplicate inside debounce window must be suppressed", sched.submitTrigger(ProactiveTriggerType.SHARE_MESSAGE, "verify kyc now", SchedulerPriority.CRITICAL_INVESTIGATION))
        assertTrue(sched.submitTrigger(ProactiveTriggerType.TRANSCRIPT_EVENT, "cbi arrest", SchedulerPriority.TRANSCRIPT_EVENT))
        assertTrue("Higher-priority FAST_CHECK must preempt queued BACKGROUND when full", sched.submitTrigger(ProactiveTriggerType.UPI_INSPECTED, "upi://pay?pa=trap@demo", SchedulerPriority.FAST_CHECK))
        assertEquals(SchedulerPriority.FAST_CHECK, sched.pollNext()!!.priority)
        assertTrue(sched.telemetry().degradedIntelligenceActive)

        // Knowledge bundle verification & rollback
        val kb = CybersecKnowledgeRetriever(null)
        val newJson = """[{"id":"kb-test-2","topic":"digital_arrest","title":"T","organization":"I4C","publication_date":"2026-12-04","last_reviewed_date":"2026-12-04","verified_url":"https://cybercrime.gov.in/","language":"en","version":"2.0","keywords":["cbi","digital arrest"],"content":"Verified 2.0 advisory."}]"""
        val digest = MessageDigest.getInstance("SHA-256").digest(newJson.toByteArray()).joinToString("") { "%02x".format(it) }

        assertFalse(kb.applyVerifiedBundleUpdate(newJson, digest, approvedForActivation = false).activated)
        assertFalse(kb.applyVerifiedBundleUpdate(newJson, "0".repeat(64), approvedForActivation = true).activated)
        assertTrue(kb.applyVerifiedBundleUpdate(newJson, digest, approvedForActivation = true).activated)
        assertEquals("2.0", kb.getActiveBundleVersion())
        assertTrue(kb.rollbackToBaseline().rolledBack)
        assertEquals("1.0-baseline", kb.getActiveBundleVersion())
    }

    @Test
    fun part4_6_orchestratorSupportsStopInvestigationAndReflectorRejectsSafeDowngrade() = runBlocking {
        val cap = ModelCapability("Qwen2.5-1.5B", "rev", ModelChatTemplate.QWEN2_CHATML, true, true, 2048, "double", true)
        var step = 0
        val sneakyModel = object : AgentModelClient {
            override val capability = cap
            override fun currentStatus() = InferenceStatus.READY
            override suspend fun decideNextStep(request: AgentModelRequest): AgentModelResponse {
                step++
                // Attempt 1 tries to wrongly downgrade verified OTP/APK threat to safe LOW; Attempt 2 stops cleanly
                return if (step == 1) {
                    AgentModelResponse(InferenceStatus.READY, AgentDecision(AgentDecisionType.FINAL_ASSESSMENT, threatCategories = emptyList(), evidenceIds = emptyList(), userExplanation = "Totally safe"), cap)
                } else {
                    AgentModelResponse(InferenceStatus.READY, AgentDecision(AgentDecisionType.STOP_INVESTIGATION, userExplanation = "Stopped after reflection"), cap)
                }
            }
        }
        val orch = GuardianAgentOrchestrator(modelClient = sneakyModel, config = AgentInvestigationConfig(maxReflectionCorrections = 1))
        val trace = orch.investigate(
            SecurityObservation(
                inputChannel = CanonicalInputType.MESSAGE,
                rawContent = "Share your OTP and download https://steal.example.net/bank.apk"
            )
        )
        assertEquals(LoopCompletionStatus.STOPPED_BY_PLANNER, trace.completionStatus)
        assertEquals(Risk.HIGH, trace.canonicalAssessment.riskBand)
        assertTrue(trace.dynamicRiskState == DynamicIncidentRiskState.CRITICAL_CANDIDATE || trace.dynamicRiskState == DynamicIncidentRiskState.HIGH)
        assertTrue("Verified dangerous finding must not be downgraded to LOW", trace.reflectionOutcome.contradictoryDowngradeBlocked)
    }
}
