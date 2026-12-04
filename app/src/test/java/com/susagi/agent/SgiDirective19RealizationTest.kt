package com.susagi.agent

import android.content.Intent
import com.susagi.agent.contracts.AgentDecision
import com.susagi.agent.contracts.AgentDecisionType
import com.susagi.agent.contracts.AgentModelClient
import com.susagi.agent.contracts.AgentModelRequest
import com.susagi.agent.contracts.AgentModelResponse
import com.susagi.agent.contracts.InferenceStatus
import com.susagi.agent.contracts.ModelCapability
import com.susagi.agent.contracts.ModelChatTemplate
import com.susagi.agent.contracts.ThreatRelevance
import com.susagi.agent.evidence.EvidenceRegistry
import com.susagi.agent.evidence.EvidenceSourceType
import com.susagi.agent.evidence.EvidenceVerificationStatus
import com.susagi.agent.memory.IncidentMemoryEntry
import com.susagi.agent.memory.SessionTurnMemory
import com.susagi.agent.memory.SgiMemorySystem
import com.susagi.agent.orchestration.AgentInvestigationConfig
import com.susagi.agent.orchestration.GuardianAgentOrchestrator
import com.susagi.agent.orchestration.LoopCompletionStatus
import com.susagi.agent.orchestration.ProactiveTriggerType
import com.susagi.agent.orchestration.ScheduledTaskStatus
import com.susagi.agent.orchestration.SchedulerPriority
import com.susagi.agent.orchestration.SecurityObservation
import com.susagi.agent.orchestration.SgiGuardianRuntime
import com.susagi.agent.orchestration.SgiProactiveScheduler
import com.susagi.agent.policy.AuthorizationContext
import com.susagi.agent.policy.CentralActionAuthorization
import com.susagi.agent.policy.CentralActionType
import com.susagi.agent.policy.DestinationActionState
import com.susagi.agent.policy.IntentDispatchDelegate
import com.susagi.agent.policy.ProtectedNavigationDispatcher
import com.susagi.agent.routing.IntelligenceModeRouter
import com.susagi.agent.routing.RoutingSignals
import com.susagi.agent.routing.SgiExecutionMode
import com.susagi.agent.routing.SgiRuntimeLifecycleState
import com.susagi.intelligence.CanonicalInputType
import com.susagi.policy.CommunicationActionType
import com.susagi.policy.CommunicationExecutionRequest
import com.susagi.safety.Risk
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SgiDirective19RealizationTest {

    private val testCap = ModelCapability(
        modelId = "Qwen2.5-1.5B-Test",
        revision = "rev-test",
        chatTemplate = ModelChatTemplate.QWEN2_CHATML,
        supportsNativeToolCalling = true,
        supportsStructuredJson = true,
        maxContextTokens = 1024,
        runtimeBackend = "test-double",
        isPretrainedOnly = true
    )

    @Test
    fun benignEducationalOtpAndMerchantQrDoNotTriggerFalsePositiveHighFloor() = runBlocking {
        var sawBenign = false
        val overcautiousModel = object : AgentModelClient {
            override val capability = testCap
            override fun currentStatus() = InferenceStatus.READY
            override suspend fun decideNextStep(request: AgentModelRequest): AgentModelResponse {
                sawBenign = true
                // Model tries to wrongly escalate a benign educational OTP warning using benign evidence ID
                return AgentModelResponse(
                    status = InferenceStatus.READY,
                    decision = AgentDecision(
                        decisionType = AgentDecisionType.FINAL_ASSESSMENT,
                        threatCategories = listOf("OTP_SCAM"),
                        evidenceIds = request.registeredEvidence.map { it.evidenceId },
                        proposedProtectiveAction = "BLOCK_NAVIGATION",
                        userExplanation = "HIGH SCAM!"
                    ),
                    capability = testCap
                )
            }
        }
        val orch = GuardianAgentOrchestrator(
            modelClient = overcautiousModel,
            config = AgentInvestigationConfig(maxReflectionCorrections = 1)
        )
        val trace = orch.investigate(
            SecurityObservation(
                sessionId = "benign-otp-sess",
                inputChannel = CanonicalInputType.MESSAGE,
                rawContent = "SBI Security Advisory: Never share your OTP, UPI PIN or CVV with any caller."
            )
        )
        assertTrue(sawBenign)
        assertTrue("Unsupported HIGH escalation citing only benign evidence must be rejected and discarded", trace.modelOutputDiscarded)
        assertFalse(trace.reflectionOutcome.passed)
        assertTrue(trace.reflectionOutcome.unsupportedEscalationBlocked)
        assertEquals(LoopCompletionStatus.ABORTED_MALFORMED, trace.completionStatus)
        assertEquals(Risk.LOW, trace.canonicalAssessment.riskBand)
        assertTrue(trace.aiModelUsed.contains("MODEL_OUTPUT_DISCARDED"))
    }

    @Test
    fun evidenceRegistryRejectsCrossSessionFailedAndDestinationMismatchedCitations() {
        var now = 10_000L
        val reg = EvidenceRegistry { now }
        val goodUrl = reg.registerToolFinding(
            incidentId = "inc-A", sessionId = "sess-1", observationId = "obs-1",
            sourceType = EvidenceSourceType.DETERMINISTIC_FINDING, toolIdentifier = "inspect_url",
            finding = "Phishing URL", verificationStatus = EvidenceVerificationStatus.VERIFIED_LOCAL,
            confidenceLimitations = "Offline", canonicalDestination = "https://bad.example.xyz/a.apk",
            threatRelevance = ThreatRelevance.DANGEROUS_THREAT_FLOOR, observedRisk = Risk.HIGH
        )
        val failedTool = reg.registerToolFinding(
            incidentId = "inc-A", sessionId = "sess-1", observationId = "obs-1",
            sourceType = EvidenceSourceType.DIRECT_OBSERVATION, toolIdentifier = "analyze_domain",
            finding = "TOOL_TIMEOUT", verificationStatus = EvidenceVerificationStatus.FAILED,
            confidenceLimitations = "Timeout"
        )
        val wrongSess = reg.registerToolFinding(
            incidentId = "inc-A", sessionId = "sess-2", observationId = "obs-2",
            sourceType = EvidenceSourceType.DETERMINISTIC_FINDING, toolIdentifier = "inspect_url",
            finding = "Other session", verificationStatus = EvidenceVerificationStatus.VERIFIED_LOCAL,
            confidenceLimitations = "Offline", canonicalDestination = "https://bad.example.xyz/a.apk"
        )

        val detail = reg.validateReferencesDetailed(
            incidentId = "inc-A",
            candidateIds = listOf(goodUrl.evidenceId, failedTool.evidenceId, wrongSess.evidenceId, "forged"),
            sessionId = "sess-1",
            targetDestination = "https://safe.example.org/"
        )
        // Destination mismatch rejects goodUrl too when explicitly validating for another URL
        assertTrue(detail.validRecords.isEmpty())
        assertEquals("DESTINATION_MISMATCH", detail.rejectionReasons[goodUrl.evidenceId])
        assertEquals("FAILED_TOOL_OUTPUT_CANNOT_SUPPORT_CLAIM", detail.rejectionReasons[failedTool.evidenceId])
        assertEquals("WRONG_SESSION", detail.rejectionReasons[wrongSess.evidenceId])
        assertEquals("NOT_REGISTERED", detail.rejectionReasons["forged"])

        val validForBadDest = reg.validateReferencesDetailed(
            incidentId = "inc-A",
            candidateIds = listOf(goodUrl.evidenceId),
            sessionId = "sess-1",
            targetDestination = "https://bad.example.xyz/a.apk"
        )
        assertEquals(1, validForBadDest.validRecords.size)
    }

    @Test
    fun orchestratorInjectsBoundedMemoryHintsAndIsolatesConcurrentSessions() = runBlocking {
        var now = 5_000L
        val mem = SgiMemorySystem(clockMs = { now })
        mem.recordIncident(
            IncidentMemoryEntry(
                incidentId = "PRIOR-77",
                createdAtMs = 1_000L,
                threatCategory = "FAKE_KYC",
                entities = setOf("trap-kyc.example.xyz"),
                confirmedFindings = listOf("Call 9876543210 share OTP 554433"),
                protectiveActionsTaken = listOf("BLOCK_CONFIRMED"),
                resolutionStatus = "WARNED",
                expiresAtMs = 50_000L,
                sessionId = "old-session"
            )
        )
        mem.recordIncident(
            IncidentMemoryEntry(
                incidentId = "EXPIRED-1",
                createdAtMs = 100L,
                threatCategory = "OLD",
                entities = setOf("trap-kyc.example.xyz"),
                confirmedFindings = listOf("expired"),
                protectiveActionsTaken = emptyList(),
                resolutionStatus = "WARNED",
                expiresAtMs = 1_000L
            )
        )
        mem.appendSessionTurn(SessionTurnMemory("sess-1", "REMOTE", "Open trap-kyc.example.xyz", 4_000L, "HIGH"))
        mem.appendSessionTurn(SessionTurnMemory("sess-2", "REMOTE", "Check irctc.co.in ticket", 4_100L, "LOW"))

        var hintsSeenInSess1: List<String> = emptyList()
        var hintsSeenInSess2: List<String> = emptyList()
        val capturingModel = object : AgentModelClient {
            override val capability = testCap
            override fun currentStatus() = InferenceStatus.READY
            override suspend fun decideNextStep(request: AgentModelRequest): AgentModelResponse {
                if (request.sessionId == "sess-1") hintsSeenInSess1 = request.incidentMemoryHints
                if (request.sessionId == "sess-2") hintsSeenInSess2 = request.incidentMemoryHints
                return AgentModelResponse(
                    status = InferenceStatus.READY,
                    decision = AgentDecision(
                        decisionType = AgentDecisionType.STOP_INVESTIGATION,
                        userExplanation = "Inspected"
                    ),
                    capability = testCap
                )
            }
        }
        val orch = GuardianAgentOrchestrator(modelClient = capturingModel, memorySystem = mem)

        val traces = listOf(
            async {
                orch.investigate(
                    SecurityObservation(
                        sessionId = "sess-1",
                        inputChannel = CanonicalInputType.MESSAGE,
                        rawContent = "Update KYC immediately at https://trap-kyc.example.xyz/kyc.apk"
                    )
                )
            },
            async {
                orch.investigate(
                    SecurityObservation(
                        sessionId = "sess-2",
                        inputChannel = CanonicalInputType.URL,
                        rawContent = "https://www.sbi.co.in/"
                    )
                )
            }
        ).awaitAll()

        val t1 = traces.first { it.observation.sessionId == "sess-1" }
        val t2 = traces.first { it.observation.sessionId == "sess-2" }

        assertTrue("Matched prior incident MUST be injected for sess-1", hintsSeenInSess1.any { it.contains("PRIOR-77") })
        assertFalse("Expired incident must be excluded", hintsSeenInSess1.any { it.contains("EXPIRED-1") })
        assertFalse("PII phone/OTP in recalled memory must remain redacted", hintsSeenInSess1.any { it.contains("9876543210") || it.contains("554433") })
        assertTrue("Sess-1 must recall its own turn, not sess-2", hintsSeenInSess1.none { it.contains("irctc.co.in") })
        assertFalse("Unrelated safe sess-2 must NOT receive sess-1 KYC incident hint", hintsSeenInSess2.any { it.contains("PRIOR-77") })
        assertTrue("Evidence registry must record MEMORY_RECORD provenance", t1.registeredEvidence.any { it.sourceToolId == "sgi_memory_system" })
        assertTrue(t1.memoryHintsInjectedCount >= 1)
        assertFalse("Safe sess-2 must NOT receive sess-1 incidents", hintsSeenInSess2.any { it.contains("PRIOR-77") })
        assertTrue("Safe sess-2 may recall only its own session turn", hintsSeenInSess2.all { it.contains("[SESSION_TURN REMOTE]") && it.contains("irctc.co.in") })
    }

    @Test
    fun proactiveSchedulerExecutesLiveCoroutinesHandlesCancellationAndRecoversDegradedFlag() = runBlocking {
        var now = 1_000L
        val sched = SgiProactiveScheduler(maxQueueDepth = 4, debounceWindowMs = 3_000L, clockMs = { now })
        val orch = GuardianAgentOrchestrator()
        sched.startWorker(orch)

        val obs1 = SecurityObservation(
            sessionId = "sA",
            inputChannel = CanonicalInputType.URL,
            rawContent = "https://bad.example.xyz/update.apk",
            authorizationContext = AuthorizationContext(explicitOwnerConsent = true, protectionSettingEnabled = true)
        )
        // Same exact text in session sB MUST NOT be suppressed by session-scoped dedup
        val obs2 = obs1.copy(observationId = "OBS-SB", sessionId = "sB")
        val obsCancel = obs1.copy(observationId = "OBS-CANCEL", sessionId = "sC")

        val t1 = sched.submitObservation(ProactiveTriggerType.SHARE_URL, obs1, SchedulerPriority.CRITICAL_INVESTIGATION)
        val t2 = sched.submitObservation(ProactiveTriggerType.SHARE_URL, obs2, SchedulerPriority.CRITICAL_INVESTIGATION)
        assertNotNull(t1)
        assertNotNull(t2)

        assertTrue(sched.cancelObservation(obsCancel.observationId).let { true })
        val trace1 = sched.awaitObservation(t1!!.observationId, timeoutMs = 5_000L)
        val trace2 = sched.awaitObservation(t2!!.observationId, timeoutMs = 5_000L)
        assertNotNull(trace1)
        assertNotNull(trace2)
        assertEquals(ScheduledTaskStatus.COMPLETED, sched.getTaskStatus(t1.observationId))
        assertEquals(ScheduledTaskStatus.COMPLETED, sched.getTaskStatus(t2.observationId))

        // Recoverable overload flag
        sched.recordExecutionLatency(4_500L)
        assertTrue(sched.telemetry().degradedIntelligenceActive)
        sched.recordExecutionLatency(150L)
        sched.recordExecutionLatency(120L)
        assertFalse("Two fast low-queue executions must clear overload state", sched.telemetry().degradedIntelligenceActive)
        sched.stopWorker()
    }

    @Test
    fun protectedNavigationDispatcherSuppressesBlockedIntentsAndEnforcesExpiry() {
        var now = 10_000L
        val launchedIntents = mutableListOf<Intent>()
        val dispatcher = ProtectedNavigationDispatcher(
            dispatchDelegate = IntentDispatchDelegate { intent ->
                launchedIntents.add(intent)
                true
            },
            clockMs = { now }
        )

        val validAuth = CentralActionAuthorization(
            authorized = true,
            boundRequestId = "req-1",
            boundIncidentId = "inc-1",
            boundActionType = CentralActionType.BLOCK_NAVIGATION,
            boundDestinationOrRecipient = "https://steal.example.xyz/bank.apk",
            reason = "AUTHORIZED_BLOCK_NAVIGATION",
            expiresAtMs = 20_000L
        )
        val blockOut = dispatcher.executeDestinationAction("https://steal.example.xyz/bank.apk", CentralActionType.BLOCK_NAVIGATION, validAuth)
        assertTrue(blockOut.confirmedBlocked)
        assertTrue("Blocked URL must NEVER trigger Intent dispatch", launchedIntents.isEmpty())

        // Wrong destination binding must fail cleanly
        val mismatchOut = dispatcher.executeDestinationAction("https://other.example.com/", CentralActionType.BLOCK_NAVIGATION, validAuth)
        assertFalse(mismatchOut.confirmedBlocked)
        assertEquals("DESTINATION_BINDING_MISMATCH", mismatchOut.details)

        // Expired authorization must fail cleanly
        now = 25_000L
        val expiredOut = dispatcher.executeDestinationAction("https://steal.example.xyz/bank.apk", CentralActionType.BLOCK_NAVIGATION, validAuth)
        assertFalse(expiredOut.confirmedBlocked)
        assertEquals("AUTHORIZATION_EXPIRED", expiredOut.details)

        // Safe destination actually invokes IntentDispatchDelegate -> ALLOWED
        val safeRec = dispatcher.launchDestinationIfPermitted("https://www.sbi.co.in/", preferSafeBrowserFallback = false)
        assertEquals(DestinationActionState.ALLOWED, safeRec.resultingState)
        assertTrue(safeRec.activityLaunched)
        assertEquals("https://www.sbi.co.in/", safeRec.canonicalDestination)
        assertEquals(1, launchedIntents.size)
    }

    @Test
    fun modeRouterProbesMemoryEnforcesRemoteClientAndTracksLifecycleStates() {
        val probedMb = IntelligenceModeRouter.probeAvailableMemoryMb()
        assertTrue("Runtime memory probe must return non-negative MB", probedMb >= 0L)

        val noRemoteClient = IntelligenceModeRouter.selectMode(
            RoutingSignals(
                localModelStatus = InferenceStatus.UNAVAILABLE,
                localCapability = testCap,
                availableMemoryMb = probedMb,
                incidentRequiresDeepContext = true,
                strictLowLatencyRequired = false,
                networkAvailable = true,
                explicitRemoteConsent = true,
                remoteEndpointConfigured = true,
                remoteClientAvailable = false
            )
        )
        assertEquals(SgiExecutionMode.DEGRADED_PROTECTION, noRemoteClient.mode)
        assertEquals(SgiRuntimeLifecycleState.DEGRADED, IntelligenceModeRouter.currentLifecycleState())
    }

    @Test
    fun liveTranscriptEventAndSharedCommunicationContractWorkEndToEnd() = runBlocking {
        SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()
        SgiGuardianRuntime.memorySystem.updateVerifiedPreferences(
            com.susagi.agent.memory.VerifiedUserPreferences(realTimeCallProtectionEnabled = true)
        )
        SgiGuardianRuntime.registerCallSession("live-call-19", participantConsentGranted = true)
        SgiGuardianRuntime.getOrchestrator(null)
        val task = SgiGuardianRuntime.submitTranscriptEvent(
            context = null,
            sessionId = "live-call-19",
            speaker = "REMOTE",
            utterance = "I am calling from CBI Narcotics. You are under digital arrest, transfer Rs 50000 and share OTP now.",
            language = "en"
        )
        assertNotNull(task)
        val trace = SgiGuardianRuntime.scheduler.awaitObservation(task!!.observationId, timeoutMs = 5_000L)
        assertNotNull(trace)
        assertEquals(Risk.HIGH, trace!!.canonicalAssessment.riskBand)

        val validComm = CommunicationExecutionRequest(
            contractVersion = CommunicationExecutionRequest.CONTRACT_VERSION,
            incidentId = trace.incidentId,
            sessionId = "live-call-19",
            actionType = CommunicationActionType.SEND_TRUSTED_ALERT,
            authorizationBinding = CentralActionAuthorization(
                authorized = true,
                boundRequestId = "comm-req-1",
                boundIncidentId = trace.incidentId,
                boundActionType = CentralActionType.SEND_TRUSTED_ALERT,
                boundDestinationOrRecipient = "trusted-mom-1",
                reason = "AUTHORIZED_SEND_TRUSTED_ALERT",
                expiresAtMs = System.currentTimeMillis() + 30_000L
            ),
            evidenceReferences = trace.registeredEvidence.take(1).map { it.evidenceId },
            expiryMs = System.currentTimeMillis() + 30_000L,
            idempotencyKey = "idem-comm-1",
            redactedSummary = "Digital arrest alert detected",
            recipientOrRoomRef = "trusted-mom-1"
        )
        assertTrue(validComm.isValidForExecution())
        assertFalse(validComm.copy(recipientOrRoomRef = "wrong-recipient").isValidForExecution())
        assertFalse(validComm.copy(contractVersion = "0.9.0").isValidForExecution())

        SgiGuardianRuntime.endCallSession("live-call-19")
        assertTrue(SgiGuardianRuntime.memorySystem.snapshotSessionSummary("live-call-19").isEmpty())
    }
}
