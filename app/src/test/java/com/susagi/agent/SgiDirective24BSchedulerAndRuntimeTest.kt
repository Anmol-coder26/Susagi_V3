package com.susagi.agent

import com.susagi.agent.contracts.AgentDecision
import com.susagi.agent.contracts.AgentDecisionType
import com.susagi.agent.contracts.AgentModelClient
import com.susagi.agent.contracts.AgentModelRequest
import com.susagi.agent.contracts.AgentModelResponse
import com.susagi.agent.contracts.InferenceStatus
import com.susagi.agent.contracts.ModelCapability
import com.susagi.agent.contracts.ModelChatTemplate
import com.susagi.agent.contracts.ModelOriginClassification
import com.susagi.agent.contracts.RegisteredEvidence
import com.susagi.agent.contracts.ThreatRelevance
import com.susagi.agent.contracts.ToolCall
import com.susagi.agent.contracts.ToolResult
import com.susagi.agent.contracts.ToolResultStatus
import com.susagi.agent.orchestration.CapabilityTierLabel
import com.susagi.agent.orchestration.GuardianAgentOrchestrator
import com.susagi.agent.orchestration.LoopCompletionStatus
import com.susagi.agent.orchestration.ProactiveTriggerType
import com.susagi.agent.orchestration.ScheduledObservationTask
import com.susagi.agent.orchestration.ScheduledTaskStatus
import com.susagi.agent.orchestration.SchedulerPriority
import com.susagi.agent.orchestration.SecurityObservation
import com.susagi.agent.orchestration.SgiGuardianRuntime
import com.susagi.agent.orchestration.SgiProactiveScheduler
import com.susagi.agent.policy.AuthorizationContext
import com.susagi.agent.policy.CentralActionAuthorization
import com.susagi.agent.policy.CentralActionType
import com.susagi.agent.tools.SecurityToolRegistry
import com.susagi.edgeai.ManifestActivationStatus
import com.susagi.edgeai.ModelHandoverVerifier
import com.susagi.intelligence.CanonicalInputType
import com.susagi.policy.CommunicationActionType
import com.susagi.policy.CommunicationExecutionRequest
import com.susagi.policy.RtcMediaExecutionStatus
import com.susagi.rtc.RtcProtectiveActionExecutor
import com.susagi.rtc.RtcSdkMediaBackend
import com.susagi.safety.Risk
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Directive 024-B Workstreams 1, 3, and 4 Verification Suite:
 * - Stress-tests SgiProactiveScheduler + SgiGuardianRuntime completion ordering under concurrent execution.
 * - Verifies task expiry, observation/session cancellation, and worker timeout recovery.
 * - Verifies model + tool intelligence elevates risk assessments (`modelInfluencedOutcome = true`) without weakening deterministic floors.
 * - Exercises Harsh's JointCommunicationExecutorBridge (`attachJointCommunicationExecutors`) and handover manifest v1.1 provenance.
 */
class SgiDirective24BSchedulerAndRuntimeTest {

    @Test
    fun `concurrent scheduler stress test enforces completion ordering before awaitObservation unblocks`() = runBlocking {
        try {
            repeat(3) { wave ->
                SgiGuardianRuntime.releaseResources()
                delay(15)
                SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()
                SgiGuardianRuntime.getOrchestrator(null)

                val tasks = withContext(Dispatchers.Default) {
                    (1..16).map { idx ->
                        async {
                            val submitted = SgiGuardianRuntime.submitInputObservation(
                                context = null,
                                triggerType = ProactiveTriggerType.SHARE_MESSAGE,
                                inputChannel = CanonicalInputType.MESSAGE,
                                rawContent = "Wave $wave item $idx check https://sbi-verify-$wave-$idx.example.net/kyc",
                                source = "stress_$wave",
                                sessionId = "stress-sess-$wave-$idx",
                                authorizationContext = AuthorizationContext(
                                    explicitOwnerConsent = true,
                                    protectionSettingEnabled = true,
                                    inspectSubmittedContentAllowed = true
                                )
                            )
                            assertNotNull("Task $idx must enqueue", submitted)
                            val trace = SgiGuardianRuntime.scheduler.awaitObservation(submitted!!.observationId, timeoutMs = 60_000L)
                            assertNotNull(
                                "Task $idx trace must complete (status=${SgiGuardianRuntime.scheduler.getTaskStatus(submitted.observationId)}, tel=${SgiGuardianRuntime.scheduler.telemetry()})",
                                trace
                            )
                            // Immediately upon awaitObservation returning, runtimeStatus & recentTraces must already reflect completion!
                            assertTrue(
                                "Completion ordering violated on wave=$wave idx=$idx: totalInvestigations was 0",
                                SgiGuardianRuntime.runtimeStatus.value.totalInvestigations >= 1
                            )
                            assertTrue(
                                "recentTraces must not be empty when awaitObservation unblocks",
                                SgiGuardianRuntime.recentTraces.value.isNotEmpty()
                            )
                            trace!!
                        }
                    }.awaitAll()
                }
                assertEquals(16, tasks.size)
                assertEquals(16, SgiGuardianRuntime.runtimeStatus.value.totalInvestigations)
            }
        } finally {
            SgiGuardianRuntime.releaseResources()
        }
    }

    @Test
    fun `scheduler enforces task expiry, cancellation, and timeout recovery cleanly`() = runBlocking {
        var fakeNowMs = 10_000L
        val sched = SgiProactiveScheduler(
            maxQueueDepth = 8,
            debounceWindowMs = 10L,
            defaultTaskTtlMs = 500L,
            clockMs = { fakeNowMs }
        )

        // 1. Enqueue task, advance clock past TTL before worker starts -> must expire cleanly
        val obsExp = SecurityObservation(
            sessionId = "s-exp",
            inputChannel = CanonicalInputType.MESSAGE,
            rawContent = "Expired check",
            authorizationContext = AuthorizationContext(inspectSubmittedContentAllowed = true)
        )
        val expTask: ScheduledObservationTask? = sched.submitObservation(
            triggerType = ProactiveTriggerType.SHARE_MESSAGE,
            observation = obsExp,
            priority = SchedulerPriority.BACKGROUND,
            ttlMs = 200L
        )
        assertNotNull(expTask)

        val obsCancel = SecurityObservation(
            sessionId = "s-cancel",
            inputChannel = CanonicalInputType.MESSAGE,
            rawContent = "Cancelled check",
            authorizationContext = AuthorizationContext(inspectSubmittedContentAllowed = true)
        )
        val cancelTask = sched.submitObservation(ProactiveTriggerType.SHARE_MESSAGE, obsCancel, ttlMs = 10_000L)
        assertNotNull(cancelTask)
        assertTrue(sched.cancelObservation(cancelTask!!.observationId))
        assertEquals(ScheduledTaskStatus.CANCELLED, sched.getTaskStatus(cancelTask.observationId))

        // Advance time so expTask is expired when worker polls
        fakeNowMs = 11_000L

        var shouldHangFirst = true
        val slowModel = object : AgentModelClient {
            override val capability = ModelCapability(
                modelId = "SlowTestModel",
                revision = "1",
                chatTemplate = ModelChatTemplate.QWEN2_CHATML,
                supportsNativeToolCalling = true,
                supportsStructuredJson = true,
                maxContextTokens = 2048,
                runtimeBackend = "test"
            )
            override fun currentStatus() = InferenceStatus.READY
            override suspend fun decideNextStep(request: AgentModelRequest): AgentModelResponse {
                if (shouldHangFirst && request.sessionId == "s-timeout") {
                    delay(2_000L)
                }
                return AgentModelResponse(
                    status = InferenceStatus.READY,
                    decision = AgentDecision(
                        decisionType = AgentDecisionType.FINAL_ASSESSMENT,
                        evidenceIds = request.registeredEvidence.map { it.evidenceId },
                        userExplanation = "Recovered cleanly"
                    ),
                    capability = capability,
                    rawOutput = """{"decision_type":"FINAL_ASSESSMENT"}"""
                )
            }
        }
        val orch = GuardianAgentOrchestrator(modelClient = slowModel)
        sched.startWorker(orch, this)
        try {
            assertNull(sched.awaitObservation(expTask!!.observationId, timeoutMs = 1_000L))
            assertEquals(ScheduledTaskStatus.EXPIRED, sched.getTaskStatus(expTask.observationId))

            // 2. Submit a task with a short 150ms TTL that hangs -> times out -> subsequent task recovers & succeeds!
            val timeoutObs = SecurityObservation(
                sessionId = "s-timeout",
                inputChannel = CanonicalInputType.MESSAGE,
                rawContent = "Will exceed short task TTL",
                authorizationContext = AuthorizationContext(inspectSubmittedContentAllowed = true)
            )
            val timeoutTask = sched.submitObservation(ProactiveTriggerType.SHARE_MESSAGE, timeoutObs, ttlMs = 150L)
            assertNotNull(timeoutTask)
            assertNull(sched.awaitObservation(timeoutTask!!.observationId, timeoutMs = 2_000L))
            assertEquals(ScheduledTaskStatus.EXPIRED, sched.getTaskStatus(timeoutTask.observationId))

            shouldHangFirst = false
            val recoveryObs = SecurityObservation(
                sessionId = "s-recovered",
                inputChannel = CanonicalInputType.MESSAGE,
                rawContent = "Good morning team meeting at 10 AM",
                authorizationContext = AuthorizationContext(inspectSubmittedContentAllowed = true)
            )
            val recoveryTask = sched.submitObservation(ProactiveTriggerType.SHARE_MESSAGE, recoveryObs, ttlMs = 5_000L)
            assertNotNull(recoveryTask)
            val recoveredTrace = sched.awaitObservation(recoveryTask!!.observationId, timeoutMs = 5_000L)
            assertNotNull("Scheduler worker must recover after prior task timeout", recoveredTrace)
            assertEquals(LoopCompletionStatus.COMPLETED, recoveredTrace!!.completionStatus)
        } finally {
            sched.stopWorker()
        }
    }

    @Test
    fun `verified model and tool intelligence elevates neutral URL risk and exercises Harsh JointCommunicationExecutorBridge`() = runBlocking {
        try {
            SgiGuardianRuntime.releaseResources()
            SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()

            var localMuted = false
            var remoteSubscribed = true
            val rtcExec = RtcProtectiveActionExecutor(
                backend = object : RtcSdkMediaBackend {
                    override fun currentLocalMuted() = localMuted
                    override fun currentRemoteSubscribed() = remoteSubscribed
                    override fun currentSpeakerphone() = true
                    override fun muteLocalAudio(muted: Boolean): Int { localMuted = muted; return 0 }
                    override fun muteAllRemoteAudio(muted: Boolean): Int { remoteSubscribed = !muted; return 0 }
                    override fun setSpeakerphone(enabled: Boolean): Int = 0
                    override fun leaveChannel(): Int = 0
                }
            ).apply { startSession("joint-call-1") }

            SgiGuardianRuntime.registerCallSession("joint-call-1", participantConsentGranted = true)
            SgiGuardianRuntime.attachJointCommunicationExecutors(rtcExecutor = rtcExec)
            assertTrue(SgiGuardianRuntime.runtimeStatus.value.communicationExecutorsAttached)

            val pauseOutcome = SgiGuardianRuntime.getCommunicationGateway().executeAuthorizedAction(
                CommunicationExecutionRequest(
                    incidentId = "INC-JOINT-1",
                    sessionId = "joint-call-1",
                    actionType = CommunicationActionType.PAUSE_CALL,
                    authorizationBinding = CentralActionAuthorization(
                        authorized = true,
                        boundRequestId = "req-joint-1",
                        boundIncidentId = "INC-JOINT-1",
                        boundActionType = CentralActionType.PAUSE_CALL,
                        boundDestinationOrRecipient = "joint-call-1",
                        reason = "AUTHORIZED_PAUSE_CALL",
                        expiresAtMs = System.currentTimeMillis() + 60_000L
                    ),
                    evidenceReferences = listOf("ev-joint-1"),
                    expiryMs = System.currentTimeMillis() + 60_000L,
                    idempotencyKey = "idem-joint-pause-1",
                    redactedSummary = "Verified coercion during call",
                    recipientOrRoomRef = "joint-call-1"
                )
            )
            assertEquals(RtcMediaExecutionStatus.CONFIRMED_PAUSED, pauseOutcome.rtcMediaStatus)
            assertTrue(localMuted && !remoteSubscribed)

            // Verify intelligence output elevates neutral URL assessment when tool+model detect phishing
            val cap = ModelCapability(
                modelId = "Qwen/Qwen2.5-1.5B-Instruct",
                revision = "989aa7980e4cf806f80c7fef2b1adb7bc71aa306",
                chatTemplate = ModelChatTemplate.QWEN2_CHATML,
                supportsNativeToolCalling = true,
                supportsStructuredJson = true,
                maxContextTokens = 4096,
                runtimeBackend = "remote-http-reference",
                isPretrainedOnly = true,
                originClassification = ModelOriginClassification.REMOTE_REFERENCE
            )
            val modelClient = object : AgentModelClient {
                override val capability = cap
                override fun currentStatus() = InferenceStatus.READY
                override suspend fun decideNextStep(request: AgentModelRequest): AgentModelResponse {
                    val hasUrlRes = request.previousToolResults.any { it.toolId == "inspect_url" }
                    val dec = if (!hasUrlRes) {
                        AgentDecision(
                            decisionType = AgentDecisionType.CALL_TOOL,
                            toolCall = ToolCall("c1", "inspect_url", mapOf("url" to "https://portal-doc-view.example.org/statement"))
                        )
                    } else {
                        AgentDecision(
                            decisionType = AgentDecisionType.FINAL_ASSESSMENT,
                            threatCategories = listOf("credential_phishing"),
                            evidenceIds = request.registeredEvidence.map { it.evidenceId },
                            uncertainties = listOf("offline_fixture"),
                            proposedProtectiveAction = "BLOCK_NAVIGATION",
                            userExplanation = "Tool evidence confirmed credential harvesting clone."
                        )
                    }
                    return AgentModelResponse(InferenceStatus.READY, dec, cap, rawOutput = """{"decision_type":"${dec.decisionType.name}"}""")
                }
            }
            val dangerReg = SecurityToolRegistry(
                customToolResultOverride = { call, evStart ->
                    if (call.toolId == "inspect_url") {
                        val u = call.arguments["url"].orEmpty()
                        ToolResult(
                            callId = call.callId,
                            toolId = "inspect_url",
                            succeeded = true,
                            status = ToolResultStatus.SUSPICIOUS_INDICATOR,
                            observedRiskBand = Risk.HIGH,
                            facts = mapOf("canonicalDestination" to u, "brandMismatch" to "true"),
                            registeredEvidence = listOf(
                                RegisteredEvidence(
                                    evidenceId = "ev-${evStart + 1}-inspect_url",
                                    sourceToolId = "inspect_url",
                                    status = ToolResultStatus.SUSPICIOUS_INDICATOR,
                                    description = "Confirmed phishing clone",
                                    canonicalDestination = u,
                                    threatRelevance = ThreatRelevance.DANGEROUS_THREAT_FLOOR,
                                    observedRisk = Risk.HIGH,
                                    findingCategory = "CREDENTIAL_PHISHING",
                                    isCorroborated = true
                                )
                            )
                        )
                    } else null
                }
            )
            val trace = GuardianAgentOrchestrator(modelClient = modelClient, toolRegistry = dangerReg).investigate(
                SecurityObservation(
                    sessionId = "s-elevate",
                    inputChannel = CanonicalInputType.MESSAGE,
                    rawContent = "Portal notice: review statement at https://portal-doc-view.example.org/statement",
                    authorizationContext = AuthorizationContext(
                        explicitOwnerConsent = true,
                        protectionSettingEnabled = true,
                        inspectSubmittedContentAllowed = true,
                        researchModeExperimental = true
                    )
                )
            )
            assertEquals(Risk.HIGH, trace.canonicalAssessment.riskBand)
            assertTrue(trace.modelInfluencedOutcome)
            assertEquals("RESEARCH_MODE_SENSITIVE_AUTO_ACTIONS_DISABLED", trace.destinationRecords.first().authorization.reason)

            // Verify hosted reference inference is NEVER classified as GENUINE_NATIVE_INFERENCE
            SgiGuardianRuntime.replaceModelClient(modelClient)
            SgiGuardianRuntime.recordDirectInvestigationTrace(trace)
            assertEquals(CapabilityTierLabel.GENUINE_REMOTE_RESEARCH_INFERENCE, SgiGuardianRuntime.runtimeStatus.value.capabilityTierLabel)
            assertFalse(SgiGuardianRuntime.runtimeStatus.value.capabilityTierLabel == CapabilityTierLabel.GENUINE_NATIVE_INFERENCE)
        } finally {
            SgiGuardianRuntime.releaseResources()
        }
    }

    @Test
    fun `native handover manifest v1_1 validates rollback baseline checksum and differentiates research candidates`() {
        val file = File("../ai/reports/sgi_model_handover_manifest_v1.json").takeIf { it.exists() }
            ?: File("ai/reports/sgi_model_handover_manifest_v1.json")
        assertTrue(file.exists())
        val root = JSONObject(file.readText(Charsets.UTF_8))

        val rollback = root.getJSONObject("verified_rollback_baseline")
        assertEquals("software-mansion/Llama-3.2-ExecuTorch", rollback.getString("model_identifier"))
        assertEquals("cd9b0bcc5a1d71072a818b9237dba45fc84fdf7b244fb455f63806bfc7111ad2", rollback.getString("sha256"))
        assertEquals(1082483584L, rollback.getLong("artifact_size_bytes"))
        assertEquals("arm64-v8a", rollback.getString("target_abi"))

        val pending = root.getJSONObject("pending_cloud_target_contract")
        val pendingParsed = ModelHandoverVerifier.parseManifestJson(pending.toString()).getOrThrow()
        val pendingReport = ModelHandoverVerifier.verifyCandidate(pendingParsed, null)
        assertEquals(ManifestActivationStatus.BLOCKED_EXPORT_INCOMPLETE, pendingReport.status)
    }
}
