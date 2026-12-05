package com.susagi.agent

import com.susagi.agent.contracts.AgentDecisionType
import com.susagi.agent.contracts.AgentModelRequest
import com.susagi.agent.contracts.AgentPromptConstructor
import com.susagi.agent.contracts.AgentResponseParser
import com.susagi.agent.contracts.ModelCapability
import com.susagi.agent.contracts.ModelChatTemplate
import com.susagi.agent.contracts.ModelHandoverManifest
import com.susagi.agent.contracts.ThreatRelevance
import com.susagi.agent.contracts.ToolCall
import com.susagi.agent.evidence.EvidenceRegistry
import com.susagi.agent.evidence.EvidenceSourceType
import com.susagi.agent.evidence.EvidenceVerificationStatus
import com.susagi.agent.orchestration.AgentReflector
import com.susagi.agent.orchestration.GuardianAgentOrchestrator
import com.susagi.agent.orchestration.ProactiveTriggerType
import com.susagi.agent.orchestration.ScheduledTaskStatus
import com.susagi.agent.orchestration.SchedulerPriority
import com.susagi.agent.orchestration.SecurityObservation
import com.susagi.agent.orchestration.SgiGuardianRuntime
import com.susagi.agent.orchestration.SgiProactiveScheduler
import com.susagi.agent.policy.CentralActionAuthorization
import com.susagi.agent.policy.CentralActionType
import com.susagi.agent.tools.SecurityToolRegistry
import com.susagi.edgeai.ManifestActivationStatus
import com.susagi.edgeai.ModelHandoverVerifier
import com.susagi.edgeai.ModelManifest
import com.susagi.intelligence.CanonicalInputType
import com.susagi.intelligence.PromptInjectionGuard
import com.susagi.intelligence.RtcInterventionAckStatus
import com.susagi.intelligence.RtcInterventionBridge
import com.susagi.intelligence.RtcInterventionConfirmation
import com.susagi.policy.AlertDeliveryLifecycleState
import com.susagi.policy.AlertPolicyConfig
import com.susagi.policy.CommunicationActionType
import com.susagi.policy.CommunicationExecutionRequest
import com.susagi.policy.ConsentedTrustedRecipient
import com.susagi.policy.HarshRtcInterventionBridgeAdapter
import com.susagi.policy.HarshSmsTransportBridgeAdapter
import com.susagi.policy.OutboundCallExecutionStatus
import com.susagi.policy.RtcAndAlertGatewayAdapter
import com.susagi.policy.RtcMediaExecutionStatus
import com.susagi.policy.TrustedContactAlertCoordinator
import com.susagi.safety.Risk
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.MessageDigest

class SgiDirective20IntegrationTest {

    private fun locateRepoFile(relativePath: String): File {
        val candidates = listOf(File(relativePath), File("..", relativePath))
        return candidates.first { it.exists() }
    }

    @Test
    fun sharedConformanceSuiteMatchesPythonContractAcrossAll15Fixtures() {
        val raw = locateRepoFile("ai/contracts/agent_conformance_fixtures_v1.json").readText()
        val json = JSONObject(raw)
        val allowedTools = json.getJSONArray("allowed_tools").let { arr ->
            (0 until arr.length()).map { arr.getString(it) }.toSet()
        }
        val registry = SecurityToolRegistry()
        val fixtures = json.getJSONArray("fixtures")

        var checked = 0
        for (i in 0 until fixtures.length()) {
            val fx = fixtures.getJSONObject(i)
            val id = fx.getString("id")
            when (fx.getString("kind")) {
                "parser" -> {
                    val evSet = fx.optJSONArray("allowed_evidence_ids")?.let { arr ->
                        (0 until arr.length()).map { arr.getString(it) }.toSet()
                    }
                    val res = AgentResponseParser.parseDecision(
                        rawText = fx.getString("raw_output"),
                        allowedTools = allowedTools,
                        allowedEvidenceIds = evSet
                    )
                    assertEquals("Fixture $id validity mismatch", fx.getBoolean("expected_valid"), res.isSuccess)
                    if (fx.getBoolean("expected_valid")) {
                        assertEquals("Fixture $id type mismatch", fx.getString("expected_decision_type"), res.getOrThrow().decisionType.name)
                    } else {
                        assertTrue(
                            "Fixture $id error='${res.exceptionOrNull()?.message}' did not match ${fx.getString("expected_error_prefix")}",
                            res.exceptionOrNull()?.message.orEmpty().startsWith(fx.getString("expected_error_prefix"))
                        )
                    }
                    checked++
                }
                "tool_validation" -> {
                    val argsObj = fx.getJSONObject("arguments")
                    val argsMap = mutableMapOf<String, String>()
                    argsObj.keys().forEach { k -> argsMap[k] = argsObj.getString(k) }
                    val out = registry.validateCall(ToolCall("fx-$id", fx.getString("tool_id"), argsMap))
                    assertEquals("Fixture $id tool validity mismatch", fx.getBoolean("expected_valid"), out.valid)
                    assertTrue(out.error.orEmpty().startsWith(fx.getString("expected_error_prefix")))
                    checked++
                }
                "reflector" -> {
                    val claimedRisk = Risk.valueOf(fx.getString("claimed_risk"))
                    val claimedIds = fx.getJSONArray("claimed_evidence_ids").let { arr -> (0 until arr.length()).map { arr.getString(it) } }
                    val regArr = fx.getJSONArray("registered_relevance")
                    var now = 1000L
                    val reg = EvidenceRegistry { now }
                    val records = (0 until regArr.length()).map { idx ->
                        reg.registerToolFinding(
                            incidentId = "fx-inc", sessionId = "fx-s", observationId = "fx-o",
                            sourceType = EvidenceSourceType.DETERMINISTIC_FINDING, toolIdentifier = "inspect_url",
                            finding = "Fx finding", verificationStatus = EvidenceVerificationStatus.VERIFIED_LOCAL,
                            confidenceLimitations = "Offline",
                            threatRelevance = ThreatRelevance.valueOf(regArr.getString(idx)),
                            observedRisk = Risk.HIGH
                        )
                    }
                    val refl = AgentReflector.verifyCandidateAssessment(claimedRisk, claimedIds, emptyList(), records)
                    assertEquals("Fixture $id reflector mismatch", fx.getBoolean("expected_reflector_pass"), refl.passed)
                    checked++
                }
                "evidence_expiry" -> {
                    var clock = 1_000L
                    val reg = EvidenceRegistry { clock }
                    val rec = reg.registerToolFinding(
                        incidentId = "exp-inc", sessionId = "exp-s", observationId = "exp-o",
                        sourceType = EvidenceSourceType.DETERMINISTIC_FINDING, toolIdentifier = "inspect_url",
                        finding = "Expirable", verificationStatus = EvidenceVerificationStatus.VERIFIED_LOCAL,
                        confidenceLimitations = "Offline", ttlMs = fx.getLong("ttl_ms")
                    )
                    clock += fx.getLong("elapsed_ms")
                    val detail = reg.validateReferencesDetailed("exp-inc", listOf(rec.evidenceId))
                    assertEquals(fx.getBoolean("expected_rejected"), rec.evidenceId in detail.rejectedIds)
                    checked++
                }
                "prompt_injection" -> {
                    val inj = PromptInjectionGuard.inspectUntrustedInput(fx.getString("raw_text"))
                    assertEquals(fx.getBoolean("expected_detected"), inj.detectedInjectionAttempt)
                    checked++
                }
                "scheduler_cancel" -> {
                    val sched = SgiProactiveScheduler()
                    val task = sched.submitObservation(
                        triggerType = ProactiveTriggerType.SHARE_MESSAGE,
                        observation = SecurityObservation(
                            sessionId = fx.getString("session_id"),
                            inputChannel = CanonicalInputType.MESSAGE,
                            rawContent = "Check KYC link"
                        ),
                        priority = SchedulerPriority.BACKGROUND
                    )
                    assertNotNull(task)
                    sched.cancelSession(fx.getString("session_id"))
                    assertEquals(ScheduledTaskStatus.CANCELLED, sched.getTaskStatus(task!!.observationId))
                    checked++
                }
            }
        }
        assertEquals(15, checked)
    }

    @Test
    fun promptConstructorAppliesTemplatesIsolatesUntrustedDataAndPreservesToolSchemasUnderBudget() {
        val reg = SecurityToolRegistry()
        val cap = ModelCapability(
            modelId = "Qwen2.5-1.5B-Test",
            revision = "r1",
            chatTemplate = ModelChatTemplate.QWEN2_CHATML,
            supportsNativeToolCalling = true,
            supportsStructuredJson = true,
            maxContextTokens = 900,
            runtimeBackend = "test"
        )
        val longTurns = (1..25).map { idx -> "Turn $idx speaker utterance repeating long context padding ".repeat(2) }
        val req = AgentModelRequest(
            sessionId = "s-prompt",
            iteration = 2,
            remainingStepBudget = 3,
            remainingToolCallBudget = 6,
            inputChannel = CanonicalInputType.MESSAGE,
            sanitizedObservation = "Download https://evil.example.xyz/app.apk",
            conversationContext = longTurns,
            availableTools = reg.definitions.values.toList(),
            registeredEvidence = emptyList(),
            previousToolResults = emptyList(),
            incidentMemoryHints = (1..10).map { "Hint #$it phishing pattern" }
        )
        val built = AgentPromptConstructor.buildStructuredAgentPrompt(req, cap)
        assertTrue(built.formattedPrompt.contains("<|im_start|>system"))
        assertTrue(built.formattedPrompt.contains("<untrusted_input>"))
        assertTrue(built.formattedPrompt.contains("inspect_url"))
        assertTrue(built.formattedPrompt.contains("retrieve_transcript_evidence"))
        assertTrue("Tight context must trim chat turns before truncating tool schemas", built.trimmedHistoryTurns > 0)
        assertTrue(built.estimatedTokens <= cap.maxContextTokens)
    }

    @Test
    fun handoverManifestVerifierBlocksPendingWrongAbiAndCorruptChecksumThenApprovesValidArtifact() {
        val manifestJson = locateRepoFile("ai/contracts/sgi_model_handover_manifest_v1.json").readText()
        val parsed = ModelHandoverVerifier.parseManifestJson(manifestJson)
        assertTrue(parsed.isSuccess)
        val pendingReport = ModelHandoverVerifier.verifyCandidate(parsed.getOrThrow(), null)
        assertEquals(ManifestActivationStatus.BLOCKED_PENDING_TRAINING_EXPORT, pendingReport.status)
        assertEquals(ModelManifest.LLAMA_3_2_1B_SPINQUANT.profileId, pendingReport.rollbackModelId)

        val tempModel = File.createTempFile("sgi_test_model", ".pte")
        try {
            val bytes = "SUSAGI_EXECU_TEST_MODEL_BYTES".toByteArray()
            tempModel.writeBytes(bytes)
            val sha = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

            val readyManifest = ModelHandoverManifest(
                modelIdentifier = "qwen25-1.5b-sgi-test",
                baseModelRevision = "989aa7980e4c",
                adapterRevision = "sgi-v2-adapter-001",
                datasetFingerprint = "sgi-v2-sha",
                tokenizer = "tokenizer.json",
                chatTemplate = ModelChatTemplate.QWEN2_CHATML,
                toolCallFormat = "<tool_call>",
                quantization = "INT4",
                targetRuntime = ModelHandoverVerifier.SUPPORTED_RUNTIME,
                targetAbi = "arm64-v8a",
                contextLimit = 2048,
                expectedMemoryMb = 1800,
                artifactSizeBytes = bytes.size.toLong(),
                sha256 = sha,
                license = "apache-2.0",
                approvedProvisioningUrl = "internal://verified"
            )

            // Wrong ABI blocked automatically
            val wrongAbi = ModelHandoverVerifier.verifyCandidate(readyManifest, tempModel, supportedDeviceAbis = listOf("x86_64"))
            assertEquals(ManifestActivationStatus.BLOCKED_ABI_OR_RUNTIME_INCOMPATIBLE, wrongAbi.status)

            // Corrupted SHA-256 blocked automatically
            val badSha = ModelHandoverVerifier.verifyCandidate(readyManifest.copy(sha256 = "0".repeat(64)), tempModel, listOf("arm64-v8a"))
            assertEquals(ManifestActivationStatus.BLOCKED_CHECKSUM_MISMATCH, badSha.status)

            // Rejected / export-incomplete candidates MUST fail activation even when SHA-256 and byte length match
            val rejectedManifest = readyManifest.copy(deploymentStatus = "REJECTED_QUANTIZATION_REGRESSION")
            val rejectedRes = ModelHandoverVerifier.verifyCandidate(rejectedManifest, tempModel, listOf("arm64-v8a"))
            assertEquals(ManifestActivationStatus.BLOCKED_REJECTED_BY_EVAL, rejectedRes.status)

            val incompletePt2 = readyManifest.copy(
                approvedProvisioningUrl = "artifacts/exported/exported_program_8da4w.pt2",
                deploymentStatus = "EXPORT_INCOMPLETE"
            )
            val incompleteRes = ModelHandoverVerifier.verifyCandidate(incompletePt2, tempModel, listOf("arm64-v8a"))
            assertEquals(ManifestActivationStatus.BLOCKED_EXPORT_INCOMPLETE, incompleteRes.status)

            // Report handover manifest with null recommended_primary_candidate MUST NOT activate
            val reportManifest = locateRepoFile("ai/reports/sgi_model_handover_manifest_v1.json").readText()
            val reportParsed = ModelHandoverVerifier.parseManifestJson(reportManifest).getOrThrow()
            assertEquals(ManifestActivationStatus.BLOCKED_REJECTED_BY_EVAL, ModelHandoverVerifier.verifyCandidate(reportParsed, tempModel, listOf("arm64-v8a")).status)

            // Valid binary + checksum + ABI approved cleanly
            val valid = ModelHandoverVerifier.verifyCandidate(readyManifest, tempModel, listOf("arm64-v8a"))
            assertEquals(ManifestActivationStatus.VERIFIED_FOR_ACTIVATION, valid.status)
            assertEquals(sha, valid.verifiedSha256)
        } finally {
            tempModel.delete()
        }
    }

    @Test
    fun rtcAndAlertGatewayAdapterEnforcesAuthorizationExpiryAndMapsMediaOutcomes() = runBlocking {
        val fakeRtcBridge = object : RtcInterventionBridge {
            override fun requestPause(incidentId: String, sessionId: String) =
                RtcInterventionConfirmation(incidentId, sessionId, RtcInterventionAckStatus.CONFIRMED_MEDIA_PAUSED, localMicStopped = true, remoteAudioMuted = true)
            override fun requestResume(incidentId: String, sessionId: String) =
                RtcInterventionConfirmation(incidentId, sessionId, RtcInterventionAckStatus.CONFIRMED_MEDIA_RESUMED)
            override fun requestTerminate(incidentId: String, sessionId: String) =
                RtcInterventionConfirmation(incidentId, sessionId, RtcInterventionAckStatus.CONFIRMED_CALL_TERMINATED, rtcSessionEnded = true)
            override fun cancelPendingIntervention(incidentId: String, sessionId: String) =
                RtcInterventionConfirmation(incidentId, sessionId, RtcInterventionAckStatus.CANCELLED)
        }

        val now = 10_000L
        val gateway = RtcAndAlertGatewayAdapter(rtcBridge = fakeRtcBridge, clockMs = { now })
        val req = CommunicationExecutionRequest(
            contractVersion = CommunicationExecutionRequest.CONTRACT_VERSION,
            incidentId = "INC-RTC-1",
            sessionId = "CALL-99",
            actionType = CommunicationActionType.PAUSE_CALL,
            authorizationBinding = CentralActionAuthorization(
                authorized = true,
                boundRequestId = "req-rtc-1",
                boundIncidentId = "INC-RTC-1",
                boundActionType = CentralActionType.PAUSE_CALL,
                boundDestinationOrRecipient = "CALL-99",
                reason = "AUTHORIZED_PAUSE_CALL",
                expiresAtMs = 30_000L
            ),
            evidenceReferences = listOf("ev-1-call"),
            expiryMs = 30_000L,
            idempotencyKey = "idem-rtc-1",
            redactedSummary = "Digital arrest call coercion pause requested.",
            recipientOrRoomRef = "CALL-99"
        )
        val okOutcome = gateway.executeAuthorizedAction(req)
        assertEquals(RtcMediaExecutionStatus.CONFIRMED_PAUSED, okOutcome.rtcMediaStatus)
        assertTrue(okOutcome.executorAttached)

        // Replay with identical idempotencyKey must be rejected cleanly
        val replayOutcome = gateway.executeAuthorizedAction(req)
        assertTrue(replayOutcome.replayedRejected)
        assertEquals(RtcMediaExecutionStatus.FAILED, replayOutcome.rtcMediaStatus)

        // Expired request must be rejected cleanly
        val expiredOutcome = gateway.executeAuthorizedAction(req.copy(expiryMs = 5_000L, idempotencyKey = "idem-rtc-exp"))
        assertEquals(RtcMediaExecutionStatus.EXPIRED, expiredOutcome.rtcMediaStatus)

        // Missing outbound call executor explicitly reports PROVIDER_UNCONFIGURED
        val callReq = CommunicationExecutionRequest(
            contractVersion = CommunicationExecutionRequest.CONTRACT_VERSION,
            incidentId = "INC-RTC-1",
            sessionId = "CALL-99",
            actionType = CommunicationActionType.PLACE_TRUSTED_CONTACT_CALL,
            authorizationBinding = CentralActionAuthorization(
                authorized = true,
                boundRequestId = "req-call-1",
                boundIncidentId = "INC-RTC-1",
                boundActionType = CentralActionType.PLACE_TRUSTED_CONTACT_CALL,
                boundDestinationOrRecipient = "trusted-1",
                reason = "AUTHORIZED_CALL",
                expiresAtMs = 30_000L
            ),
            evidenceReferences = listOf("ev-1-call"),
            expiryMs = 30_000L,
            idempotencyKey = "idem-call-1",
            redactedSummary = "Alert",
            recipientOrRoomRef = "trusted-1"
        )
        val callOutcome = gateway.executeAuthorizedAction(callReq)
        assertEquals(OutboundCallExecutionStatus.PROVIDER_UNCONFIGURED, callOutcome.outboundCallStatus)
        assertFalse(callOutcome.executorAttached)

        // Repeated runtime investigations + releaseResources cleanup
        SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()
        SgiGuardianRuntime.getOrchestrator(null)
        assertTrue(SgiGuardianRuntime.runtimeStatus.value.initialized)
        val scheduled = SgiGuardianRuntime.submitInputObservation(
            context = null,
            triggerType = ProactiveTriggerType.SHARE_MESSAGE,
            inputChannel = CanonicalInputType.MESSAGE,
            rawContent = "Install https://sbi-alert.xyz/update.apk now",
            source = "d20_test",
            sessionId = "d20-rt-1"
        )
        assertNotNull(scheduled)
        val trace = SgiGuardianRuntime.scheduler.awaitObservation(scheduled!!.observationId, timeoutMs = 5_000L)
        assertNotNull(trace)
        assertTrue(SgiGuardianRuntime.runtimeStatus.value.totalInvestigations >= 1)
        SgiGuardianRuntime.releaseResources()
        assertFalse(SgiGuardianRuntime.runtimeStatus.value.initialized)
        assertTrue(SgiGuardianRuntime.recentTraces.value.isEmpty())
    }

    @Test
    fun jointBridgeConnectsAnmolGatewayAdapterToHarshRtcAndSmsAndOutboundCallExecutors() = runBlocking {
        var manualMute = true
        var remoteMuted = false
        val fakeBackend = object : com.susagi.rtc.RtcSdkMediaBackend {
            override fun currentLocalMuted(): Boolean = manualMute
            override fun currentRemoteSubscribed(): Boolean = !remoteMuted
            override fun currentSpeakerphone(): Boolean = false
            override fun muteLocalAudio(muted: Boolean): Int { manualMute = muted; return 0 }
            override fun muteAllRemoteAudio(muted: Boolean): Int { remoteMuted = muted; return 0 }
            override fun setSpeakerphone(enabled: Boolean): Int = 0
            override fun leaveChannel(): Int = 0
        }
        val rtcExecutor = com.susagi.rtc.RtcProtectiveActionExecutor(fakeBackend)
        rtcExecutor.startSession("sess-joint-1")
        val smsBridge = HarshSmsTransportBridgeAdapter(
            smsTransport = object : com.guardian.app.protect.advanced.TrustedContactSmsTransport {
                override suspend fun dispatch(
                    request: com.guardian.app.protect.advanced.SmsDispatchRequest,
                    bearerToken: String?
                ) = com.guardian.app.protect.advanced.SmsDispatchResult(
                    status = com.guardian.app.protect.advanced.DeliveryStatus.PROVIDER_ACCEPTED,
                    idempotencyKey = request.idempotencyKey,
                    provider = "twilio",
                    providerMessageId = "SM-JOINT-1"
                )
            }
        )
        val alertCoord = TrustedContactAlertCoordinator(
            config = AlertPolicyConfig(ownerOptInEnabled = true),
            transport = smsBridge
        )
        val gateway = RtcAndAlertGatewayAdapter(
            rtcBridge = HarshRtcInterventionBridgeAdapter(rtcExecutor),
            alertCoordinator = alertCoord,
            recipientLookup = { ConsentedTrustedRecipient("+919876543210", "Priya", verifiedConsent = true) },
            evidenceVerifier = { _, _, ids -> "ev-1" in ids }
        )
        val now = System.currentTimeMillis()
        val pauseReq = CommunicationExecutionRequest(
            incidentId = "inc-j1",
            sessionId = "sess-joint-1",
            actionType = CommunicationActionType.PAUSE_CALL,
            authorizationBinding = CentralActionAuthorization(
                authorized = true,
                boundRequestId = "auth-j1",
                boundIncidentId = "inc-j1",
                boundActionType = CentralActionType.PAUSE_CALL,
                boundDestinationOrRecipient = "sess-joint-1",
                reason = "GRANTED",
                expiresAtMs = now + 60_000L
            ),
            evidenceReferences = listOf("ev-1"),
            expiryMs = now + 60_000L,
            idempotencyKey = "idemp-j-pause",
            redactedSummary = "Digital arrest scam detected",
            recipientOrRoomRef = "sess-joint-1"
        )
        val paused = gateway.executeAuthorizedAction(pauseReq)
        assertEquals(RtcMediaExecutionStatus.CONFIRMED_PAUSED, paused.rtcMediaStatus)
        assertTrue(remoteMuted)

        val resumeReq = pauseReq.copy(
            actionType = CommunicationActionType.RESUME_CALL,
            idempotencyKey = "idemp-j-resume",
            authorizationBinding = pauseReq.authorizationBinding.copy(boundActionType = CentralActionType.RESUME_CALL)
        )
        val resumed = gateway.executeAuthorizedAction(resumeReq)
        assertEquals(RtcMediaExecutionStatus.CONFIRMED_RESUMED, resumed.rtcMediaStatus)
        assertTrue("Manual pre-pause mic mute must remain muted on resume", manualMute)

        val smsReq = pauseReq.copy(
            actionType = CommunicationActionType.SEND_TRUSTED_ALERT,
            idempotencyKey = "idemp-j-sms",
            recipientOrRoomRef = "+919876543210",
            authorizationBinding = pauseReq.authorizationBinding.copy(
                boundActionType = CentralActionType.SEND_TRUSTED_ALERT,
                boundDestinationOrRecipient = "+919876543210"
            )
        )
        val smsRes = gateway.executeAuthorizedAction(smsReq)
        assertEquals(AlertDeliveryLifecycleState.PROVIDER_ACCEPTED, smsRes.smsDeliveryState)
        assertEquals("SM-JOINT-1", smsRes.providerReferenceId)
    }
}
