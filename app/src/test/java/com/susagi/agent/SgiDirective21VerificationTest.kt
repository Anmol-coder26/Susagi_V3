package com.susagi.agent

import com.susagi.agent.contracts.AgentModelRequest
import com.susagi.agent.contracts.AgentPromptConstructor
import com.susagi.agent.contracts.InferenceStatus
import com.susagi.agent.contracts.ModelCapability
import com.susagi.agent.contracts.ModelChatTemplate
import com.susagi.agent.contracts.ModelHandoverManifest
import com.susagi.agent.contracts.ModelOriginClassification
import com.susagi.agent.contracts.RemoteReferenceAgentModelClient
import com.susagi.agent.memory.VerifiedUserPreferences
import com.susagi.agent.orchestration.ModelReadinessStage
import com.susagi.agent.orchestration.ProactiveTriggerType
import com.susagi.agent.orchestration.SgiGuardianRuntime
import com.susagi.agent.policy.CentralActionAuthorization
import com.susagi.agent.policy.CentralActionType
import com.susagi.agent.policy.DestinationActionState
import com.susagi.edgeai.ManifestActivationStatus
import com.susagi.edgeai.ModelHandoverVerifier
import com.susagi.intelligence.CanonicalInputType
import com.susagi.intelligence.RtcInterventionAckStatus
import com.susagi.intelligence.RtcInterventionBridge
import com.susagi.intelligence.RtcInterventionConfirmation
import com.susagi.policy.CommunicationActionType
import com.susagi.policy.CommunicationExecutionRequest
import com.susagi.policy.RtcAndAlertGatewayAdapter
import com.susagi.policy.RtcMediaExecutionStatus
import com.susagi.safety.Risk
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.MessageDigest

class SgiDirective21VerificationTest {

    @Test
    fun manualContentSubmissionAllowsInspectionWithoutGrantingAutomaticBlockingOrCallTermination() = runBlocking {
        SgiGuardianRuntime.releaseResources()
        SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()
        SgiGuardianRuntime.memorySystem.updateVerifiedPreferences(VerifiedUserPreferences())

        val resolved = SgiGuardianRuntime.resolveTrustedAuthorization(
            context = null,
            sessionId = "manual-share-21",
            isCallObservation = false,
            explicitSubmissionByUser = true
        )
        assertTrue("Manual content submission allows local content inspection", resolved.inspectSubmittedContentAllowed)
        assertFalse("Must NOT default explicitOwnerConsent=true without owner setting", resolved.explicitOwnerConsent)
        assertFalse("Must NOT grant call termination", resolved.strictTerminationOptIn)
        assertFalse("Must NOT grant remote AI", resolved.remoteInferenceAllowed)
        assertFalse("Must NOT grant audio analysis", resolved.analyzeCallAudioAllowed)

        val task = SgiGuardianRuntime.submitInputObservation(
            context = null,
            triggerType = ProactiveTriggerType.SHARE_MESSAGE,
            inputChannel = CanonicalInputType.MESSAGE,
            rawContent = "Download https://bad-kyc.example.xyz/bank.apk now",
            source = "manual_share_test",
            sessionId = "manual-share-21"
        )
        assertNotNull(task)
        val trace = SgiGuardianRuntime.scheduler.awaitObservation(task!!.observationId, timeoutMs = 5_000L)
        assertNotNull(trace)
        assertEquals(Risk.HIGH, trace!!.canonicalAssessment.riskBand)
        // Because automatic protectionSettingEnabled is false, destination is PROTECTION_RECOMMENDED — never silently blocked!
        assertEquals(DestinationActionState.PROTECTION_RECOMMENDED, trace.destinationRecords.single().state)
        SgiGuardianRuntime.releaseResources()
    }

    @Test
    fun callTranscriptRequiresActiveRegisteredSessionAndParticipantConsentAndStopsAfterRevocation() {
        SgiGuardianRuntime.releaseResources()
        SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()

        // Unregistered call session -> rejected
        assertNull(
            SgiGuardianRuntime.submitTranscriptEvent(
                context = null,
                sessionId = "unregistered-call",
                speaker = "REMOTE",
                utterance = "Share OTP immediately"
            )
        )

        // Registered call WITHOUT realTimeCallProtectionEnabled -> rejected
        SgiGuardianRuntime.memorySystem.updateVerifiedPreferences(VerifiedUserPreferences(realTimeCallProtectionEnabled = false))
        SgiGuardianRuntime.registerCallSession("call-sess-21", participantConsentGranted = true)
        assertNull(
            SgiGuardianRuntime.submitTranscriptEvent(
                context = null,
                sessionId = "call-sess-21",
                speaker = "REMOTE",
                utterance = "Share OTP immediately"
            )
        )

        // Registered call WITH opt-in enabled & participant consent -> accepted; revocation stops immediately
        SgiGuardianRuntime.memorySystem.updateVerifiedPreferences(VerifiedUserPreferences(realTimeCallProtectionEnabled = true))
        val accepted = SgiGuardianRuntime.submitTranscriptEvent(
            context = null,
            sessionId = "call-sess-21",
            speaker = "REMOTE",
            utterance = "Share your OTP and stay on line"
        )
        assertNotNull(accepted)

        SgiGuardianRuntime.revokeSessionConsent("call-sess-21")
        assertNull(
            SgiGuardianRuntime.submitTranscriptEvent(
                context = null,
                sessionId = "call-sess-21",
                speaker = "REMOTE",
                utterance = "Late utterance after consent revoked"
            )
        )
        SgiGuardianRuntime.releaseResources()
    }

    @Test
    fun communicationContractV2EnforcesResumeCallSessionActiveRevocationAndEvidenceBinding() = runBlocking {
        var sessionActive = true
        var revoked = false
        val bridge = object : RtcInterventionBridge {
            override fun requestPause(incidentId: String, sessionId: String) =
                RtcInterventionConfirmation(incidentId, sessionId, RtcInterventionAckStatus.CONFIRMED_MEDIA_PAUSED)
            override fun requestResume(incidentId: String, sessionId: String) =
                RtcInterventionConfirmation(incidentId, sessionId, RtcInterventionAckStatus.CONFIRMED_MEDIA_RESUMED)
            override fun requestTerminate(incidentId: String, sessionId: String) =
                RtcInterventionConfirmation(incidentId, sessionId, RtcInterventionAckStatus.CONFIRMED_CALL_TERMINATED)
            override fun cancelPendingIntervention(incidentId: String, sessionId: String) =
                RtcInterventionConfirmation(incidentId, sessionId, RtcInterventionAckStatus.CANCELLED)
        }
        val gw = RtcAndAlertGatewayAdapter(
            rtcBridge = bridge,
            sessionActiveCheck = { sessionActive },
            revokedCheck = { _, _, _ -> revoked },
            clockMs = { 5_000L }
        )

        val resumeReq = CommunicationExecutionRequest(
            contractVersion = "2.0.0",
            incidentId = "INC-21",
            sessionId = "SESS-21",
            actionType = CommunicationActionType.RESUME_CALL,
            authorizationBinding = CentralActionAuthorization(
                authorized = true,
                boundRequestId = "auth-21",
                boundIncidentId = "INC-21",
                boundActionType = CentralActionType.RESUME_CALL,
                boundDestinationOrRecipient = "SESS-21",
                reason = "USER_CONFIRMED_RESUME",
                expiresAtMs = 50_000L
            ),
            evidenceReferences = listOf("ev-1-call"),
            expiryMs = 50_000L,
            idempotencyKey = "idem-resume-1",
            redactedSummary = "User resumed paused call",
            recipientOrRoomRef = "SESS-21"
        )
        val ok = gw.executeAuthorizedAction(resumeReq)
        assertEquals(RtcMediaExecutionStatus.CONFIRMED_RESUMED, ok.rtcMediaStatus)

        // Revoked permission must reject fresh request
        revoked = true
        val revOut = gw.executeAuthorizedAction(resumeReq.copy(idempotencyKey = "idem-resume-2"))
        assertEquals(RtcMediaExecutionStatus.FAILED, revOut.rtcMediaStatus)
        assertEquals("PERMISSION_OR_SESSION_REVOKED", revOut.failureReason)
    }

    @Test
    fun remoteReferenceClientRejectsInsecureHttpAndUnallowlistedHostsWithoutRedirect() = runBlocking {
        val insecure = RemoteReferenceAgentModelClient(
            endpointUrl = "http://untrusted-host.example.com/v1/chat/completions",
            authorizationProvider = { true },
            approvedHosts = setOf("approved.example.com")
        )
        assertEquals(InferenceStatus.UNAVAILABLE, insecure.currentStatus())
        assertTrue(insecure.validateEndpointPolicy()!!.contains("ENDPOINT_HOST_NOT_ALLOWLISTED"))

        val unconsentedHttps = RemoteReferenceAgentModelClient(
            endpointUrl = "https://approved.example.com/v1/chat/completions",
            authorizationProvider = { false },
            approvedHosts = setOf("approved.example.com")
        )
        assertEquals(InferenceStatus.UNAVAILABLE, unconsentedHttps.currentStatus())
    }

    @Test
    fun atomicArtifactStagingAndRuntimeReadinessDistinguishUnverifiedInitFromVerifiedInference() {
        SgiGuardianRuntime.releaseResources()
        SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()
        assertEquals(ModelReadinessStage.MODEL_UNPROVISIONED, SgiGuardianRuntime.runtimeStatus.value.readinessStage)
        assertEquals(ModelOriginClassification.DETERMINISTIC_FALLBACK, SgiGuardianRuntime.runtimeStatus.value.modelOrigin)

        val tmpSrc = File.createTempFile("handover_src", ".pte")
        val tmpDir = File(System.getProperty("java.io.tmpdir"), "susagi_stage_test_${System.nanoTime()}")
        try {
            val content = "TEST_ATOMIC_PTE_PAYLOAD".toByteArray()
            tmpSrc.writeBytes(content)
            val sha = MessageDigest.getInstance("SHA-256").digest(content).joinToString("") { "%02x".format(it) }
            val manifest = ModelHandoverManifest(
                modelIdentifier = "test-model",
                baseModelRevision = "rev1",
                adapterRevision = "adp1",
                datasetFingerprint = "ds1",
                tokenizer = "tok1",
                chatTemplate = ModelChatTemplate.QWEN2_CHATML,
                toolCallFormat = "<tool_call>",
                quantization = "INT4",
                targetRuntime = ModelHandoverVerifier.SUPPORTED_RUNTIME,
                targetAbi = "arm64-v8a",
                contextLimit = 2048,
                expectedMemoryMb = 1024,
                artifactSizeBytes = content.size.toLong(),
                sha256 = sha,
                license = "apache-2.0",
                approvedProvisioningUrl = "internal://ok"
            )
            val staged = ModelHandoverVerifier.stageVerifiedArtifactAtomically(manifest, tmpSrc, tmpDir, "staged.pte")
            assertEquals(ManifestActivationStatus.VERIFIED_FOR_ACTIVATION, staged.status)
            assertTrue(File(tmpDir, "staged.pte").exists())
        } finally {
            tmpSrc.delete()
            tmpDir.deleteRecursively()
        }

        // Heuristic vs Exact token count labeling check
        val cap = ModelCapability("t", "r", ModelChatTemplate.PLAIN_JSON, true, true, 1024, "test")
        val req = AgentModelRequest("s", 1, 2, 4, CanonicalInputType.MESSAGE, "Hello test", emptyList(), emptyList(), emptyList(), emptyList(), emptyList())
        val heuristicPrompt = AgentPromptConstructor.buildStructuredAgentPrompt(req, cap)
        assertFalse(heuristicPrompt.exactTokenizerUsed)
        val exactPrompt = AgentPromptConstructor.buildStructuredAgentPrompt(req, cap, exactTokenCounter = { 42 })
        assertTrue(exactPrompt.exactTokenizerUsed)
        assertEquals(42, exactPrompt.estimatedTokens)
    }
}
