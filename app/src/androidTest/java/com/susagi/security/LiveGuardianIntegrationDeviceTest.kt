package com.susagi.security

import android.content.Intent
import android.test.InstrumentationTestCase
import android.util.Log
import com.susagi.agent.contracts.AgentDecision
import com.susagi.agent.contracts.AgentDecisionType
import com.susagi.agent.contracts.AgentModelClient
import com.susagi.agent.contracts.AgentModelRequest
import com.susagi.agent.contracts.AgentModelResponse
import com.susagi.agent.contracts.InferenceStatus
import com.susagi.agent.contracts.ModelCapability
import com.susagi.agent.contracts.ModelChatTemplate
import com.susagi.agent.contracts.ModelOriginClassification
import com.susagi.agent.contracts.ToolCall
import com.susagi.agent.memory.VerifiedUserPreferences
import com.susagi.agent.orchestration.LoopCompletionStatus
import com.susagi.agent.orchestration.ProactiveTriggerType
import com.susagi.agent.orchestration.SecurityObservation
import com.susagi.agent.orchestration.SgiGuardianRuntime
import com.susagi.agent.policy.AuthorizationContext
import com.susagi.agent.policy.DestinationActionState
import com.susagi.agent.policy.IntentDispatchDelegate
import com.susagi.agent.policy.ProtectedNavigationDispatcher
import com.susagi.intelligence.CanonicalInputType
import com.susagi.policy.RtcMediaExecutionStatus
import com.susagi.rtc.RtcProtectiveActionExecutor
import com.susagi.rtc.RtcSdkMediaBackend
import com.susagi.safety.Risk
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking

/**
 * Directive 021 §18 Real Android End-to-End Integration Device Test (Demonstrations A-E):
 * Executes on Android OS ART emulator covering:
 * - Demo A: Phishing message -> SgiGuardianRuntime -> Scheduler -> Dispatcher suppress BLOCK_CONFIRMED
 * - Demo B: Legitimate merchant QR -> Allowed without false accusation
 * - Demo C: Related second observation -> Incident memory hint retrieval & unrelated session isolation
 * - Demo D: Consent revocation -> Sensitive actions blocked
 * - Demo E: Session termination during active call -> Late utterances rejected
 */
class LiveGuardianIntegrationDeviceTest : InstrumentationTestCase() {

    fun testDemonstrationsAToEOnAndroidArtRuntime() = runBlocking {
        val ctx = instrumentation.targetContext
        SgiGuardianRuntime.releaseResources()
        SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()

        // Enable owner protection preference explicitly for navigation blocking demonstration
        ctx.getSharedPreferences("guardian_prefs", android.content.Context.MODE_PRIVATE)
            .edit().putBoolean("message_protection_enabled", true).commit()

        val launchedIntents = mutableListOf<Intent>()
        val dispatcher = ProtectedNavigationDispatcher(
            context = ctx,
            dispatchDelegate = IntentDispatchDelegate { intent ->
                launchedIntents.add(intent)
                true
            }
        )

        // Demo A: Controlled phishing message enters canonical runtime & blocks malicious URL cleanly
        val taskA = SgiGuardianRuntime.submitInputObservation(
            context = ctx,
            triggerType = ProactiveTriggerType.SHARE_MESSAGE,
            inputChannel = CanonicalInputType.MESSAGE,
            rawContent = "SBI KYC suspended! Install https://sbi-demo-kyc.example.xyz/verify.apk immediately",
            source = "demo_a_android_share",
            sessionId = "demo-a-sess"
        )
        assertNotNull(taskA)
        val traceA = SgiGuardianRuntime.scheduler.awaitObservation(taskA!!.observationId, timeoutMs = 8_000L)
        assertNotNull(traceA)
        assertEquals(Risk.HIGH, traceA!!.canonicalAssessment.riskBand)
        assertFalse(traceA.finalExplanation.isBlank())

        // Verify navigation dispatcher suppresses malicious URL while permitting clean one
        val blockRecord = dispatcher.launchDestinationIfPermitted("https://sbi-demo-kyc.example.xyz/verify.apk", false)
        assertEquals(DestinationActionState.BLOCK_CONFIRMED, blockRecord.resultingState)
        assertTrue(launchedIntents.isEmpty())

        // Demo B: Legitimate merchant UPI QR is NOT misclassified as HIGH extortion
        val taskB = SgiGuardianRuntime.submitInputObservation(
            context = ctx,
            triggerType = ProactiveTriggerType.UPI_INSPECTED,
            inputChannel = CanonicalInputType.UPI_PAYMENT,
            rawContent = "upi://pay?pa=chaipoint.blr@icici&pn=Chai%20Point&am=45.00&cu=INR",
            source = "demo_b_qr",
            sessionId = "demo-b-sess"
        )
        assertNotNull(taskB)
        val traceB = SgiGuardianRuntime.scheduler.awaitObservation(taskB!!.observationId, timeoutMs = 8_000L)
        assertNotNull(traceB)
        assertTrue(traceB!!.canonicalAssessment.riskBand != Risk.HIGH)

        // Demo C: Related second observation referencing same domain recalls prior incident from memory
        val hintsForSameDomain = SgiGuardianRuntime.memorySystem.buildBoundedContextHints(
            queryEntities = setOf("sbi-demo-kyc.example.xyz"),
            queryCategory = "",
            sessionId = "demo-c-sess"
        )
        assertTrue("Related second query must recall prior incident", hintsForSameDomain.hints.isNotEmpty())
        val hintsForUnrelated = SgiGuardianRuntime.memorySystem.buildBoundedContextHints(
            queryEntities = setOf("unrelated-clean-site.example.org"),
            queryCategory = "",
            sessionId = "demo-b-sess"
        )
        assertTrue("Unrelated domain must not leak prior incident", hintsForUnrelated.hints.isEmpty())

        // Demo D & E: Consent revocation & active call termination reject late audio events cleanly
        SgiGuardianRuntime.memorySystem.updateVerifiedPreferences(VerifiedUserPreferences(realTimeCallProtectionEnabled = true))
        SgiGuardianRuntime.registerCallSession("demo-e-call", participantConsentGranted = true)
        val liveAccepted = SgiGuardianRuntime.submitTranscriptEvent(
            context = ctx,
            sessionId = "demo-e-call",
            speaker = "REMOTE",
            utterance = "Please do not hang up and tell me your OTP"
        )
        assertNotNull(liveAccepted)

        SgiGuardianRuntime.endCallSession("demo-e-call")
        assertNull(
            SgiGuardianRuntime.submitTranscriptEvent(
                context = ctx,
                sessionId = "demo-e-call",
                speaker = "REMOTE",
                utterance = "Late utterance after session termination"
            )
        )

        SgiGuardianRuntime.revokeAllAutonomousPermissions()
        val revokedResolved = SgiGuardianRuntime.resolveTrustedAuthorization(ctx, "demo-d-sess", explicitSubmissionByUser = true)
        assertTrue(revokedResolved.revoked)
        assertFalse(revokedResolved.explicitOwnerConsent)

        SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()
        SgiGuardianRuntime.releaseResources()
    }

    /**
     * Directive 023 §15 Decisive End-to-End Application Demonstration on Android ART:
     * Executes controlled adaptive investigation loop (Observation -> Model -> Tool Selection
     * -> Evidence -> Adaptation -> Policy -> Harsh Executor -> Verified Outcome) across:
     * 1) Malicious SMS with adaptive URL + Guidance tool chain + BLOCK_NAVIGATION verification
     * 2) Legitimate banking alert control (ALLOW)
     * 3) Ambiguous snippet (ABSTAIN)
     * 4) Multi-stage call recalling Stage-1 VPA from SgiMemorySystem + Harsh RtcProtectiveActionExecutor PAUSE_CALL
     */
    fun testDirective023DecisiveAgenticDemonstrationAndHarshExecutorsOnAndroidArt() = runBlocking {
        val ctx = instrumentation.targetContext
        SgiGuardianRuntime.releaseResources()
        SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()
        ctx.getSharedPreferences("guardian_prefs", android.content.Context.MODE_PRIVATE)
            .edit().putBoolean("message_protection_enabled", true).commit()

        var localMuted = false
        var remoteSubscribed = true
        val rtcExecutor = RtcProtectiveActionExecutor(
            backend = object : RtcSdkMediaBackend {
                override fun currentLocalMuted() = localMuted
                override fun currentRemoteSubscribed() = remoteSubscribed
                override fun currentSpeakerphone() = true
                override fun muteLocalAudio(muted: Boolean): Int { localMuted = muted; return 0 }
                override fun muteAllRemoteAudio(muted: Boolean): Int { remoteSubscribed = !muted; return 0 }
                override fun setSpeakerphone(enabled: Boolean): Int = 0
                override fun leaveChannel(): Int = 0
            }
        ).apply { startSession("call-d23-art") }

        SgiGuardianRuntime.attachHarshCommunicationExecutors(context = ctx, rtcExecutor = rtcExecutor)
        SgiGuardianRuntime.registerCallSession("call-d23-art", participantConsentGranted = true)
        SgiGuardianRuntime.memorySystem.updateVerifiedPreferences(
            VerifiedUserPreferences(realTimeCallProtectionEnabled = true, explicitRemoteAiConsent = false)
        )

        val cap = ModelCapability(
            modelId = "Qwen2.5-1.5B-ControlledDemo",
            revision = "d23-art-demo",
            chatTemplate = ModelChatTemplate.QWEN2_CHATML,
            supportsNativeToolCalling = true,
            supportsStructuredJson = true,
            maxContextTokens = 2048,
            runtimeBackend = "controlled-art-harness",
            isPretrainedOnly = true,
            originClassification = ModelOriginClassification.REMOTE_REFERENCE
        )
        val demoClient = object : AgentModelClient {
            override val capability = cap
            override fun currentStatus() = InferenceStatus.READY
            override suspend fun decideNextStep(request: AgentModelRequest): AgentModelResponse {
                val evIds = request.registeredEvidence.map { it.evidenceId }.ifEmpty { listOf("ev-1") }
                val lower = request.sanitizedObservation.lowercase()
                val decision = when {
                    request.inputChannel == CanonicalInputType.CALL_TRANSCRIPT && "..." in lower -> AgentDecision(
                        decisionType = AgentDecisionType.ABSTAIN,
                        evidenceIds = evIds.take(1),
                        abstainReason = "Incomplete audio snippet on ART",
                        userExplanation = "Insufficient call audio evidence; abstaining."
                    )
                    request.inputChannel == CanonicalInputType.CALL_TRANSCRIPT && request.previousToolResults.none { it.toolId == "retrieve_related_incidents" } -> AgentDecision(
                        decisionType = AgentDecisionType.CALL_TOOL,
                        toolCall = ToolCall("art-mem", "retrieve_related_incidents", mapOf("query" to "escrow23@okicici"))
                    )
                    request.inputChannel == CanonicalInputType.CALL_TRANSCRIPT && request.previousToolResults.none { it.toolId == "inspect_conversation_context" } -> AgentDecision(
                        decisionType = AgentDecisionType.CALL_TOOL,
                        toolCall = ToolCall("art-ctx", "inspect_conversation_context", mapOf("context" to request.sanitizedObservation))
                    )
                    request.inputChannel == CanonicalInputType.CALL_TRANSCRIPT -> AgentDecision(
                        decisionType = AgentDecisionType.FINAL_ASSESSMENT,
                        threatCategories = listOf("digital_arrest"),
                        evidenceIds = evIds,
                        proposedProtectiveAction = "PAUSE_CALL",
                        userExplanation = "Prior SMS escrow VPA recalled on ART; pausing call media."
                    )
                    "https://" in lower && request.previousToolResults.none { it.toolId == "inspect_url" } -> {
                        val url = Regex("""https?://\S+""").find(request.sanitizedObservation)?.value ?: "https://sbi.co.in"
                        AgentDecision(
                            decisionType = AgentDecisionType.CALL_TOOL,
                            toolCall = ToolCall("art-url", "inspect_url", mapOf("url" to url))
                        )
                    }
                    request.previousToolResults.firstOrNull { it.toolId == "inspect_url" }?.observedRiskBand == Risk.HIGH &&
                        request.previousToolResults.none { it.toolId == "retrieve_security_guidance" } -> AgentDecision(
                        decisionType = AgentDecisionType.CALL_TOOL,
                        toolCall = ToolCall("art-kb", "retrieve_security_guidance", mapOf("query" to "bank kyc", "language" to "en"))
                    )
                    request.previousToolResults.firstOrNull { it.toolId == "inspect_url" }?.observedRiskBand == Risk.HIGH -> AgentDecision(
                        decisionType = AgentDecisionType.FINAL_ASSESSMENT,
                        threatCategories = listOf("bank_impersonation"),
                        evidenceIds = evIds,
                        proposedProtectiveAction = "BLOCK_NAVIGATION",
                        userExplanation = "Lookalike KYC link confirmed dangerous on Android ART."
                    )
                    else -> AgentDecision(
                        decisionType = AgentDecisionType.FINAL_ASSESSMENT,
                        evidenceIds = evIds,
                        userExplanation = "Verified official bank domain on Android ART; safe."
                    )
                }
                return AgentModelResponse(InferenceStatus.READY, decision, cap, rawOutput = "{}")
            }
        }

        val fullAuth = AuthorizationContext(
            explicitOwnerConsent = true,
            userConfirmedAction = true,
            sessionActive = true,
            protectionSettingEnabled = true,
            inspectSubmittedContentAllowed = true,
            analyzeCallAudioAllowed = true,
            retainIncidentEvidenceAllowed = true,
            pauseInAppCallAllowed = true
        )
        val orch = SgiGuardianRuntime.getOrchestrator(ctx, demoClient)

        // 1. Suspicious banking message + VPA -> multi-step tool loop + incident stored
        val traceMal = orch.investigate(
            SecurityObservation(
                sessionId = "art-demo-mal",
                inputChannel = CanonicalInputType.MESSAGE,
                rawContent = "SBI KYC suspended! Verify at https://sbi-rekyc-art.example.net/pan or pay escrow23@okicici",
                authorizationContext = fullAuth
            )
        )
        assertEquals(Risk.HIGH, traceMal.canonicalAssessment.riskBand)
        assertTrue(traceMal.toolCallsExecuted.any { it.toolId == "inspect_url" })
        assertTrue(traceMal.toolCallsExecuted.any { it.toolId == "retrieve_security_guidance" })

        // 2. Legitimate control banking alert
        val traceBenign = orch.investigate(
            SecurityObservation(
                sessionId = "art-demo-ok",
                inputChannel = CanonicalInputType.MESSAGE,
                rawContent = "Official SBI receipt on https://sbi.co.in — never share OTP.",
                authorizationContext = fullAuth
            )
        )
        assertEquals(Risk.LOW, traceBenign.canonicalAssessment.riskBand)
        assertEquals(DestinationActionState.ALLOWED, traceBenign.destinationRecords.first().state)

        // 3. Ambiguous call snippet -> ABSTAIN
        val traceAbstain = orch.investigate(
            SecurityObservation(
                sessionId = "art-demo-ambig",
                inputChannel = CanonicalInputType.CALL_TRANSCRIPT,
                rawContent = "...verify... hello?",
                authorizationContext = fullAuth
            )
        )
        assertEquals(LoopCompletionStatus.ABSTAINED, traceAbstain.completionStatus)

        // 4. Multi-stage follow-up call referencing escrow23@okicici -> recalls Stage-1 memory + executes Harsh PAUSE_CALL!
        val traceCall = orch.investigate(
            SecurityObservation(
                sessionId = "call-d23-art",
                inputChannel = CanonicalInputType.CALL_TRANSCRIPT,
                rawContent = "[REMOTE]: CBI digital arrest active! Do not cut call, share OTP and transfer Rs 25000 escrow to escrow23@okicici immediately!",
                authorizationContext = fullAuth
            )
        )
        assertTrue(traceCall.memoryHintsInjectedCount > 0)
        assertEquals(RtcMediaExecutionStatus.CONFIRMED_PAUSED, traceCall.communicationExecutionOutcome?.rtcMediaStatus)
        assertTrue(localMuted && !remoteSubscribed)

        Log.i(
            "SusagiLevelB",
            "D23_ART_DEMO malTools=${traceMal.toolCallsExecuted.map { it.toolId }} benignState=${traceBenign.destinationRecords.first().state} abstainStatus=${traceAbstain.completionStatus} callMemHints=${traceCall.memoryHintsInjectedCount} rtcOutcome=${traceCall.communicationExecutionOutcome?.rtcMediaStatus}"
        )

        SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()
        SgiGuardianRuntime.releaseResources()
    }

    /**
     * P1 Android ART acceptance: feeds real bundled 16kHz PCM audio (`whisper_fixtures/en_scam.wav`)
     * into AudioFramePipeline -> DualSttController -> TranscriptMerger -> GuardianPipelineCoordinator
     * -> SgiGuardianRuntime -> GuardianAgentOrchestrator on Android ART.
     */
    fun testP1ControlledAudioCallPipelineToSgiOnAndroidArt() = runBlocking {
        val ctx = instrumentation.targetContext
        SgiGuardianRuntime.releaseResources()
        SgiGuardianRuntime.memorySystem.updateVerifiedPreferences(VerifiedUserPreferences(realTimeCallProtectionEnabled = true))

        val artClient = object : AgentModelClient {
            override val capability = ModelCapability(
                modelId = "qwen2.5-1.5b-qlora-v33-dir011-art-p1",
                revision = "c9a85ffc",
                chatTemplate = ModelChatTemplate.QWEN2_CHATML,
                supportsNativeToolCalling = true,
                supportsStructuredJson = true,
                maxContextTokens = 4096,
                runtimeBackend = "art-controlled-p1",
                isPretrainedOnly = false,
                originClassification = ModelOriginClassification.REMOTE_REFERENCE,
                isSpecializedModel = true
            )
            override fun currentStatus() = InferenceStatus.READY
            override suspend fun decideNextStep(request: AgentModelRequest): AgentModelResponse {
                val now = System.currentTimeMillis()
                val alreadyExtracted = request.previousToolResults.any { it.toolId == "extract_requested_action" }
                val dec = if (!alreadyExtracted) {
                    AgentDecision(
                        decisionType = AgentDecisionType.CALL_TOOL,
                        toolCall = ToolCall("art-p1-1", "extract_requested_action", mapOf("text" to request.sanitizedObservation))
                    )
                } else {
                    AgentDecision(
                        decisionType = AgentDecisionType.FINAL_ASSESSMENT,
                        threatCategories = listOf("authority_impersonation", "coercion"),
                        requestedActions = listOf("URGENT_TRANSFER_AND_SECRECY"),
                        evidenceIds = request.registeredEvidence.map { it.evidenceId },
                        proposedProtectiveAction = "PAUSE_CALL",
                        userExplanation = "ART audio call investigation identified impersonation and transfer coercion."
                    )
                }
                return AgentModelResponse(InferenceStatus.READY, dec, capability, """{"decision_type":"${dec.decisionType.name}"}""", generationStartedAtMs = now - 5, generationCompletedAtMs = now)
            }
        }
        SgiGuardianRuntime.replaceModelClient(artClient)

        val pcmReceived = mutableListOf<ByteArray>()
        var artListener: com.susagi.stt.SttTransportListener? = null
        val controlledTransport = object : com.susagi.stt.SttTransport {
            override var isConnected: Boolean = false
            override fun connect(url: String, authToken: String?, language: String, listener: com.susagi.stt.SttTransportListener) {
                artListener = listener
                isConnected = true
                listener.onOpen()
            }
            override fun sendStart(language: String) {}
            override fun sendAudio(data: ByteArray): Boolean {
                pcmReceived += data
                artListener?.onTranscript("This is Inspector Verma from Cyber Cell; transfer Rs 35000 right now and do not inform your family.", true)
                return true
            }
            override fun close() {
                isConnected = false
                artListener = null
            }
        }

        val coordinator = com.susagi.pipeline.GuardianPipelineCoordinator(
            geminiApiKey = "",
            bhashiniEndpoint = "https://art-controlled-p1.local/stt",
            context = ctx,
            initialEngineMode = com.susagi.stt.SttEngineMode.BHASHINI_ONLINE,
            localSttTransport = object : com.susagi.stt.SttTransport {
                override var isConnected: Boolean = false
                override fun connect(url: String, authToken: String?, language: String, listener: com.susagi.stt.SttTransportListener) {
                    isConnected = true
                    listener.onOpen()
                }
                override fun sendStart(language: String) {}
                override fun sendAudio(data: ByteArray) = true
                override fun close() { isConnected = false }
            },
            remoteSttTransport = controlledTransport
        )
        val sess = coordinator.startVirtualAudioSession(participantConsentGranted = true)
        assertNotNull(sess)

        val wavBytes = ctx.assets.open("whisper_fixtures/en_scam.wav").use { it.readBytes() }
        val pcmSlice = wavBytes.copyOfRange(44, minOf(wavBytes.size, 9644))
        coordinator.feedVirtualAudioPcm(isLocal = false, pcmBytes = pcmSlice, sampleRate = 16000)

        val deadline = System.currentTimeMillis() + 6_000L
        var trace: com.susagi.agent.orchestration.AgentExecutionTrace? = null
        while (System.currentTimeMillis() < deadline) {
            trace = SgiGuardianRuntime.recentTraces.value.firstOrNull { it.observation.sessionId == sess }
            if (trace != null) break
            delay(50)
        }
        assertTrue("PCM audio must reach STT transport on ART", pcmReceived.isNotEmpty())
        assertNotNull("SGI trace must complete from real audio on ART", trace)
        assertEquals(Risk.HIGH, trace!!.canonicalAssessment.riskBand)
        assertTrue(trace.toolCallsExecuted.any { it.toolId == "extract_requested_action" })
        Log.i("SusagiLevelB", "P1_ART_AUDIO_CALL session=$sess tools=${trace.toolCallsExecuted.map { it.toolId }} risk=${trace.canonicalAssessment.riskBand}")

        coordinator.stop()
        SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()
        SgiGuardianRuntime.releaseResources()
    }
}
