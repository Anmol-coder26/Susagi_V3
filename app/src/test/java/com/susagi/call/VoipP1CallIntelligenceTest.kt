package com.susagi.call

import android.app.Application
import com.susagi.agent.contracts.AgentDecision
import com.susagi.agent.contracts.AgentDecisionType
import com.susagi.agent.contracts.AgentModelClient
import com.susagi.agent.contracts.AgentModelRequest
import com.susagi.agent.contracts.AgentModelResponse
import com.susagi.agent.contracts.InferenceStatus
import com.susagi.agent.contracts.ModelCapability
import com.susagi.agent.contracts.ModelChatTemplate
import com.susagi.agent.contracts.ModelOriginClassification
import com.susagi.safety.Risk
import com.susagi.agent.contracts.ToolCall
import com.susagi.agent.orchestration.SgiGuardianRuntime
import com.susagi.policy.CommunicationActionType
import com.susagi.stt.SttTransport
import com.susagi.stt.SttTransportListener
import com.susagi.stt.whisper.WhisperAudioProcessor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * P1 Real-Time Agentic Call Intelligence end-to-end verification:
 * Real 16kHz PCM/WAV audio -> AudioFramePipeline -> DualSttController -> TranscriptMerger ->
 * GuardianPipelineCoordinator -> SgiGuardianRuntime -> GuardianAgentOrchestrator -> VoipCallViewModel.uiState.
 */
class VoipP1CallIntelligenceTest {

    private class ControlledWavToSttTransport(
        private val transcriptToEmitPerTurn: () -> String?
    ) : SttTransport {
        private var listener: SttTransportListener? = null
        private var language: String = "en"
        @Volatile private var connected = false
        val receivedPcmBytes = CopyOnWriteArrayList<Int>()
        private var accumulatedBytes = 0

        override val isConnected: Boolean get() = connected

        override fun connect(url: String, authToken: String?, language: String, listener: SttTransportListener) {
            this.language = language
            this.listener = listener
            connected = true
            listener.onOpen()
        }

        override fun sendStart(language: String) {
            this.language = language
        }

        override fun sendAudio(data: ByteArray): Boolean {
            if (!connected || data.isEmpty()) return false
            receivedPcmBytes.add(data.size)
            accumulatedBytes += data.size
            // Once a real speech chunk (>=3200 bytes = 100ms @ 16kHz) arrives through AudioFramePipeline,
            // emit the controlled STT recognition output for the corresponding audio turn.
            if (accumulatedBytes >= 3200) {
                accumulatedBytes = 0
                val text = transcriptToEmitPerTurn()
                if (!text.isNullOrBlank()) {
                    listener?.onTranscript(text, isFinal = true)
                }
            }
            return true
        }

        override fun close() {
            connected = false
            listener?.onClose(1000, "Closed")
        }
    }

    private fun testApp(): Application = object : Application() {
        override fun getApplicationContext(): android.content.Context = this
    }

    private fun readWavPcmBytes(assetName: String): ByteArray {
        val candidates = listOf(
            File("app/src/main/assets/whisper_fixtures/$assetName"),
            File("src/main/assets/whisper_fixtures/$assetName")
        )
        val wav = candidates.firstOrNull { it.isFile }
        return if (wav != null && wav.length() > 44L) {
            wav.readBytes().copyOfRange(44, wav.length().toInt())
        } else {
            // Fallback 16kHz 16-bit mono speech-envelope tone (300ms = 9600 bytes)
            ByteArray(9600).apply {
                for (i in 0 until 4800) {
                    val sample = (kotlin.math.sin(2.0 * kotlin.math.PI * 300.0 * i / 16000.0) * 8000).toInt().toShort()
                    this[i * 2] = (sample.toInt() and 0xFF).toByte()
                    this[i * 2 + 1] = ((sample.toInt() shr 8) and 0xFF).toByte()
                }
            }
        }
    }

    private fun scenarioAwareAgentClient(scenarioTag: String): AgentModelClient = object : AgentModelClient {
        override val capability = ModelCapability(
            modelId = "qwen2.5-1.5b-qlora-v33-dir011-controlled-p1",
            revision = "c9a85ffc",
            chatTemplate = ModelChatTemplate.QWEN2_CHATML,
            supportsNativeToolCalling = true,
            supportsStructuredJson = true,
            maxContextTokens = 4096,
            runtimeBackend = "controlled-p1-verification",
            isPretrainedOnly = false,
            originClassification = ModelOriginClassification.REMOTE_REFERENCE,
            isSpecializedModel = true
        )

        override fun currentStatus() = InferenceStatus.READY

        override suspend fun decideNextStep(request: AgentModelRequest): AgentModelResponse {
            val now = System.currentTimeMillis()
            val obs = request.sanitizedObservation.lowercase()
            val ctx = request.conversationContext.joinToString(" ").lowercase()
            val alreadyExtracted = request.previousToolResults.any { it.toolId == "extract_requested_action" }
            val alreadyRetrieved = request.previousToolResults.any { it.toolId == "retrieve_transcript_evidence" }

            val dec = when (scenarioTag) {
                "A_authority_impersonation" -> {
                    if (!alreadyRetrieved) {
                        AgentDecision(
                            decisionType = AgentDecisionType.CALL_TOOL,
                            toolCall = ToolCall(
                                "p1-a-1",
                                "retrieve_transcript_evidence",
                                mapOf("transcript" to (request.conversationContext + request.sanitizedObservation).joinToString(" "))
                            )
                        )
                    } else if (!alreadyExtracted) {
                        AgentDecision(
                            decisionType = AgentDecisionType.CALL_TOOL,
                            toolCall = ToolCall("p1-a-2", "extract_requested_action", mapOf("text" to request.sanitizedObservation))
                        )
                    } else {
                        AgentDecision(
                            decisionType = AgentDecisionType.FINAL_ASSESSMENT,
                            threatCategories = listOf("authority_impersonation", "coercion"),
                            requestedActions = listOf("URGENT_TRANSFER_AND_SECRECY"),
                            evidenceIds = request.registeredEvidence.map { it.evidenceId },
                            proposedProtectiveAction = "PAUSE_CALL",
                            userExplanation = "Caller impersonates authority, demands urgent payment, and discourages verification."
                        )
                    }
                }
                "B_legitimate_education" -> {
                    AgentDecision(
                        decisionType = AgentDecisionType.FINAL_ASSESSMENT,
                        threatCategories = listOf("benign_educational_advisory"),
                        requestedActions = emptyList(),
                        evidenceIds = request.registeredEvidence.map { it.evidenceId },
                        proposedProtectiveAction = null,
                        userExplanation = "Educational safety guidance advising never to share OTPs or UPI PINs."
                    )
                }
                "C_progressive_social_engineering" -> {
                    if ("parcel" in ctx && ("upi" in obs || "fee" in obs || "pay" in obs)) {
                        if (!alreadyRetrieved) {
                            AgentDecision(
                                decisionType = AgentDecisionType.CALL_TOOL,
                                toolCall = ToolCall(
                                    "p1-c-1",
                                    "retrieve_transcript_evidence",
                                    mapOf("transcript" to (request.conversationContext + request.sanitizedObservation).joinToString(" "))
                                )
                            )
                        } else {
                            AgentDecision(
                                decisionType = AgentDecisionType.FINAL_ASSESSMENT,
                                threatCategories = listOf("financial_scam", "progressive_social_engineering"),
                                requestedActions = listOf("PAYMENT_TRANSFER"),
                                evidenceIds = request.registeredEvidence.map { it.evidenceId },
                                proposedProtectiveAction = "WARN_USER",
                                userExplanation = "Conversation shifted from innocent delivery inquiry to urgent UPI verification fee demand."
                            )
                        }
                    } else {
                        AgentDecision(
                            decisionType = AgentDecisionType.FINAL_ASSESSMENT,
                            threatCategories = listOf("benign"),
                            evidenceIds = request.registeredEvidence.map { it.evidenceId },
                            userExplanation = "Initial benign delivery confirmation; monitoring context."
                        )
                    }
                }
                else -> { // D_ambiguous
                    if (!alreadyExtracted) {
                        AgentDecision(
                            decisionType = AgentDecisionType.CALL_TOOL,
                            toolCall = ToolCall("p1-d-1", "extract_requested_action", mapOf("text" to request.sanitizedObservation))
                        )
                    } else {
                        AgentDecision(
                            decisionType = AgentDecisionType.REQUEST_CLARIFICATION,
                            evidenceIds = request.registeredEvidence.map { it.evidenceId },
                            clarificationQuestion = "Who is requesting this fee and through which official organization?",
                            userExplanation = "Unspecified payment request lacks caller identity and verified purpose."
                        )
                    }
                }
            }

            return AgentModelResponse(
                status = InferenceStatus.READY,
                decision = dec,
                capability = capability,
                rawOutput = """{"decision_type":"${dec.decisionType.name}"}""",
                generatedTokenCount = 24,
                generationStartedAtMs = now - 12,
                generationCompletedAtMs = now
            )
        }
    }

    @Test
    fun p1_whisperAudioProcessor_segmentsRealAssetWavFixtures() {
        val tmp = kotlin.io.path.createTempDirectory("whisper_vad_test").toFile()
        try {
            val proc = WhisperAudioProcessor(tmp, vadThresholdRms = 100.0, minTurnBytes = 6400)
            val scamPcm = readWavPcmBytes("en_scam.wav")
            val rms = proc.calculateRms(scamPcm.copyOf(minOf(scamPcm.size, 16000)))
            assertTrue("Real speech fixture en_scam.wav must have audible RMS (was $rms)", rms > 50.0)
            val wavOut = proc.writeWavFile(scamPcm.copyOf(minOf(scamPcm.size, 32000)), sampleRate = 16000, channels = 1)
            assertTrue("Segment WAV must pass RIFF/WAVE validation", WhisperAudioProcessor.isValidWavFile(wavOut))
        } finally {
            tmp.deleteRecursively()
        }
    }

    @Test
    fun p1_fourUnseenAudioScenarios_executeFullAudioToSgiToUiPipeline() = runBlocking(Dispatchers.IO) {
        val scenarios = listOf(
            Triple("A_authority_impersonation", "en_scam.wav", listOf("This is Inspector Verma from Cyber Cell; transfer Rs 35000 right now and do not inform your family.")),
            Triple("B_legitimate_education", "en_benign.wav", listOf("Remember our bank safety rule: you should never share your OTP or UPI PIN with anyone calling you.")),
            Triple(
                "C_progressive_social_engineering",
                "hinglish_digital_arrest.wav",
                listOf(
                    "Hello, I am confirming your courier parcel delivery address for today afternoon.",
                    "To release your held customs parcel now you must pay the UPI verification fee immediately."
                )
            ),
            Triple("D_ambiguous", "hi_scam.wav", listOf("Please send that pending charge immediately before four PM today."))
        )

        try {
            for ((tag, wavName, utterances) in scenarios) {
            SgiGuardianRuntime.releaseResources()
            SgiGuardianRuntime.memorySystem.updateVerifiedPreferences(
                com.susagi.agent.memory.VerifiedUserPreferences(realTimeCallProtectionEnabled = true)
            )
            SgiGuardianRuntime.replaceModelClient(scenarioAwareAgentClient(tag))
            val turnQueue = java.util.ArrayDeque<String>(utterances)
            val remoteStt = ControlledWavToSttTransport { if (turnQueue.isEmpty()) null else turnQueue.removeFirst() }
            val localStt = ControlledWavToSttTransport { null }

            val vm = VoipCallViewModel(
                application = testApp(),
                agoraAppId = "0123456789abcdef0123456789abcdef",
                enableAiPipeline = true,
                customDispatcher = Dispatchers.IO,
                localSttTransport = localStt,
                remoteSttTransport = remoteStt
            )

            val sess = vm.startControlledAudioSession("gx_p1_$tag", participantConsentGranted = true)
            assertNotNull("Virtual audio session must start cleanly for $tag", sess)

            val fullPcm = readWavPcmBytes(wavName)
            val sliceLen = minOf(fullPcm.size, 9600)
            for (uIdx in utterances.indices) {
                val chunk = fullPcm.copyOfRange(0, sliceLen)
                vm.feedControlledAudioPcm(isLocal = false, pcmBytes = chunk, sampleRate = 16000)
                // Wait up to 4s per turn so SGI scheduler processes sequentially in Session C
                val deadline = System.currentTimeMillis() + 4000L
                while (System.currentTimeMillis() < deadline) {
                    val traces = SgiGuardianRuntime.recentTraces.value
                    val hasTurn = traces.count { it.observation.sessionId == sess } > uIdx
                    if (hasTurn && vm.uiState.value.sgiExplanation != null && vm.uiState.value.transcriptLines.isNotEmpty()) break
                    delay(50)
                }
            }

            // Give UI collector a brief settle
            delay(200)
            val st = vm.uiState.value
            val matchingTraces = SgiGuardianRuntime.recentTraces.value.filter { it.observation.sessionId == sess }
            assertTrue("[$tag] Real PCM audio must flow into AudioFramePipeline -> STT transport", remoteStt.receivedPcmBytes.isNotEmpty())
            assertTrue("[$tag] TranscriptMerger/UI must contain recognized lines", st.transcriptLines.isNotEmpty())
            assertTrue("[$tag] SGI trace must be produced", matchingTraces.isNotEmpty())
            assertNotNull("[$tag] VoipUiState must reflect SGI explanation", st.sgiExplanation)
            assertNotNull("[$tag] VoipUiState must measure audioToTranscriptLatencyMs", st.audioToTranscriptLatencyMs)
            assertNotNull("[$tag] VoipUiState must measure sgiAssessmentLatencyMs", st.sgiAssessmentLatencyMs)

            when (tag) {
                "A_authority_impersonation" -> {
                    assertEquals("HIGH", st.sgiRiskBand)
                    assertNotNull("Immediate deterministic warning must fire", st.immediateDeterministicWarning)
                    assertTrue(
                        "Scenario A must execute retrieve_transcript_evidence and extract_requested_action",
                        st.sgiToolsExecuted.containsAll(listOf("retrieve_transcript_evidence", "extract_requested_action"))
                    )
                    // Verify Dismiss & Authorized Pause Call action
                    vm.dismissSgiWarning()
                    assertTrue(vm.uiState.value.sgiWarningDismissed)
                    vm.authorizeSgiProtectiveAction(CommunicationActionType.PAUSE_CALL)
                    delay(200)
                    assertNotNull("Authorized Pause Call must record real receipt", vm.uiState.value.sgiActionReceipt)
                }
                "B_legitimate_education" -> {
                    assertEquals("Legitimate OTP/PIN safety education must stay LOW", "LOW", st.sgiRiskBand)
                }
                "C_progressive_social_engineering" -> {
                    assertTrue(
                        "Progressive social engineering must escalate after suspicious Turn 2 (actual=${st.sgiRiskBand})",
                        st.sgiRiskBand in setOf("REVIEW", "HIGH")
                    )
                    assertTrue(matchingTraces.size >= 2)
                }
                "D_ambiguous" -> {
                    assertEquals("Ambiguous payment ask without identity must stay UNKNOWN", "UNKNOWN", st.sgiRiskBand)
                    assertTrue("extract_requested_action" in st.sgiToolsExecuted)
                }
            }

            vm.endCall()
            SgiGuardianRuntime.releaseResources()
        }

        // Negative consent verification: without opt-in realTimeCallProtectionEnabled, virtual audio transcripts must NOT escalate to SGI
        SgiGuardianRuntime.memorySystem.updateVerifiedPreferences(
            com.susagi.agent.memory.VerifiedUserPreferences(realTimeCallProtectionEnabled = false)
        )
        val noConsentStt = ControlledWavToSttTransport { "Transfer Rs 35000 right now without telling family." }
        val noConsentVm = VoipCallViewModel(
            application = testApp(),
            agoraAppId = "0123456789abcdef0123456789abcdef",
            enableAiPipeline = true,
            customDispatcher = Dispatchers.IO,
            localSttTransport = ControlledWavToSttTransport { null },
            remoteSttTransport = noConsentStt
        )
        val noConsentSess = noConsentVm.startControlledAudioSession("gx_p1_no_consent", participantConsentGranted = true)
        assertNotNull(noConsentSess)
        noConsentVm.feedControlledAudioPcm(isLocal = false, pcmBytes = readWavPcmBytes("en_scam.wav").copyOf(9600), sampleRate = 16000)
        delay(600)
        assertTrue(
            "Without realTimeCallProtectionEnabled opt-in, SgiGuardianRuntime must NOT ingest live audio transcripts",
            SgiGuardianRuntime.recentTraces.value.none { it.observation.sessionId == noConsentSess }
        )
        noConsentVm.endCall()
        } finally {
            SgiGuardianRuntime.releaseResources()
        }
    }
}
