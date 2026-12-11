package com.susagi.agent

import com.susagi.agent.contracts.AgentDecision
import com.susagi.agent.contracts.AgentDecisionType
import com.susagi.agent.contracts.AgentModelClient
import com.susagi.agent.contracts.AgentModelRequest
import com.susagi.agent.contracts.AgentModelResponse
import com.susagi.agent.contracts.EdgeInferenceAgentModelAdapter
import com.susagi.agent.contracts.InferenceStatus
import com.susagi.agent.contracts.ModelCapability
import com.susagi.agent.contracts.ModelChatTemplate
import com.susagi.agent.contracts.ModelOriginClassification
import com.susagi.agent.contracts.ToolCall
import com.susagi.agent.orchestration.AgentInvestigationConfig
import com.susagi.agent.orchestration.FinalAssessmentProvenance
import com.susagi.agent.orchestration.GuardianAgentOrchestrator
import com.susagi.agent.orchestration.SecurityObservation
import com.susagi.agent.orchestration.SgiGuardianRuntime
import com.susagi.agent.policy.AuthorizationContext
import com.susagi.edgeai.ExecuTorchLlamaEngine
import com.susagi.edgeai.ModelManager
import com.susagi.edgeai.NativeLlmRuntimeBackend
import com.susagi.intelligence.CanonicalInputType
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.pytorch.executorch.extension.llm.LlmCallback
import java.io.File

class SgiDirective29AcceptanceTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private fun seedReadyModelManager(): ModelManager {
        val dir = tempFolder.newFolder("d29_models_${System.nanoTime()}")
        val pte = File(dir, "qwen2_5_1_5b_sgi_xnnpack.pte")
        val bytes = ByteArray(4096) { 0x1A }
        bytes[0] = 8
        bytes[1] = 0
        bytes[2] = 0
        bytes[3] = 0
        bytes[4] = 'E'.code.toByte()
        bytes[5] = 'T'.code.toByte()
        bytes[6] = '1'.code.toByte()
        bytes[7] = '2'.code.toByte()
        pte.writeBytes(bytes)
        val tok = File(dir, "tokenizer.json")
        val tokContent = """{"version":"1.0","model":{"type":"BPE","vocab":{"hello":0,"world":1}}}"""
        tok.writeText(tokContent + " ".repeat(1100))
        val md = java.security.MessageDigest.getInstance("SHA-256")
        val pteSha = md.digest(pte.readBytes()).joinToString("") { "%02x".format(it) }
        val tokSha = md.digest(tok.readBytes()).joinToString("") { "%02x".format(it) }
        File(dir, ModelManager.ACTIVE_HANDOVER_MANIFEST_NAME).writeText(
            """
            {
              "manifest_schema_version": "sgi_model_handover_v1.1",
              "deployment_status": "VERIFIED_CANDIDATE",
              "recommended_primary_candidate": {
                "model_id": "Qwen/Qwen2.5-1.5B-Instruct-SGI-v3",
                "base_model_revision": "rev-base",
                "adapter_revision": "sgi-v3-d29-test",
                "dataset_fingerprint": "62bd83f85373dbda941566e4c3a185d902b44e14f9585ada63085f6d05127d7a",
                "tokenizer_revision": "Qwen2.5-1.5B-Instruct-tok-v1",
                "tokenizer_format": "HF_JSON",
                "tokenizer_sha256": "$tokSha",
                "chat_template": "QWEN2_CHATML",
                "tool_call_format": "AgentResponseParser",
                "quantization": "8w_linear_emb8w",
                "target_runtime": "executorch-android-1.5.1",
                "runtime_version": "1.5.1",
                "target_abi": "arm64-v8a",
                "context_limit": 2048,
                "expected_memory_mb": 1400,
                "artifact_size_bytes": 4096,
                "artifact_sha256": "$pteSha",
                "license": "apache-2.0",
                "approved_artifact_location": "https://example.invalid/model.pte",
                "structured_output_verified": true
              }
            }
            """.trimIndent()
        )
        return ModelManager(overrideModelsDir = dir)
    }

    @Test
    fun perRequestInferenceTelemetry_rejectsTestDoubleAndHostedFromNativeProof_andVerifiesRealJniTokens() = runBlocking {
        SgiGuardianRuntime.releaseResources()
        val mgr = seedReadyModelManager()

        // 1. Test double (isRealHardwareJni = false) must NOT be counted as real native JNI proof
        val fakeBackend = object : NativeLlmRuntimeBackend {
            override val isRealHardwareJni: Boolean = false
            override fun load(modelPath: String, tokenizerPath: String, temperature: Float) {}
            override fun generate(prompt: String, maxSeqLen: Int, callback: LlmCallback, echo: Boolean) {
                callback.onResult("""{"decision_type":"FINAL_ASSESSMENT","threat_categories":["phishing"],"evidence_ids":["EV-1"],"uncertainties":[],"proposed_protective_action":"WARN_USER","user_explanation":"test"}""")
                callback.onResult("<|eot_id|>")
            }
            override fun stop() {}
            override fun resetContext() {}
            override fun close() {}
        }
        val fakeEngine = ExecuTorchLlamaEngine(modelManager = mgr, backendFactory = { fakeBackend })
        val fakeOrch = GuardianAgentOrchestrator(modelClient = EdgeInferenceAgentModelAdapter(fakeEngine))
        val fakeTrace = fakeOrch.investigate(
            SecurityObservation(
                observationId = "OBS-D29-FAKE",
                sessionId = "s-d29-fake",
                inputChannel = CanonicalInputType.MESSAGE,
                rawContent = "Share OTP 482910 urgently to unlock bank account",
                authorizationContext = AuthorizationContext(explicitOwnerConsent = true, protectionSettingEnabled = true, inspectSubmittedContentAllowed = true)
            )
        )
        assertNotNull(fakeTrace.inferenceTelemetry)
        assertFalse(fakeTrace.inferenceTelemetry!!.realNativeJniExecuted)
        assertFalse(fakeTrace.inferenceTelemetry!!.isNativeExecutionVerifiedForRequest())

        // 2. Hosted reference (REMOTE_REFERENCE) must NOT be verified as native execution
        val hostedClient = object : AgentModelClient {
            override val capability = ModelCapability(
                modelId = "Qwen/Qwen2.5-1.5B-Instruct",
                revision = "remote-test",
                chatTemplate = ModelChatTemplate.QWEN2_CHATML,
                supportsNativeToolCalling = true,
                supportsStructuredJson = true,
                maxContextTokens = 4096,
                runtimeBackend = "remote-http-reference",
                isPretrainedOnly = true,
                originClassification = ModelOriginClassification.REMOTE_REFERENCE
            )
            override fun currentStatus() = InferenceStatus.READY
            override suspend fun decideNextStep(request: AgentModelRequest): AgentModelResponse {
                val now = System.currentTimeMillis()
                return AgentModelResponse(
                    status = InferenceStatus.READY,
                    decision = AgentDecision(
                        decisionType = AgentDecisionType.FINAL_ASSESSMENT,
                        threatCategories = listOf("phishing"),
                        evidenceIds = request.registeredEvidence.map { it.evidenceId },
                        proposedProtectiveAction = "WARN_USER",
                        userExplanation = "Hosted inspection result"
                    ),
                    capability = capability,
                    rawOutput = """{"decision_type":"FINAL_ASSESSMENT"}""",
                    backendUsed = "remote-http-reference",
                    generatedTokenCount = 12,
                    generationStartedAtMs = now - 25,
                    generationCompletedAtMs = now,
                    isRealNativeJni = false
                )
            }
        }
        val hostedTrace = GuardianAgentOrchestrator(modelClient = hostedClient).investigate(
            SecurityObservation(
                observationId = "OBS-D29-HOSTED",
                sessionId = "s-d29-hosted",
                inputChannel = CanonicalInputType.MESSAGE,
                rawContent = "URGENT CBI digital arrest: share OTP 482910 immediately or face arrest",
                authorizationContext = AuthorizationContext(explicitOwnerConsent = true, protectionSettingEnabled = true, inspectSubmittedContentAllowed = true)
            )
        )
        val hostedTel = hostedTrace.inferenceTelemetry!!
        assertEquals(FinalAssessmentProvenance.HOSTED_REFERENCE_AND_VERIFIED_EVIDENCE, hostedTel.finalAssessmentProvenance)
        assertFalse(hostedTel.fallbackInvoked)
        assertFalse(hostedTel.realNativeJniExecuted)
        assertFalse(hostedTel.isNativeExecutionVerifiedForRequest())

        // 3. Hardware JNI backend generating structured multi-step tokens -> passes per-request proof & redacts secrets
        var callSeq = 0
        val jniBackend = object : NativeLlmRuntimeBackend {
            override val isRealHardwareJni: Boolean = true
            override fun load(modelPath: String, tokenizerPath: String, temperature: Float) {}
            override fun generate(prompt: String, maxSeqLen: Int, callback: LlmCallback, echo: Boolean) {
                callSeq++
                val validIdsMatch = Regex("""valid_evidence_ids=(\[[^\]]*\])""").find(prompt)
                val validIdsJson = validIdsMatch?.groupValues?.get(1) ?: "[]"
                if (callSeq == 1) {
                    callback.onResult("""{"decision_type":"CALL_TOOL",""")
                    callback.onResult(""" "tool_id":"extract_requested_action","arguments":{"text":"OTP 482910"}}""")
                } else {
                    callback.onResult("""{"decision_type":"FINAL_ASSESSMENT","threat_categories":["credential_harvesting"],""")
                    callback.onResult(""" "evidence_ids":$validIdsJson,"uncertainties":[],"proposed_protective_action":"WARN_USER","user_explanation":"Do not share OTP 482910 or call +919811112222"}""")
                }
                callback.onResult("<|eot_id|>")
            }
            override fun stop() {}
            override fun resetContext() {}
            override fun close() {}
        }
        val jniEngine = ExecuTorchLlamaEngine(modelManager = mgr, backendFactory = { jniBackend })
        val jniOrch = GuardianAgentOrchestrator(
            modelClient = EdgeInferenceAgentModelAdapter(jniEngine),
            config = AgentInvestigationConfig(maxIterations = 4, overallDeadlineMs = 10_000L)
        )
        val jniTrace = jniOrch.investigate(
            SecurityObservation(
                observationId = "OBS-D29-NATIVE",
                sessionId = "s-d29-native",
                inputChannel = CanonicalInputType.MESSAGE,
                rawContent = "Share OTP 482910 with +919811112222 urgently",
                authorizationContext = AuthorizationContext(explicitOwnerConsent = true, protectionSettingEnabled = true, inspectSubmittedContentAllowed = true)
            )
        )
        val jniTel = jniTrace.inferenceTelemetry!!
        assertTrue(jniTel.isNativeExecutionVerifiedForRequest())
        assertEquals("OBS-D29-NATIVE", jniTel.observationId)
        assertEquals("executorch-native-jni", jniTel.actualBackendUsed)
        assertTrue(jniTel.generatedTokenCount >= 4)
        assertTrue(jniTel.inferenceExecutionIds.size >= 2)
        assertTrue(jniTel.generationCompletedAtMs >= jniTel.generationStartedAtMs)
        assertEquals("VALID_SCHEMA", jniTel.schemaValidationOutcome)
        assertEquals(FinalAssessmentProvenance.NATIVE_MODEL_AND_VERIFIED_EVIDENCE, jniTel.finalAssessmentProvenance)
        assertFalse(jniTel.fallbackInvoked)
        assertFalse(jniTel.rawStructuredResponseRedacted.contains("482910"))
        assertFalse(jniTel.rawStructuredResponseRedacted.contains("9811112222"))

        val jsonRoot = JSONObject(jniTrace.toStructuredJson())
        assertTrue(jsonRoot.has("perRequestInferenceTelemetry"))
        assertTrue(jsonRoot.getJSONObject("perRequestInferenceTelemetry").getBoolean("nativeExecutionVerifiedForRequest"))
        assertNotNull(jniTrace.deterministicBaselineAssessment)
        assertTrue(jsonRoot.has("deterministicBaseline"))

        // Verify multi-URL prompt surfaces ALL uninspected URLs and bare-host incident memory lookup works
        SgiGuardianRuntime.memorySystem.recordIncident(
            com.susagi.agent.memory.IncidentMemoryEntry(
                incidentId = "INC-BARE-HOST",
                createdAtMs = System.currentTimeMillis() - 10_000L,
                threatCategory = "BANK_KYC_IMPERSONATION",
                entities = setOf("sbi-kyc-check.example.top"),
                confirmedFindings = listOf("Prior spoofed SBI KYC domain"),
                protectiveActionsTaken = listOf("BLOCK_NAVIGATION"),
                resolutionStatus = "BLOCKED",
                sessionId = "prior-sess"
            )
        )
        val recalled = com.susagi.agent.tools.SecurityToolRegistry(memorySystem = SgiGuardianRuntime.memorySystem)
            .execute(ToolCall("t-mem", "retrieve_related_incidents", mapOf("query" to "sbi-kyc-check.example.top")), 0)
        assertEquals("1", recalled.facts["authorizedMemoryMatchCount"])
        val multiPrompt = com.susagi.agent.contracts.AgentPromptConstructor.buildStructuredAgentPrompt(
            AgentModelRequest(
                sessionId = "multi-url",
                iteration = 1,
                remainingStepBudget = 4,
                remainingToolCallBudget = 5,
                inputChannel = CanonicalInputType.MESSAGE,
                sanitizedObservation = "Check https://first-link.example.org/a and https://second-link.example.net/b",
                conversationContext = emptyList(),
                availableTools = emptyList(),
                registeredEvidence = emptyList(),
                previousToolResults = listOf(
                    com.susagi.agent.contracts.ToolResult(
                        callId = "c1",
                        toolId = "inspect_url",
                        succeeded = true,
                        status = com.susagi.agent.contracts.ToolResultStatus.CONFIRMED_OBSERVATION,
                        facts = mapOf("canonicalDestination" to "https://first-link.example.org/a")
                    )
                ),
                incidentMemoryHints = emptyList()
            ),
            ModelCapability("test", "1", ModelChatTemplate.QWEN2_CHATML, true, true, 2048, "test")
        )
        val unverifiedBlock = multiPrompt.userPayload.substringAfter("<unverified_artifacts>").substringBefore("</unverified_artifacts>")
        assertFalse(unverifiedBlock.contains("https://first-link.example.org/a"))
        assertTrue(unverifiedBlock.contains("https://second-link.example.net/b"))
        SgiGuardianRuntime.releaseResources()
    }

    @Test
    fun workstreamsABEF_verificationPredicate_multiUrlPathCoverage_typedMemory_andBenignChatIsolation() = runBlocking {
        SgiGuardianRuntime.releaseResources()

        // Workstream A: Mandatory fast-0 / scripted double must NOT count as genuine completed agentic investigation
        val scriptedOrch = GuardianAgentOrchestrator(
            modelClient = object : AgentModelClient {
                override val capability = ModelCapability("scripted-double", "1", ModelChatTemplate.QWEN2_CHATML, true, true, 2048, "kotlin_unit_test_stub")
                override fun currentStatus() = InferenceStatus.READY
                override suspend fun decideNextStep(request: AgentModelRequest) = AgentModelResponse(
                    status = InferenceStatus.READY,
                    decision = AgentDecision(
                        decisionType = AgentDecisionType.FINAL_ASSESSMENT,
                        threatCategories = emptyList(),
                        evidenceIds = request.registeredEvidence.map { it.evidenceId },
                        userExplanation = "ok"
                    ),
                    capability = capability,
                    rawOutput = """{"decision_type":"FINAL_ASSESSMENT"}""",
                    generatedTokenCount = 5
                )
            }
        )
        val scriptedTrace = scriptedOrch.investigate(
            SecurityObservation(
                sessionId = "ws-a-scripted",
                inputChannel = CanonicalInputType.MESSAGE,
                rawContent = "Meeting at 3pm today",
                authorizationContext = AuthorizationContext(explicitOwnerConsent = true, protectionSettingEnabled = true, inspectSubmittedContentAllowed = true)
            )
        )
        assertFalse(scriptedTrace.isAgenticVerified())
        assertEquals(
            com.susagi.agent.orchestration.AgenticVerificationClassification.SCRIPTED_OR_CONTROLLED_DOUBLE,
            scriptedTrace.inferenceTelemetry!!.verificationClassification
        )
        SgiGuardianRuntime.recordDirectInvestigationTrace(scriptedTrace)
        assertTrue(SgiGuardianRuntime.runtimeStatus.value.readinessStage != com.susagi.agent.orchestration.ModelReadinessStage.AGENTIC_INFERENCE_VERIFIED)

        // Workstream A: Immediate clarification by genuine hosted client -> GENUINE_CLARIFICATION_OR_ABSTENTION (not multi-step completed)
        val hostedClarifyOrch = GuardianAgentOrchestrator(
            modelClient = object : AgentModelClient {
                override val capability = ModelCapability("Qwen/Qwen2.5-1.5B-Instruct", "remote", ModelChatTemplate.QWEN2_CHATML, true, true, 4096, "remote-http-reference", originClassification = ModelOriginClassification.REMOTE_REFERENCE)
                override fun currentStatus() = InferenceStatus.READY
                override suspend fun decideNextStep(request: AgentModelRequest) = AgentModelResponse(
                    status = InferenceStatus.READY,
                    decision = AgentDecision(
                        decisionType = AgentDecisionType.REQUEST_CLARIFICATION,
                        evidenceIds = request.registeredEvidence.map { it.evidenceId },
                        clarificationQuestion = "Who sent this link?",
                        userExplanation = "Need sender context."
                    ),
                    capability = capability,
                    rawOutput = """{"decision_type":"REQUEST_CLARIFICATION"}""",
                    generatedTokenCount = 14
                )
            }
        )
        val clarifyTrace = hostedClarifyOrch.investigate(
            SecurityObservation(
                sessionId = "ws-a-clarify",
                inputChannel = CanonicalInputType.MESSAGE,
                rawContent = "Please check this",
                authorizationContext = AuthorizationContext(explicitOwnerConsent = true, protectionSettingEnabled = true, inspectSubmittedContentAllowed = true)
            )
        )
        assertEquals(
            com.susagi.agent.orchestration.AgenticVerificationClassification.GENUINE_CLARIFICATION_OR_ABSTENTION,
            clarifyTrace.inferenceTelemetry!!.verificationClassification
        )
        assertTrue(clarifyTrace.inferenceTelemetry!!.isGenuineModelExecution)
        assertFalse(clarifyTrace.isAgenticVerified())

        // Workstream B: Same hostname with different paths & failed URL tool must NEVER be conflated as inspected
        val sameHostPrompt = com.susagi.agent.contracts.AgentPromptConstructor.buildStructuredAgentPrompt(
            AgentModelRequest(
                sessionId = "ws-b-same-host",
                iteration = 2,
                remainingStepBudget = 3,
                remainingToolCallBudget = 4,
                inputChannel = CanonicalInputType.MESSAGE,
                sanitizedObservation = "Compare https://portal.example.org/info and https://portal.example.org/payload.apk and https://fail.example.net/broken",
                conversationContext = emptyList(),
                availableTools = emptyList(),
                registeredEvidence = emptyList(),
                previousToolResults = listOf(
                    com.susagi.agent.contracts.ToolResult(
                        callId = "c-domain",
                        toolId = "analyze_domain",
                        succeeded = true,
                        status = com.susagi.agent.contracts.ToolResultStatus.CONFIRMED_OBSERVATION,
                        facts = mapOf("normalizedHost" to "portal.example.org")
                    ),
                    com.susagi.agent.contracts.ToolResult(
                        callId = "c-info",
                        toolId = "inspect_url",
                        succeeded = true,
                        status = com.susagi.agent.contracts.ToolResultStatus.CONFIRMED_OBSERVATION,
                        facts = mapOf("canonicalDestination" to "https://portal.example.org/info")
                    ),
                    com.susagi.agent.contracts.ToolResult(
                        callId = "c-fail",
                        toolId = "inspect_url",
                        succeeded = false,
                        status = com.susagi.agent.contracts.ToolResultStatus.FAILED_OPERATION,
                        facts = mapOf("canonicalDestination" to "https://fail.example.net/broken"),
                        error = "TIMEOUT"
                    )
                ),
                incidentMemoryHints = emptyList()
            ),
            ModelCapability("test", "1", ModelChatTemplate.QWEN2_CHATML, true, true, 4096, "test")
        )
        val blockB = sameHostPrompt.userPayload.substringAfter("<unverified_artifacts>").substringBefore("</unverified_artifacts>")
        assertFalse(blockB.contains("https://portal.example.org/info"))
        assertTrue("Different path on same domain must still need inspect_url", blockB.contains("https://portal.example.org/payload.apk"))
        assertTrue("Failed URL must be flagged explicitly as failed, never as inspected", blockB.contains("https://fail.example.net/broken"))

        // Workstream E: Typed incident memory prevents substring / unrelated cross-contamination
        val mem = SgiGuardianRuntime.memorySystem
        mem.recordIncident(
            com.susagi.agent.memory.IncidentMemoryEntry(
                incidentId = "INC-WS-E-1",
                createdAtMs = System.currentTimeMillis(),
                threatCategory = "BANK_KYC_IMPERSONATION",
                entities = setOf("evil-portal.example.top", "scammer@ybl"),
                confirmedFindings = listOf("Prior spoofed portal"),
                protectiveActionsTaken = listOf("BLOCK_NAVIGATION"),
                resolutionStatus = "BLOCKED",
                sessionId = "s-prior-e"
            )
        )
        val unrelated = mem.retrieveAuthorizedRelatedIncidentsDetailed(
            queryEntities = setOf("https://safe-portal.example.org/view/42", "portal"),
            queryCategory = "GENERAL"
        )
        assertTrue("Unrelated 'portal' substring must NOT match evil-portal.example.top", unrelated.isEmpty())
        val related = mem.retrieveAuthorizedRelatedIncidentsDetailed(
            queryEntities = setOf("https://evil-portal.example.top/pan"),
            queryCategory = ""
        )
        assertEquals(1, related.size)
        assertEquals(com.susagi.agent.memory.SgiMemorySystem.IncidentMatchType.EXACT_DOMAIN_RELATIONSHIP, related.first().matchType)

        // Workstream F: Benign conversational queries do NOT route to security incident creation
        assertFalse(com.susagi.ui.assistant.shouldRouteAssistantQueryToSecurityInvestigation("Hello, how can I stay safe online?"))
        assertFalse(com.susagi.ui.assistant.shouldRouteAssistantQueryToSecurityInvestigation("What is two factor authentication?"))
        assertTrue(com.susagi.ui.assistant.shouldRouteAssistantQueryToSecurityInvestigation("Check https://sbi-kyc.example.top/pan now"))
        assertTrue(com.susagi.ui.assistant.shouldRouteAssistantQueryToSecurityInvestigation("Send urgent fee to scammer@ybl"))

        // Workstream A & B (Phase II): Prompt compactness under multi-URL load + strict truncation/malformed honesty
        assertFalse(com.susagi.agent.contracts.AgentResponseParser.containsCompleteDecisionJson("""{"decision_type":"FINAL_ASSESSMENT","user_explanation":"truncated..."""))
        assertTrue(
            com.susagi.agent.contracts.AgentResponseParser.parseDecision(
                rawText = """{"decision_type":"FINAL_ASSESSMENT","threat_categories":["phishing"],"evidence_ids":["EV-1"],"proposed_protective_action":["BLOCK_OR_DECLINE"],"user_explanation":"spoof"}"""
            ).isSuccess
        )
        assertTrue(
            com.susagi.agent.contracts.AgentResponseParser.parseDecision(
                rawText = """{"decision_type":"FINAL_ASSESSMENT","threat_categories":["phishing"],"user_explanation":"truncated"""
            ).isFailure
        )
        val multiUrlCompact = com.susagi.agent.contracts.AgentPromptConstructor.buildStructuredAgentPrompt(
            AgentModelRequest(
                sessionId = "compact-budget",
                iteration = 3,
                remainingStepBudget = 2,
                remainingToolCallBudget = 3,
                inputChannel = CanonicalInputType.MESSAGE,
                sanitizedObservation = "Urgent alert: https://a.example.top/pan and https://b.example.net/app.apk",
                conversationContext = listOf("turn 1 user msg", "turn 2 long history msg", "turn 3 older context"),
                availableTools = com.susagi.agent.tools.SecurityToolRegistry().definitions.values.toList(),
                registeredEvidence = listOf(
                    com.susagi.agent.contracts.RegisteredEvidence("ev-danger", "inspect_url", com.susagi.agent.contracts.ToolResultStatus.SUSPICIOUS_INDICATOR, "Spoofed PAN domain", "https://a.example.top/pan", com.susagi.agent.contracts.ThreatRelevance.DANGEROUS_THREAT_FLOOR, com.susagi.safety.Risk.HIGH),
                    com.susagi.agent.contracts.RegisteredEvidence("ev-info", "analyze_message", com.susagi.agent.contracts.ToolResultStatus.CONFIRMED_OBSERVATION, "Message length check", null, com.susagi.agent.contracts.ThreatRelevance.INFORMATIONAL_ONLY, com.susagi.safety.Risk.LOW)
                ),
                previousToolResults = emptyList(),
                incidentMemoryHints = listOf("[PRIOR_INCIDENT id=INC-1 cat=KYC]"),
                validationRetryFeedback = "Inspect https://b.example.net/app.apk first."
            ),
            ModelCapability("Qwen/Qwen2.5-1.5B-Instruct", "cpu", ModelChatTemplate.QWEN2_CHATML, true, true, 4096, "remote-http-reference", recommendedPromptBudgetTokens = 1536, maxOutputTokens = 280)
        )
        assertTrue("Prompt with all 10 tools + evidence must stay compact (< 1536 tokens, got ${multiUrlCompact.estimatedTokens})", multiUrlCompact.estimatedTokens < 1536)
        assertTrue("Dangerous evidence ID must survive compaction", multiUrlCompact.userPayload.contains("ev-danger"))
        assertTrue("Retry feedback must survive compaction", multiUrlCompact.userPayload.contains("Inspect https://b.example.net/app.apk first."))

        SgiGuardianRuntime.releaseResources()
    }
}
