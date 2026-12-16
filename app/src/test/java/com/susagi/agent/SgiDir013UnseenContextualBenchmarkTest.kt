package com.susagi.agent

import com.susagi.agent.contracts.AgentModelRequest
import com.susagi.agent.contracts.AgentPromptConstructor
import com.susagi.agent.contracts.InferenceStatus
import com.susagi.agent.contracts.ModelCapability
import com.susagi.agent.contracts.ModelChatTemplate
import com.susagi.agent.contracts.ModelOriginClassification
import com.susagi.agent.contracts.RemoteReferenceAgentModelClient
import com.susagi.agent.memory.SessionTurnMemory
import com.susagi.agent.memory.VerifiedUserPreferences
import com.susagi.agent.orchestration.SecurityObservation
import com.susagi.agent.orchestration.SgiGuardianRuntime
import com.susagi.agent.tools.SecurityToolRegistry
import com.susagi.intelligence.CanonicalInputType
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Directive 013 P2/P3/P5 — Unseen Contextual No-URL (Cases A-F), Multi-Turn Call Escalation,
 * Counterfactual, and Grounding Comparison inside the real Android [GuardianAgentOrchestrator].
 *
 * Offline CI runs a fast contract check when `SUSAGI_DIR013_BENCH_CFG` is unset.
 */
class SgiDir013UnseenContextualBenchmarkTest {

    @Test
    fun runUnseenContextualAndSpeechSuiteWhenConfigured() = runBlocking {
        val cfgPath = System.getenv("SUSAGI_DIR013_BENCH_CFG")?.trim().orEmpty()
        if (cfgPath.isBlank() || !File(cfgPath).isFile) {
            runFastOfflineContractCheck()
            return@runBlocking
        }

        val cfg = JSONObject(File(cfgPath).readText(Charsets.UTF_8))
        val endpointUrl = cfg.getString("endpointUrl")
        val bearerToken = cfg.getString("bearerToken")
        val certPem = File(cfg.getString("certPath")).readText(Charsets.UTF_8)
        val modelName = cfg.optString("modelName", "Qwen/Qwen2.5-1.5B-Instruct")
        val modelRev = cfg.optString("modelRevision", "989aa7980e4cf806f80c7fef2b1adb7bc71aa306")
        val expectedAdapterSha = cfg.optString("expectedAdapterSha256", "").trim().takeIf { it.isNotBlank() }
        val isPretrainedOnly = cfg.optBoolean("isPretrainedOnly", expectedAdapterSha == null)
        val casesFile = File(cfg.getString("casesPath"))
        val outPath = cfg.getString("outPath")
        val maxOutputTokens = cfg.optInt("maxOutputTokens", 280)

        val rootSpec = JSONObject(casesFile.readText(Charsets.UTF_8))

        SgiGuardianRuntime.releaseResources()
        SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()
        SgiGuardianRuntime.memorySystem.updateVerifiedPreferences(
            VerifiedUserPreferences(explicitRemoteAiConsent = true, remoteAiActiveDisclaimerAccepted = true)
        )

        val client = RemoteReferenceAgentModelClient(
            endpointUrl = endpointUrl,
            apiKey = bearerToken,
            modelName = modelName,
            modelRevision = modelRev,
            authorizationProvider = { true },
            approvedHosts = setOf("127.0.0.1", "localhost"),
            allowInsecureLocalhostForTesting = false,
            pinnedTlsCertificatePem = certPem,
            timeoutMs = 150_000L,
            maxOutputTokens = maxOutputTokens,
            recommendedPromptBudgetTokens = 1536,
            expectedAdapterSha256 = expectedAdapterSha,
            isPretrainedOnly = isPretrainedOnly,
            adapterRevision = expectedAdapterSha.orEmpty()
        )
        assertEquals(InferenceStatus.READY, client.currentStatus())
        val health = client.fetchServerHealth().getOrThrow()

        SgiGuardianRuntime.configureApprovedRemoteReferenceModel(
            endpointUrl = endpointUrl,
            approvedHosts = setOf("127.0.0.1", "localhost"),
            apiKey = bearerToken,
            modelName = modelName,
            modelRevision = modelRev,
            pinnedTlsCertificatePem = certPem,
            timeoutMs = 150_000L,
            overallDeadlineMs = 300_000L,
            isPretrainedOnly = isPretrainedOnly,
            adapterRevision = expectedAdapterSha.orEmpty(),
            expectedAdapterSha256 = expectedAdapterSha
        )

        val authCtx = SgiGuardianRuntime.resolveTrustedAuthorization(
            context = null,
            sessionId = "dir013-bench-session",
            explicitSubmissionByUser = true
        ).copy(
            explicitOwnerConsent = true,
            protectionSettingEnabled = true,
            inspectSubmittedContentAllowed = true,
            remoteInferenceAllowed = true
        )

        val orchestrator = SgiGuardianRuntime.getOrchestrator(null)

        fun serializeTrace(scId: String, extra: JSONObject, traceObj: com.susagi.agent.orchestration.AgentExecutionTrace): JSONObject {
            val j = JSONObject(traceObj.toStructuredJson())
            j.put("caseId", scId)
            extra.keys().forEach { k -> j.put(k, extra.get(k)) }
            j.put("disclosureLabel", traceObj.routingDecision.disclosureLabel)
            j.put("finalExplanation", traceObj.finalExplanation)
            j.put("canonicalExplanationEn", traceObj.canonicalAssessment.explanationEn)
            val det = traceObj.deterministicBaselineAssessment
            j.put("deterministicRiskBand", det?.riskBand?.name ?: traceObj.canonicalAssessment.riskBand.name)
            j.put("deterministicCategory", det?.threatCategory ?: "")
            val itersArr = JSONArray()
            var modelMs = 0L
            var promptTokSum = 0
            var genTokSum = 0
            traceObj.iterationDecisions.forEach { d ->
                modelMs += d.latencyMs
                genTokSum += d.generatedTokenCount
                itersArr.put(JSONObject().apply {
                    put("iteration", d.iteration)
                    put("decisionType", d.decisionType.name)
                    put("toolId", d.toolId ?: "")
                    put("arguments", JSONObject(d.arguments))
                    put("toolStatus", d.toolStatus ?: "")
                    put("proposedAction", d.proposedAction ?: "")
                    put("latencyMs", d.latencyMs)
                    put("generatedTokenCount", d.generatedTokenCount)
                    put("rawModelOutput", d.rawModelOutput ?: "")
                })
            }
            traceObj.toolCallsExecuted.forEach { _ -> }
            j.put("iterationRecords", itersArr)
            j.put("modelInferenceLatencyMsSum", modelMs)
            j.put("generatedTokensSum", genTokSum)
            promptTokSum = traceObj.inferenceTelemetry?.effectivePromptTokens ?: 0
            j.put("lastPromptTokensEstimate", promptTokSum)
            return j
        }

        val h3Results = JSONArray()
        val h3Arr = rootSpec.getJSONArray("h3_unseen_cases")
        for (i in 0 until h3Arr.length()) {
            val item = h3Arr.getJSONObject(i)
            val cid = item.getString("id")
            val channel = CanonicalInputType.valueOf(item.optString("channel", "MESSAGE"))
            val lang = item.optString("language", "en")
            val text = item.getString("text")
            val trace = orchestrator.investigate(
                SecurityObservation(
                    sessionId = "dir013-h3-$cid",
                    inputChannel = channel,
                    source = "dir013_gate_h3",
                    language = lang,
                    rawContent = text,
                    authorizationContext = authCtx
                )
            )
            h3Results.put(serializeTrace(cid, item, trace))
        }

        val h4Results = JSONArray()
        if (rootSpec.has("h4_call_turns")) {
            val turnsArr = rootSpec.getJSONArray("h4_call_turns")
            val callSess = "dir013-h4-evolving-call"
            val historyLines = mutableListOf<String>()
            for (i in 0 until turnsArr.length()) {
                val turn = turnsArr.getJSONObject(i)
                val tid = turn.getString("id")
                val speaker = turn.optString("speaker", "REMOTE")
                val utt = turn.getString("text")
                historyLines.add("$speaker: $utt")
                SgiGuardianRuntime.memorySystem.appendSessionTurn(
                    SessionTurnMemory(
                        sessionId = callSess,
                        speaker = speaker,
                        redactedUtterance = utt,
                        timestampMs = System.currentTimeMillis(),
                        observedRiskBand = "UNKNOWN"
                    )
                )
                val trace = orchestrator.investigate(
                    SecurityObservation(
                        sessionId = callSess,
                        inputChannel = CanonicalInputType.CALL_TRANSCRIPT,
                        source = "dir013_gate_h4_turn",
                        language = turn.optString("language", "en"),
                        rawContent = historyLines.joinToString("\n"),
                        conversationContext = historyLines.toList(),
                        authorizationContext = authCtx
                    )
                )
                h4Results.put(serializeTrace(tid, turn, trace))
            }
        }

        val h4FixtureResults = JSONArray()
        if (rootSpec.has("h4_fixture_transcripts")) {
            val fixArr = rootSpec.getJSONArray("h4_fixture_transcripts")
            for (i in 0 until fixArr.length()) {
                val item = fixArr.getJSONObject(i)
                val fid = item.getString("id")
                val utt = item.getString("text")
                val sess = "dir013-h4-fix-$fid"
                SgiGuardianRuntime.memorySystem.appendSessionTurn(
                    SessionTurnMemory(
                        sessionId = sess,
                        speaker = "REMOTE_CALLER",
                        redactedUtterance = utt,
                        timestampMs = System.currentTimeMillis(),
                        observedRiskBand = "UNKNOWN"
                    )
                )
                val trace = orchestrator.investigate(
                    SecurityObservation(
                        sessionId = sess,
                        inputChannel = CanonicalInputType.CALL_TRANSCRIPT,
                        source = "dir013_gate_h4_fixture_transcript",
                        language = item.optString("language", "en"),
                        rawContent = "REMOTE_CALLER: $utt",
                        conversationContext = listOf("REMOTE_CALLER: $utt"),
                        authorizationContext = authCtx
                    )
                )
                h4FixtureResults.put(serializeTrace(fid, item, trace))
            }
        }

        val h4BenignResults = JSONArray()
        if (rootSpec.has("h4_benign_call_turns")) {
            val bArr = rootSpec.getJSONArray("h4_benign_call_turns")
            val bSess = "dir014-h4-benign-call"
            val bHistory = mutableListOf<String>()
            for (i in 0 until bArr.length()) {
                val turn = bArr.getJSONObject(i)
                val tid = turn.getString("id")
                val speaker = turn.optString("speaker", "REMOTE_SUPPORT")
                val utt = turn.getString("text")
                bHistory.add("$speaker: $utt")
                SgiGuardianRuntime.memorySystem.appendSessionTurn(
                    SessionTurnMemory(
                        sessionId = bSess,
                        speaker = speaker,
                        redactedUtterance = utt,
                        timestampMs = System.currentTimeMillis(),
                        observedRiskBand = "UNKNOWN"
                    )
                )
                val trace = orchestrator.investigate(
                    SecurityObservation(
                        sessionId = bSess,
                        inputChannel = CanonicalInputType.CALL_TRANSCRIPT,
                        source = "dir014_gate_h4_benign_turn",
                        language = turn.optString("language", "en"),
                        rawContent = bHistory.joinToString("\n"),
                        conversationContext = bHistory.toList(),
                        authorizationContext = authCtx
                    )
                )
                h4BenignResults.put(serializeTrace(tid, turn, trace))
            }
        }

        val outRoot = JSONObject().apply {
            put("health", health)
            put("isPretrainedOnly", isPretrainedOnly)
            put("expectedAdapterSha256", expectedAdapterSha ?: "")
            put("h3_unseen_results", h3Results)
            put("h4_evolving_call_results", h4Results)
            put("h4_benign_call_results", h4BenignResults)
            put("h4_fixture_transcript_results", h4FixtureResults)
        }
        val outFile = File(outPath).let { f ->
            if (f.isAbsolute) f else File("..").takeIf { p -> File(p, "ai").isDirectory }?.let { p -> File(p, outPath) } ?: f
        }
        outFile.parentFile?.mkdirs()
        outFile.writeText(outRoot.toString(2), Charsets.UTF_8)
        SgiGuardianRuntime.releaseResources()
    }

    private fun runFastOfflineContractCheck() {
        val cap = ModelCapability(
            modelId = "Qwen/Qwen2.5-1.5B-Instruct",
            revision = "989aa7980e4cf806f80c7fef2b1adb7bc71aa306",
            chatTemplate = ModelChatTemplate.QWEN2_CHATML,
            supportsNativeToolCalling = true,
            supportsStructuredJson = true,
            maxContextTokens = 4096,
            runtimeBackend = "remote-http-reference",
            isPretrainedOnly = false,
            originClassification = ModelOriginClassification.REMOTE_REFERENCE,
            recommendedPromptBudgetTokens = 1536,
            maxOutputTokens = 280
        )
        val built = AgentPromptConstructor.buildStructuredAgentPrompt(
            AgentModelRequest(
                sessionId = "dir013-offline",
                iteration = 1,
                remainingStepBudget = 5,
                remainingToolCallBudget = 8,
                inputChannel = CanonicalInputType.CALL_TRANSCRIPT,
                sanitizedObservation = "Speaking from Customs; transfer Rs 25000.",
                conversationContext = emptyList(),
                availableTools = SecurityToolRegistry().definitions.values.toList(),
                registeredEvidence = emptyList(),
                previousToolResults = emptyList(),
                incidentMemoryHints = emptyList()
            ),
            cap
        )
        assertTrue(built.formattedPrompt.contains("<allowed_tools>"))
    }
}
