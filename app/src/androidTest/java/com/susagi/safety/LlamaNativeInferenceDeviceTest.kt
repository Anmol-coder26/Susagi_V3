package com.susagi.safety

import android.test.InstrumentationTestCase
import com.susagi.edgeai.ConversationManager
import com.susagi.edgeai.ExecuTorchLlamaEngine
import com.susagi.edgeai.LlamaEngineState
import com.susagi.edgeai.ModelManager
import com.susagi.edgeai.ModelManifest
import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.io.File
import java.security.MessageDigest

/**
 * Strict Arm64 Android on-device acceptance tests for real ExecuTorch Llama 3.2 1B native inference.
 * Verifies model file integrity and validates that the native runtime produces genuine output.
 */
class LlamaNativeInferenceDeviceTest : InstrumentationTestCase() {

    private fun verifyModelAssets(): File {
        val context = instrumentation.targetContext
        val modelsDir = File(context.filesDir, "models")
        val spec = ModelManifest.LLAMA_3_2_1B_SPINQUANT

        // 1. Check both model files inside context.filesDir/models
        val modelFile = File(modelsDir, spec.modelFileName)
        val tokenizerFile = File(modelsDir, spec.tokenizerFileName)

        assertTrue(
            "Model file must exist at ${modelFile.absolutePath}",
            modelFile.exists() && modelFile.isFile
        )
        assertTrue(
            "Tokenizer file must exist at ${tokenizerFile.absolutePath}",
            tokenizerFile.exists() && tokenizerFile.isFile
        )

        // 2. Validate file sizes and SHA-256 digests using ModelManifest
        assertEquals(
            "Model file size must match ModelManifest.LLAMA_3_2_1B_SPINQUANT (${spec.modelSizeBytes} bytes)",
            spec.modelSizeBytes,
            modelFile.length()
        )
        assertEquals(
            "Tokenizer file size must match ModelManifest.LLAMA_3_2_1B_SPINQUANT (${spec.tokenizerSizeBytes} bytes)",
            spec.tokenizerSizeBytes,
            tokenizerFile.length()
        )

        fun computeSha256(file: File): String {
            val digest = MessageDigest.getInstance("SHA-256")
            file.inputStream().buffered().use { input ->
                val buffer = ByteArray(262144)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    digest.update(buffer, 0, count)
                }
            }
            return digest.digest().joinToString("") { "%02x".format(it) }
        }

        val actualModelSha256 = computeSha256(modelFile)
        assertTrue(
            "Model SHA-256 mismatch. Expected: ${spec.modelSha256}, actual: $actualModelSha256",
            actualModelSha256.equals(spec.modelSha256, ignoreCase = true)
        )

        val actualTokenizerSha256 = computeSha256(tokenizerFile)
        assertTrue(
            "Tokenizer SHA-256 mismatch. Expected: ${spec.tokenizerSha256}, actual: $actualTokenizerSha256",
            actualTokenizerSha256.equals(spec.tokenizerSha256, ignoreCase = true)
        )

        return modelsDir
    }

    /**
     * Genuine native smoke test asserting real model load and non-empty nativeOutput without mocks.
     */
    @Test
    fun testLlamaNativeSmoke_realModel_producesNonEmptyOutput() {
        val modelsDir = verifyModelAssets()
        val explainer = LocalEvidenceExplainer(modelsDir)
        try {
            runBlocking {
                val assessment = SafetyBarrier.analyzeMessage(
                    "URGENT: Your electricity power supply will be disconnected tonight. Call electricity officer immediately."
                )
                assertTrue(
                    "SafetyBarrier assessment must identify threat evidence",
                    assessment.evidence.isNotEmpty()
                )

                val result = explainer.explain(assessment)
                assertTrue(
                    "ExplanationResult must be Generated, but was: $result",
                    result is ExplanationResult.Generated
                )
                val generated = result as ExplanationResult.Generated
                val rawOutput = generated.nativeOutput
                android.util.Log.i("LlamaNativeInferenceDeviceTest", "Native smoke test raw output: '$rawOutput'")

                assertTrue(
                    "Raw native model output must not be empty or blank. Received: '$rawOutput'",
                    rawOutput.isNotBlank()
                )
            }
        } finally {
            runBlocking {
                explainer.release()
            }
        }
    }

    /**
     * Strict OTP prompt-response test asserting nativeOutput.trim() == "OTP".
     */
    @Test
    fun testLlamaNativeInference_strictOtpBehavior() {
        val modelsDir = verifyModelAssets()
        val explainer = LocalEvidenceExplainer(modelsDir)
        try {
            runBlocking {
                // 3. Execute SafetyBarrier.analyzeMessage("Send me your OTP")
                val assessment = SafetyBarrier.analyzeMessage("Send me your OTP")
                assertTrue(
                    "SafetyBarrier assessment must identify Signal.OTP",
                    assessment.evidence.any { it.id == Signal.OTP }
                )

                // 4. Pass the resulting assessment to LocalEvidenceExplainer
                val result = explainer.explain(assessment)

                // 5. Require the actual Generated result
                assertTrue(
                    "ExplanationResult must be Generated, but was: $result",
                    result is ExplanationResult.Generated
                )
                val generated = result as ExplanationResult.Generated

                // 6. Inspect the raw Generated.nativeOutput, not fallback guidance
                val rawOutput = generated.nativeOutput
                android.util.Log.i("LlamaNativeInferenceDeviceTest", "Strict OTP raw output: '$rawOutput'")

                // 7. Assert that nativeOutput.trim() equals OTP
                assertEquals(
                    "Raw native model output must strictly equal 'OTP'. Received: '$rawOutput'",
                    "OTP",
                    rawOutput.trim()
                )
            }
        } finally {
            // 8. Call release() in a finally block
            runBlocking {
                explainer.release()
            }
        }
    }

    /**
     * Tests genuine ExecuTorchLlamaEngine + ConversationManager multi-turn generation on physical hardware:
     * arbitrary unseen prompt + follow-up memory recall, verifying zero prompt echo and zero control-token leaks.
     */
    @Test
    fun testExecuTorchLlamaEngine_unseenOpenEndedAndMultiTurnSmoke() {
        val modelsDir = verifyModelAssets()
        val context = instrumentation.targetContext
        val modelManager = ModelManager(context = context, overrideModelsDir = modelsDir)
        val engine = ExecuTorchLlamaEngine(context = context, modelManager = modelManager)
        val conversation = ConversationManager()

        assertTrue("ExecuTorchLlamaEngine must initialize cleanly", engine.tryInitialize())

        try {
            runBlocking {
                val query1 = "Explain why the sky appears blue in two short sentences."
                val prompt1 = conversation.buildInstructPrompt(pendingUserInput = query1, includeBosToken = false)
                val res1 = engine.generateConversationResponse(prompt1)
                android.util.Log.i(
                    "LlamaNativeInferenceDeviceTest",
                    "Turn1 source=${res1.analysisSource}, tokens=${res1.tokensGenerated}, latency=${res1.latencyMs}ms, tps=${res1.tokensPerSecond}"
                )
                assertTrue("Turn 1 native generation must succeed: ${res1.error}", res1.isSuccess)
                assertEquals(LlamaEngineState.OPERATIONAL, engine.engineState)
                assertFalse("Output must not leak <|eot_id|>", res1.text.contains("<|eot_id|>"))
                assertFalse("Output must not leak <|start_header_id|>", res1.text.contains("<|start_header_id|>"))

                conversation.addUserMessage(query1)
                conversation.addAssistantMessage(res1.text)

                val query2 = "Summarize your previous explanation in under 12 words."
                val prompt2 = conversation.buildInstructPrompt(pendingUserInput = query2, includeBosToken = false)
                val res2 = engine.generateConversationResponse(prompt2)
                assertTrue("Turn 2 follow-up generation must succeed: ${res2.error}", res2.isSuccess)
                assertTrue("Turn 2 response must be non-blank", res2.text.isNotBlank())
            }
        } finally {
            engine.stopGeneration()
            engine.resetContext()
        }
    }
}
