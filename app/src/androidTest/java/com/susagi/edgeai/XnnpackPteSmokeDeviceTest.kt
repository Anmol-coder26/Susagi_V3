package com.susagi.edgeai

import android.os.Build
import android.test.InstrumentationTestCase
import android.util.Log
import com.susagi.agent.contracts.AgentPromptConstructor
import com.susagi.agent.contracts.ModelCapability
import com.susagi.agent.contracts.ModelChatTemplate
import kotlinx.coroutines.runBlocking
import org.junit.Test
import org.pytorch.executorch.EValue
import org.pytorch.executorch.Module
import org.pytorch.executorch.Tensor
import org.pytorch.executorch.extension.llm.LlmCallback
import org.pytorch.executorch.extension.llm.LlmModule
import java.io.File

/**
 * Verifies genuine C++ ExecuTorch 1.5.1 JNI execution (`libexecutorch.so`) of
 * pure-Python `XN01`-serialized XNNPACK `.pte` Qwen2 artifacts on Android.
 */
class XnnpackPteSmokeDeviceTest : InstrumentationTestCase() {

    private fun resolveSmokeDir(): File {
        val ctx = instrumentation.targetContext
        val candidates = listOf(
            File(ctx.filesDir, "models/xnn_smoke"),
            File(ctx.getExternalFilesDir(null), "models/xnn_smoke"),
            File("/data/local/tmp/susagi_xnn_smoke")
        )
        return candidates.firstOrNull {
            File(it, "tiny_8da4w.pte").exists() && File(it, "tokenizer.json").exists()
        } ?: error("Missing xnn_smoke test assets under ${candidates.joinToString { it.absolutePath }}")
    }

    @Test
    fun testModuleForward_nativeCxxXnnpack_succeeds() {
        val dir = resolveSmokeDir()
        val results = mutableListOf<String>()
        for (name in listOf("tiny_8da4w.pte", "tiny_8w.pte")) {
            val file = File(dir, name)
            assertTrue("Missing $name at ${file.absolutePath}", file.exists())
            val mod = Module.load(file.absolutePath, Module.LOAD_MODE_FILE)
            try {
                val methods = mod.getMethods().toSet()
                assertTrue("$name missing forward method; got $methods", "forward" in methods)
                assertTrue("$name missing get_bos_id method; got $methods", "get_bos_id" in methods)
                val bos = mod.execute("get_bos_id").first().toInt()
                assertEquals("Unexpected bos id in $name", 151643L, bos)

                val inputIds = Tensor.fromBlob(longArrayOf(151644L, 872L, 198L), longArrayOf(1L, 3L))
                val cachePos = Tensor.fromBlob(longArrayOf(0L, 1L, 2L), longArrayOf(3L))
                val out = mod.execute("forward", EValue.from(inputIds), EValue.from(cachePos))
                assertTrue("$name forward returned no EValues", out.isNotEmpty())
                val logitsTensor = out[0].toTensor()
                val shape = logitsTensor.shape()
                assertEquals("Logits rank mismatch for $name", 3, shape.size)
                assertEquals("Vocab dim mismatch for $name", 151936L, shape[2])
                val logits = logitsTensor.dataAsFloatArray
                assertTrue("$name logits must be finite", logits.take(64).all { v -> v.isFinite() })
                results.add("$name:abi=${Build.SUPPORTED_ABIS.firstOrNull()}:shape=${shape.joinToString("x")}:l0=${logits[0]}")
                Log.i("XnnpackPteSmoke", "Module.forward verified: ${results.last()}")
            } finally {
                mod.destroy()
            }
        }
        assertEquals(2, results.size)
    }

    @Test
    fun testLlmModule_nativeCxxGenerate_andExecuTorchEngine() {
        val dir = resolveSmokeDir()
        val tokenizer = File(dir, "tokenizer.json")
        for (name in listOf("tiny_8da4w.pte", "tiny_8w.pte")) {
            val pte = File(dir, name)
            val llm = LlmModule(pte.absolutePath, tokenizer.absolutePath, 0.0f)
            try {
                llm.load()
                val tokens = mutableListOf<String>()
                var stats = ""
                var errMsg: String? = null
                val prompt = "<|im_start|>user\nVerify alert<|im_end|>\n<|im_start|>assistant\n"
                llm.generate(
                    prompt,
                    24,
                    object : LlmCallback {
                        override fun onResult(result: String) {
                            tokens.add(result)
                        }

                        override fun onStats(result: String) {
                            stats = result
                        }

                        override fun onError(code: Int, error: String) {
                            errMsg = "code=$code:$error"
                        }
                    },
                    false
                )
                Log.i("XnnpackPteSmoke", "LlmModule($name) t1 tokens=${tokens.size} err=$errMsg stats=$stats raw=${tokens.joinToString("")}")
                assertNull("LlmModule($name) reported error: $errMsg", errMsg)
                assertTrue("LlmModule($name) must produce at least 1 token", tokens.isNotEmpty())
                llm.resetContext()

                val tokens2 = mutableListOf<String>()
                var stats2 = ""
                llm.generate(
                    "<|im_start|>user\nSecond turn<|im_end|>\n<|im_start|>assistant\n",
                    24,
                    object : LlmCallback {
                        override fun onResult(result: String) {
                            tokens2.add(result)
                        }

                        override fun onStats(result: String) {
                            stats2 = result
                        }

                        override fun onError(code: Int, error: String) {
                            errMsg = "turn2:code=$code:$error"
                        }
                    },
                    false
                )
                Log.i("XnnpackPteSmoke", "LlmModule($name) t2 tokens=${tokens2.size} err=$errMsg stats=$stats2")
                assertNull("LlmModule($name) turn 2 error: $errMsg", errMsg)
                assertTrue("LlmModule($name) turn 2 must produce tokens", tokens2.isNotEmpty())
            } finally {
                llm.close()
            }
        }

        // Also verify SuSagi's own ModelManager + ExecuTorchLlamaEngine wrapper on tiny_8da4w.pte
        val ctx = instrumentation.targetContext
        val isolatedModelsDir = File(ctx.filesDir, "models_xnn_smoke_engine").apply {
            deleteRecursively()
            mkdirs()
        }
        val pteDest = File(isolatedModelsDir, "qwen2_5_1_5b_sgi_xnnpack.pte")
        val tokDest = File(isolatedModelsDir, "tokenizer.json")
        File(dir, "tiny_8da4w.pte").copyTo(pteDest, overwrite = true)
        tokenizer.copyTo(tokDest, overwrite = true)
        fun sha(f: File): String {
            val d = java.security.MessageDigest.getInstance("SHA-256")
            f.inputStream().buffered().use { inp ->
                val b = ByteArray(65536)
                while (true) {
                    val n = inp.read(b)
                    if (n <= 0) break
                    d.update(b, 0, n)
                }
            }
            return d.digest().joinToString("") { "%02x".format(it) }
        }
        val manifestJson = org.json.JSONObject().apply {
            put("deployment_status", "VALIDATED_DEPLOYMENT_CANDIDATE")
            put("model_id", "qwen2.5-tiny-smoke-xnnpack")
            put("base_model_revision", "test-smoke")
            put("adapter_revision", "test-smoke")
            put("dataset_fingerprint", "test-smoke")
            put("tokenizer", "tokenizer.json")
            put("tokenizer_format", "HF_JSON")
            put("tokenizer_sha256", sha(tokDest))
            put("quantization", "8da4w_8w_xnnpack")
            put("target_runtime", "ExecuTorch")
            put("runtime_version", "1.5.1")
            put("target_abi", Build.SUPPORTED_ABIS.firstOrNull() ?: "x86_64")
            put("context_limit", 1024)
            put("expected_memory_mb", 512)
            put("artifact_size", pteDest.length())
            put("artifact_sha256", sha(pteDest))
            put("license", "apache-2.0")
            put("chat_template", "QWEN2_CHATML")
        }.toString(2)
        File(isolatedModelsDir, ModelManager.ACTIVE_HANDOVER_MANIFEST_NAME).writeText(manifestJson)
        val mm = ModelManager(ctx, overrideModelsDir = isolatedModelsDir)
        val engine = ExecuTorchLlamaEngine(ctx, mm)
        try {
            assertTrue("ExecuTorchLlamaEngine.tryInitialize must succeed on XN01 .pte", engine.tryInitialize())
            assertTrue("ExecuTorchLlamaEngine.isRealNativeJniActive must be true", engine.isRealNativeJniActive)
            val rawPrompt = "<|im_start|>system\nSecurity agent<|im_end|>\n<|im_start|>user\nTest<|im_end|>\n<|im_start|>assistant\n"
            val res = runBlocking {
                engine.generateRawInference(prompt = rawPrompt, maxSeqLen = 64, stopOnBalancedJson = false)
            }
            Log.i(
                "XnnpackPteSmoke",
                "Engine native JNI=${res.isRealHardwareJni} modelLoaded=${res.isModelLoaded} tokens=${res.tokensGenerated} ttft=${res.timeToFirstTokenMs}ms total=${res.totalLatencyMs}ms src=${res.analysisSource} err=${res.error}"
            )
            assertTrue("isRealHardwareJni must be true", res.isRealHardwareJni)
            assertTrue("Must execute on real LLAMA_EXECUTORCH or produce JNI inference (${res.error})", res.error?.contains("ExecuTorch runtime error") != true)
        } finally {
            engine.close()
            isolatedModelsDir.deleteRecursively()
        }
    }
}
