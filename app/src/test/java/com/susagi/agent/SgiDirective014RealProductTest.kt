package com.susagi.agent

import com.susagi.agent.contracts.EdgeInferenceAgentModelAdapter
import com.susagi.agent.contracts.InferenceStatus
import com.susagi.agent.contracts.ModelChatTemplate
import com.susagi.agent.contracts.ModelOriginClassification
import com.susagi.agent.contracts.RemoteReferenceAgentModelClient
import com.susagi.agent.orchestration.GuardianOperatingMode
import com.susagi.agent.orchestration.SgiGuardianRuntime
import com.susagi.agent.policy.AuthorizationContext
import com.susagi.edgeai.ExecuTorchLlamaEngine
import com.susagi.edgeai.ManifestActivationStatus
import com.susagi.edgeai.ModelHandoverVerifier
import com.susagi.edgeai.ModelManager
import com.susagi.edgeai.NativeLlmRuntimeBackend
import com.susagi.intelligence.CanonicalInputType
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.net.ServerSocket
import java.security.MessageDigest

/**
 * Directive 014 Phase 1 & 5 verification:
 * - 9-state ModelManager lifecycle & fail-closed SHA-256 verification before activation
 * - Mode A (Native On-Device, offline, zero Bearer token) vs Mode B (Hosted Research TLS) separation
 * - Handover manifest compatibility for 8w_linear_emb8w and specialized vs pretrained provenance
 */
class SgiDirective014RealProductTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private fun createEt12Binary(file: File, totalSize: Int = 4096, fill: Byte = 0x2A): File {
        val bytes = ByteArray(totalSize) { fill }
        bytes[0] = 8
        bytes[1] = 0
        bytes[2] = 0
        bytes[3] = 0
        bytes[4] = 'E'.code.toByte()
        bytes[5] = 'T'.code.toByte()
        bytes[6] = '1'.code.toByte()
        bytes[7] = '2'.code.toByte()
        file.writeBytes(bytes)
        return file
    }

    private fun createValidJsonTokenizer(file: File): File {
        val content = """{"version":"1.0","model":{"type":"BPE","vocab":{"hello":0,"world":1}}}"""
        file.writeText(content + " ".repeat((1200 - content.length).coerceAtLeast(100)))
        return file
    }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    @Test
    fun test9StateLifecycleAndFailClosedCorruptPteRejection() = runBlocking {
        val modelsDir = tempFolder.newFolder("d014_models")
        val stagingDir = tempFolder.newFolder("d014_staging")
        val mgr = ModelManager(context = null, overrideModelsDir = modelsDir)

        assertEquals(ModelManager.ModelLifecycleState.NOT_INSTALLED, mgr.getLifecycleState())

        val stagedPte = createEt12Binary(File(stagingDir, "qwen2_5_1_5b_v33_8w_emb8w_xnnpack.pte"), 4096)
        val stagedTok = createValidJsonTokenizer(File(stagingDir, "tokenizer.json"))
        val pteSha = sha256(stagedPte.readBytes())
        val tokSha = sha256(stagedTok.readBytes())

        val validManifest = """
            {
              "manifest_schema_version": "sgi_model_handover_v1.1",
              "deployment_status": "VERIFIED_CANDIDATE",
              "recommended_primary_candidate": {
                "model_id": "qwen2.5-1.5b-qlora-v33-dir011",
                "base_model_revision": "Qwen/Qwen2.5-1.5B-Instruct",
                "adapter_revision": "${SgiGuardianRuntime.APPROVED_V33_ADAPTER_SHA256}",
                "dataset_fingerprint": "62bd83f85373dbda941566e4c3a185d902b44e14f9585ada63085f6d05127d7a",
                "tokenizer": "tokenizer.json",
                "tokenizer_revision": "Qwen2.5-1.5B-Instruct-tok-v1",
                "is_specialized_model": true,
                "tokenizer_format": "HF_JSON",
                "tokenizer_sha256": "$tokSha",
                "chat_template": "QWEN2_CHATML",
                "tool_call_format": "AgentResponseParser",
                "quantization": "8w_linear_emb8w-XNNPACK",
                "target_runtime": "executorch-android-1.5.1",
                "runtime_version": "1.5.1",
                "target_abi": "arm64-v8a",
                "compatible_abis": ["arm64-v8a", "x86_64"],
                "context_limit": 2048,
                "expected_memory_mb": 1400,
                "artifact_size_bytes": 4096,
                "artifact_sha256": "$pteSha",
                "license": "apache-2.0",
                "approved_artifact_location": "https://example.invalid/v33.pte",
                "structured_output_verified": true
              }
            }
        """.trimIndent()

        val report = mgr.verifyAndStageHandoverCandidate(
            manifestJson = validManifest,
            sourceArtifact = stagedPte,
            targetFilename = "qwen2_5_1_5b_v33_8w_emb8w_xnnpack.pte",
            supportedAbis = listOf("arm64-v8a"),
            sourceTokenizer = stagedTok,
            availableRamMb = 4096L
        )
        assertEquals(ManifestActivationStatus.VERIFIED_FOR_ACTIVATION, report.status)
        assertEquals(ModelManager.ModelLifecycleState.READY, mgr.getLifecycleState())
        assertTrue(mgr.resolveActiveModelCapability().isSpecializedModel)

        // Newer manifest digest available triggers UPDATE_AVAILABLE
        val updateManifest = validManifest.replace(pteSha, "f".repeat(64))
        assertEquals(ModelManager.ModelLifecycleState.UPDATE_AVAILABLE, mgr.checkForManifestUpdate(updateManifest))

        // Corrupt staged .pte in-place -> fail-closed FAILED + ExecuTorchLlamaEngine refuses to initialize
        createEt12Binary(mgr.modelFile, 4096, fill = 0x55)
        val engine = ExecuTorchLlamaEngine(context = null, modelManager = mgr)
        assertFalse("Corrupted SHA-256 .pte must fail closed before load", engine.tryInitialize())
        assertEquals(ModelManager.ModelLifecycleState.FAILED, mgr.getLifecycleState())
        assertEquals(ModelManager.ModelLifecycleState.FAILED, engine.getLifecycleState())
        assertNotNull(mgr.lastLifecycleError)
        assertTrue(mgr.lastLifecycleError!!.contains("SHA-256", ignoreCase = true))
    }

    @Test
    fun testPretrainedVsSpecializedProvenanceFromHandoverManifest() {
        val dir = tempFolder.newFolder("d014_prov")
        val pte = createEt12Binary(File(dir, "model.pte"), 4096)
        val tok = createValidJsonTokenizer(File(dir, "tokenizer.json"))
        val pteSha = sha256(pte.readBytes())
        val tokSha = sha256(tok.readBytes())

        val pretrainedManifest = """
            {
              "manifest_schema_version": "sgi_model_handover_v1.1",
              "deployment_status": "RESEARCH_REFERENCE_XNNPACK_EMULATOR",
              "recommended_primary_candidate": {
                "model_id": "Qwen/Qwen2.5-0.5B-Instruct-XNNPACK-8w-Reference",
                "base_model_revision": "Qwen/Qwen2.5-0.5B-Instruct",
                "adapter_revision": "NONE_PRETRAINED_BASE",
                "dataset_fingerprint": "PRETRAINED_BASE_NO_SFT",
                "tokenizer": "tokenizer.json",
                "tokenizer_revision": "Qwen2.5-0.5B-Instruct-tok-v1",
                "is_specialized_model": false,
                "tokenizer_format": "HF_JSON",
                "tokenizer_sha256": "$tokSha",
                "chat_template": "QWEN2_CHATML",
                "tool_call_format": "AgentResponseParser",
                "quantization": "8w_linear_emb8w-XNNPACK",
                "target_runtime": "executorch-android-1.5.1",
                "runtime_version": "1.5.1",
                "target_abi": "arm64-v8a",
                "compatible_abis": ["arm64-v8a", "x86_64"],
                "context_limit": 2048,
                "expected_memory_mb": 1200,
                "artifact_size_bytes": 4096,
                "artifact_sha256": "$pteSha",
                "license": "apache-2.0",
                "approved_artifact_location": "https://example.invalid/pretrained.pte",
                "structured_output_verified": true
              }
            }
        """.trimIndent()

        val researchOnlyBlocked = ModelHandoverVerifier.verifyCandidate(
            manifest = ModelHandoverVerifier.parseManifestJson(pretrainedManifest).getOrThrow(),
            artifactFile = pte,
            supportedDeviceAbis = listOf("x86_64"),
            tokenizerFile = tok,
            availableDeviceRamMb = 4096L
        )
        assertEquals(ManifestActivationStatus.RESEARCH_REFERENCE_NOT_FOR_ACTIVATION, researchOnlyBlocked.status)

        val labPretrainedManifest = pretrainedManifest.replace("RESEARCH_REFERENCE_XNNPACK_EMULATOR", "VERIFIED_PRETRAINED_XNNPACK_LAB")
        val mgr = ModelManager(overrideModelsDir = dir)
        val stageReport = mgr.verifyAndStageHandoverCandidate(
            manifestJson = labPretrainedManifest,
            sourceArtifact = pte,
            targetFilename = "model.pte",
            supportedAbis = listOf("x86_64"),
            sourceTokenizer = tok,
            availableRamMb = 4096L
        )
        assertEquals(ManifestActivationStatus.VERIFIED_FOR_ACTIVATION, stageReport.status)
        val cap = mgr.resolveActiveModelCapability()
        assertFalse("Pretrained reference .pte must NEVER falsely claim isSpecializedModel", cap.isSpecializedModel)
        assertTrue(cap.isPretrainedOnly)
        assertEquals(ModelOriginClassification.PRETRAINED_REFERENCE, cap.originClassification)
        assertEquals(ModelChatTemplate.QWEN2_CHATML, cap.chatTemplate)
    }

    @Test
    fun testModeAOfflineIndependenceZeroBearerTokenAndModeBSeparation() = runBlocking {
        SgiGuardianRuntime.releaseResources()
        val remoteClient = RemoteReferenceAgentModelClient(
            endpointUrl = "https://127.0.0.1:8443/v1/chat/completions",
            apiKey = "", // Even if configured, Mode A must ignore remote client and need 0 tokens
            modelName = "Qwen/Qwen2.5-1.5B-Instruct",
            approvedHosts = setOf("127.0.0.1"),
            authorizationProvider = { false }
        )
        SgiGuardianRuntime.replaceModelClient(remoteClient)
        assertFalse(SgiGuardianRuntime.setOperatingMode(GuardianOperatingMode.HOSTED_RESEARCH))

        // Switch to Mode A explicitly: ignores RemoteReferenceAgentModelClient cleanly
        assertTrue(SgiGuardianRuntime.setOperatingMode(GuardianOperatingMode.NATIVE_ON_DEVICE))
        assertEquals(GuardianOperatingMode.NATIVE_ON_DEVICE, SgiGuardianRuntime.runtimeStatus.value.operatingMode)

        // With empty context, Mode A uses local deterministic protection + EdgeInferenceAgentModelAdapter without remote calls
        val orch = SgiGuardianRuntime.getOrchestrator(context = null)
        val trace = orch.investigate(
            com.susagi.agent.orchestration.SecurityObservation(
                sessionId = "mode-a-offline-1",
                inputChannel = CanonicalInputType.MESSAGE,
                rawContent = "URGENT: Your bank account KYC expires in 1 hour, update at https://fake-bank-kyc.example.xyz/login",
                authorizationContext = AuthorizationContext(
                    explicitOwnerConsent = true,
                    protectionSettingEnabled = true,
                    inspectSubmittedContentAllowed = true
                )
            )
        )
        assertEquals(InferenceStatus.UNAVAILABLE, trace.inferenceStatus)
        assertFalse(trace.aiModelUsed.contains("Remote", ignoreCase = true))
        assertEquals(com.susagi.safety.Risk.HIGH, trace.canonicalAssessment.riskBand)

        // Install via handover manifest HTTP download (server mock with SHA-256 verification)
        val dir = tempFolder.newFolder("d014_http_dl")
        val pteBytes = ByteArray(4096) { 0x2B }.apply {
            this[0] = 8; this[1] = 0; this[2] = 0; this[3] = 0
            this[4] = 'E'.code.toByte(); this[5] = 'T'.code.toByte(); this[6] = '1'.code.toByte(); this[7] = '2'.code.toByte()
        }
        val tokBytes = ("""{"version":"1.0","vocab":{"ok":1}}""" + " ".repeat(1400)).toByteArray()
        val pteSha = sha256(pteBytes)
        val tokSha = sha256(tokBytes)
        val server = ServerSocket(0)
        val port = server.localPort
        val th = Thread {
            runCatching {
                repeat(2) {
                    server.accept().use { sock ->
                        val req = sock.getInputStream().bufferedReader().readLine().orEmpty()
                        val body = if ("tok" in req) tokBytes else pteBytes
                        sock.getOutputStream().apply {
                            write("HTTP/1.1 200 OK\r\nContent-Length: ${body.size}\r\n\r\n".toByteArray())
                            write(body)
                            flush()
                        }
                    }
                }
            }
        }.apply { isDaemon = true; start() }

        val installManifest = """
            {
              "manifest_schema_version": "sgi_model_handover_v1.1",
              "deployment_status": "VERIFIED_CANDIDATE",
              "recommended_primary_candidate": {
                "model_id": "qwen2.5-1.5b-qlora-v33-dir011",
                "base_model_revision": "Qwen/Qwen2.5-1.5B-Instruct",
                "adapter_revision": "${SgiGuardianRuntime.APPROVED_V33_ADAPTER_SHA256}",
                "dataset_fingerprint": "62bd83f85373dbda941566e4c3a185d902b44e14f9585ada63085f6d05127d7a",
                "tokenizer": "tokenizer.json",
                "tokenizer_revision": "Qwen2.5-1.5B-Instruct-tok-v1",
                "is_specialized_model": true,
                "tokenizer_format": "HF_JSON",
                "tokenizer_sha256": "$tokSha",
                "approved_tokenizer_location": "http://127.0.0.1:$port/tok.json",
                "chat_template": "QWEN2_CHATML",
                "tool_call_format": "AgentResponseParser",
                "quantization": "8w_linear_emb8w-XNNPACK",
                "target_runtime": "executorch-android-1.5.1",
                "runtime_version": "1.5.1",
                "target_abi": "arm64-v8a",
                "compatible_abis": ["arm64-v8a", "x86_64"],
                "context_limit": 2048,
                "expected_memory_mb": 1200,
                "artifact_size_bytes": 4096,
                "artifact_sha256": "$pteSha",
                "license": "apache-2.0",
                "approved_artifact_location": "http://127.0.0.1:$port/v33.pte",
                "structured_output_verified": true
              }
            }
        """.trimIndent()

        val httpMgr = ModelManager(overrideModelsDir = dir)
        val dlReport = httpMgr.installFromHandoverManifestJson(installManifest) {}
        server.close()
        th.join(2000)
        assertEquals(ManifestActivationStatus.VERIFIED_FOR_ACTIVATION, dlReport.status)
        assertTrue(httpMgr.isReady())
        assertEquals(ModelManager.ModelLifecycleState.READY, httpMgr.getLifecycleState())
        SgiGuardianRuntime.releaseResources()
    }
}
