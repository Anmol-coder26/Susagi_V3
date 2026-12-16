package com.susagi.edgeai

import com.susagi.agent.contracts.ModelChatTemplate
import com.susagi.agent.contracts.ModelHandoverManifest
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest

enum class ManifestActivationStatus {
    VERIFIED_FOR_ACTIVATION,
    BLOCKED_MISSING_ARTIFACT,
    BLOCKED_CHECKSUM_MISMATCH,
    BLOCKED_SIZE_MISMATCH,
    BLOCKED_ABI_OR_RUNTIME_INCOMPATIBLE,
    BLOCKED_PENDING_TRAINING_EXPORT,
    BLOCKED_FAILED_EVALUATION,
    BLOCKED_EXPORT_INCOMPLETE,
    RESEARCH_REFERENCE_NOT_FOR_ACTIVATION
}

data class ModelVerificationReport(
    val status: ManifestActivationStatus,
    val manifest: ModelHandoverManifest?,
    val rollbackModelId: String = ModelManifest.LLAMA_3_2_1B_SPINQUANT.profileId,
    val verifiedSha256: String? = null,
    val reasons: List<String> = emptyList()
)

/**
 * Verifies Harsh's Directive 004 / Directive 020 §17 handover manifest and model binary integrity
 * before activating any trained candidate. Enforces automatic rollback to verified baseline on any mismatch.
 */
object ModelHandoverVerifier {
    const val SUPPORTED_RUNTIME = "executorch-android-1.5.1"
    const val SUPPORTED_RUNTIME_VERSION = "1.5.1"
    private val recognizedQuantTokens = listOf("spinquant", "xnnpack", "8da8w", "8da4w", "8w", "int8", "int4", "q4", "fp16", "bf16")

    fun parseManifestJson(rawJson: String): Result<ModelHandoverManifest> = try {
        val root = JSONObject(rawJson)
        if (root.has("recommended_primary_candidate") && root.isNull("recommended_primary_candidate")) {
            Result.success(
                ModelHandoverManifest(
                    modelIdentifier = "NONE_APPROVED",
                    baseModelRevision = "",
                    adapterRevision = "",
                    datasetFingerprint = "",
                    tokenizer = "",
                    chatTemplate = ModelChatTemplate.QWEN2_CHATML,
                    toolCallFormat = "",
                    quantization = "",
                    targetRuntime = SUPPORTED_RUNTIME,
                    targetAbi = "arm64-v8a",
                    contextLimit = 2048,
                    expectedMemoryMb = 0,
                    artifactSizeBytes = 0L,
                    sha256 = "",
                    license = "",
                    approvedProvisioningUrl = "",
                    runtimeVersion = SUPPORTED_RUNTIME_VERSION,
                    evaluationReport = "",
                    deploymentStatus = root.optString("deployment_status", "REJECTED_NO_PRIMARY_CANDIDATE_SELECTED")
                )
            )
        } else {
        val obj = root.optJSONObject("recommended_primary_candidate") ?: root
        val chatRaw = obj.optString("chat_template", "QWEN2_CHATML").uppercase()
        val template = ModelChatTemplate.values().firstOrNull { it.name == chatRaw } ?: ModelChatTemplate.QWEN2_CHATML
        val rawDeployStatus = if (obj.has("deployment_status") && !obj.isNull("deployment_status")) {
            obj.optString("deployment_status", "PENDING_EVALUATION")
        } else {
            root.optString("deployment_status", obj.optString("status", "PENDING_EVALUATION"))
        }
        val compatibleAbisList = mutableListOf<String>()
        val abisJson = obj.optJSONArray("compatible_abis")
        if (abisJson != null) {
            for (i in 0 until abisJson.length()) {
                val item = abisJson.optString(i, "").trim()
                if (item.isNotBlank()) compatibleAbisList.add(item)
            }
        }
        val adapterRev = obj.optString("adapter_revision", "")
        val modelIdStr = obj.optString("model_id", obj.optString("model_identifier", ""))
        val specializedFlag = when {
            obj.has("is_specialized_model") -> obj.optBoolean("is_specialized_model", false)
            root.has("is_specialized_model") -> root.optBoolean("is_specialized_model", false)
            else -> (adapterRev.isNotBlank() &&
                !adapterRev.startsWith("NONE", ignoreCase = true) &&
                !modelIdStr.contains("pretrained", ignoreCase = true)) ||
                modelIdStr.contains("v33", ignoreCase = true)
        }
        Result.success(
            ModelHandoverManifest(
                modelIdentifier = obj.optString("model_id", obj.optString("model_identifier", "")),
                baseModelRevision = obj.optString("base_model_revision", ""),
                adapterRevision = obj.optString("adapter_revision", ""),
                datasetFingerprint = obj.optString("dataset_fingerprint", ""),
                tokenizer = obj.optString("tokenizer_revision", obj.optString("tokenizer", "")),
                chatTemplate = template,
                toolCallFormat = obj.optString("tool_call_format", ""),
                quantization = obj.optString("quantization", ""),
                targetRuntime = obj.optString("target_runtime", obj.optString("runtime", "")),
                targetAbi = obj.optString("target_abi", ""),
                contextLimit = obj.optInt("context_limit", 2048),
                expectedMemoryMb = obj.optInt("expected_memory_mb", 2600),
                artifactSizeBytes = obj.optLong("artifact_size", obj.optLong("artifact_size_bytes", 0L)),
                sha256 = obj.optString("artifact_sha256", obj.optString("sha256", "")),
                license = obj.optString("license", ""),
                approvedProvisioningUrl = obj.optString(
                    "approved_artifact_location",
                    obj.optString("approved_provisioning_url", "")
                ),
                runtimeVersion = obj.optString("runtime_version", SUPPORTED_RUNTIME_VERSION),
                evaluationReport = obj.optString("evaluation_report", ""),
                deploymentStatus = rawDeployStatus,
                tokenizerSha256 = obj.optString("tokenizer_sha256", ""),
                tokenizerFormat = obj.optString("tokenizer_format", "HF_JSON"),
                approvedTokenizerUrl = obj.optString(
                    "approved_tokenizer_location",
                    obj.optString("approved_tokenizer_url", "")
                ),
                structuredOutputVerified = obj.optBoolean("structured_output_verified", true),
                minStructuredJsonValidity = obj.optDouble("min_structured_json_validity", 0.85),
                compatibleAbis = compatibleAbisList,
                isSpecializedModel = specializedFlag
            )
        )
        }
    } catch (e: Exception) {
        Result.failure(IllegalArgumentException("INVALID_HANDOVER_MANIFEST:${e.message}"))
    }

    fun verifyCandidate(
        manifest: ModelHandoverManifest,
        artifactFile: File?,
        supportedDeviceAbis: List<String> = listOf("arm64-v8a"),
        tokenizerFile: File? = null,
        availableDeviceRamMb: Long? = null
    ): ModelVerificationReport {
        val reasons = mutableListOf<String>()
        val statusUpper = manifest.deploymentStatus.uppercase()
        if (listOf("REJECTED", "FAILED", "REGRESSION", "UNAPPROVED").any { it in statusUpper }) {
            reasons.add("Candidate rejected by evaluation gate (deployment_status=${manifest.deploymentStatus}); checksum alone does not permit deployment.")
            return ModelVerificationReport(
                status = ManifestActivationStatus.BLOCKED_FAILED_EVALUATION,
                manifest = manifest,
                reasons = reasons
            )
        }
        if ("RESEARCH_REFERENCE" in statusUpper) {
            reasons.add("Candidate marked RESEARCH_REFERENCE only (${manifest.deploymentStatus}); autonomous activation prohibited.")
            return ModelVerificationReport(
                status = ManifestActivationStatus.RESEARCH_REFERENCE_NOT_FOR_ACTIVATION,
                manifest = manifest,
                reasons = reasons
            )
        }
        if ("EXPORT_INCOMPLETE" in statusUpper) {
            reasons.add("Candidate export incomplete (${manifest.deploymentStatus}).")
            return ModelVerificationReport(
                status = ManifestActivationStatus.BLOCKED_EXPORT_INCOMPLETE,
                manifest = manifest,
                reasons = reasons
            )
        }
        if (!manifest.structuredOutputVerified) {
            reasons.add("Candidate failed structured output capability verification (structured_output_verified=false).")
            return ModelVerificationReport(
                status = ManifestActivationStatus.BLOCKED_FAILED_EVALUATION,
                manifest = manifest,
                reasons = reasons
            )
        }
        val quantLower = manifest.quantization.lowercase()
        if (manifest.sha256.startsWith("PENDING", ignoreCase = true) ||
            manifest.adapterRevision.startsWith("PENDING", ignoreCase = true) ||
            manifest.quantization.startsWith("PENDING", ignoreCase = true) ||
            manifest.quantization.startsWith("TBD", ignoreCase = true) ||
            manifest.sha256.length != 64 ||
            manifest.artifactSizeBytes <= 0L
        ) {
            reasons.add("Manifest marks artifact pending export/checksum completion.")
            return ModelVerificationReport(
                status = ManifestActivationStatus.BLOCKED_PENDING_TRAINING_EXPORT,
                manifest = manifest,
                reasons = reasons
            )
        }

        if (!manifest.targetRuntime.equals(SUPPORTED_RUNTIME, ignoreCase = true) &&
            !manifest.runtimeVersion.equals(SUPPORTED_RUNTIME_VERSION, ignoreCase = true)
        ) {
            reasons.add("Unsupported runtime '${manifest.targetRuntime}' (expected '$SUPPORTED_RUNTIME').")
        }
        val allowedAbis = (listOf(manifest.targetAbi) + manifest.compatibleAbis)
            .map { it.trim() }
            .filter { it.isNotBlank() }
        if (supportedDeviceAbis.none { devAbi -> allowedAbis.any { it.equals(devAbi, ignoreCase = true) } }) {
            reasons.add("ABI mismatch: manifest=${allowedAbis.joinToString()}, device=${supportedDeviceAbis.joinToString()}.")
        }
        if (quantLower.contains(".pt2") || recognizedQuantTokens.none { it in quantLower }) {
            reasons.add("Unsupported or uncompiled quantization configuration '${manifest.quantization}'.")
        }
        if (manifest.contextLimit !in 1024..32_768) {
            reasons.add("Context limit ${manifest.contextLimit} outside supported mobile bounds (1024..32768).")
        }
        if (availableDeviceRamMb != null && availableDeviceRamMb > 0L && manifest.expectedMemoryMb > (availableDeviceRamMb * 0.9)) {
            reasons.add("Expected memory ${manifest.expectedMemoryMb}MB exceeds safe RAM headroom (${availableDeviceRamMb}MB available).")
        }
        if (manifest.modelIdentifier.isBlank() ||
            manifest.adapterRevision.isBlank() ||
            manifest.license.isBlank() ||
            manifest.baseModelRevision.isBlank() ||
            manifest.datasetFingerprint.isBlank() ||
            manifest.tokenizer.isBlank()
        ) {
            reasons.add("Incomplete provenance metadata (model/license/base/adapter/dataset_fingerprint/tokenizer required).")
        }
        if (tokenizerFile != null) {
            if (!tokenizerFile.exists() || !tokenizerFile.isFile || tokenizerFile.length() < 1024L) {
                reasons.add("Tokenizer file missing or truncated (${tokenizerFile.name}).")
            } else {
                val headSnippet = runCatching {
                    tokenizerFile.inputStream().use {
                        val buf = ByteArray(128)
                        val n = it.read(buf)
                        if (n > 0) String(buf, 0, n, Charsets.UTF_8).trim() else ""
                    }
                }.getOrDefault("")
                val isJson = headSnippet.startsWith("{")
                val expectsJson = manifest.tokenizerFormat.contains("JSON", ignoreCase = true) ||
                    manifest.chatTemplate == ModelChatTemplate.QWEN2_CHATML
                if (expectsJson && !isJson) {
                    reasons.add("Tokenizer incompatibility: ${manifest.modelIdentifier} requires JSON tokenizer.")
                } else if (manifest.tokenizerSha256.length == 64) {
                    val tokSha = computeSha256(tokenizerFile)
                    if (!tokSha.equals(manifest.tokenizerSha256, ignoreCase = true)) {
                        reasons.add("Tokenizer SHA-256 mismatch: actual=$tokSha, expected=${manifest.tokenizerSha256}.")
                    }
                }
            }
        }
        if (reasons.isNotEmpty()) {
            return ModelVerificationReport(
                status = ManifestActivationStatus.BLOCKED_ABI_OR_RUNTIME_INCOMPATIBLE,
                manifest = manifest,
                reasons = reasons
            )
        }

        if (artifactFile == null || !artifactFile.exists() || !artifactFile.isFile) {
            reasons.add("Model artifact file missing on device storage.")
            return ModelVerificationReport(
                status = ManifestActivationStatus.BLOCKED_MISSING_ARTIFACT,
                manifest = manifest,
                reasons = reasons
            )
        }

        if (artifactFile.length() != manifest.artifactSizeBytes) {
            reasons.add("Size mismatch: actual=${artifactFile.length()}, expected=${manifest.artifactSizeBytes}.")
            return ModelVerificationReport(
                status = ManifestActivationStatus.BLOCKED_SIZE_MISMATCH,
                manifest = manifest,
                reasons = reasons
            )
        }

        val actualSha = computeSha256(artifactFile)
        if (!actualSha.equals(manifest.sha256, ignoreCase = true)) {
            reasons.add("SHA-256 mismatch: actual=$actualSha, expected=${manifest.sha256}.")
            return ModelVerificationReport(
                status = ManifestActivationStatus.BLOCKED_CHECKSUM_MISMATCH,
                manifest = manifest,
                verifiedSha256 = actualSha,
                reasons = reasons
            )
        }

        return ModelVerificationReport(
            status = ManifestActivationStatus.VERIFIED_FOR_ACTIVATION,
            manifest = manifest,
            verifiedSha256 = actualSha,
            reasons = emptyList()
        )
    }

    /**
     * Atomically verifies and stages an exported model artifact into [targetDir] without corrupting
     * active rollback artifacts if verification or copy fails (Directive 021 §10).
     */
    fun stageVerifiedArtifactAtomically(
        manifest: ModelHandoverManifest,
        sourceArtifact: File,
        targetDir: File,
        targetFilename: String,
        supportedDeviceAbis: List<String> = listOf("arm64-v8a"),
        sourceTokenizer: File? = null,
        availableDeviceRamMb: Long? = null
    ): ModelVerificationReport {
        val precheck = verifyCandidate(
            manifest = manifest,
            artifactFile = sourceArtifact,
            supportedDeviceAbis = supportedDeviceAbis,
            tokenizerFile = sourceTokenizer,
            availableDeviceRamMb = availableDeviceRamMb
        )
        if (precheck.status != ManifestActivationStatus.VERIFIED_FOR_ACTIVATION) {
            return precheck
        }
        if (!targetDir.exists()) targetDir.mkdirs()
        val destFile = File(targetDir, targetFilename)
        val tmpFile = File(targetDir, "$targetFilename.tmp")
        val backupFile = File(targetDir, "$targetFilename.rollback")
        val tokDest = File(targetDir, "tokenizer.json")
        val tokTmp = File(targetDir, "tokenizer.json.tmp")
        val tokBackup = File(targetDir, "tokenizer.json.rollback")
        return try {
            sourceArtifact.copyTo(tmpFile, overwrite = true)
            if (sourceTokenizer != null) {
                sourceTokenizer.copyTo(tokTmp, overwrite = true)
            }
            val tmpCheck = verifyCandidate(
                manifest = manifest,
                artifactFile = tmpFile,
                supportedDeviceAbis = supportedDeviceAbis,
                tokenizerFile = if (sourceTokenizer != null) tokTmp else null,
                availableDeviceRamMb = availableDeviceRamMb
            )
            if (tmpCheck.status != ManifestActivationStatus.VERIFIED_FOR_ACTIVATION) {
                tmpFile.delete()
                tokTmp.delete()
                return tmpCheck
            }
            if (destFile.exists()) {
                if (backupFile.exists()) backupFile.delete()
                destFile.renameTo(backupFile)
            }
            if (!tmpFile.renameTo(destFile)) {
                if (backupFile.exists() && !destFile.exists()) backupFile.renameTo(destFile)
                tokTmp.delete()
                return ModelVerificationReport(
                    status = ManifestActivationStatus.BLOCKED_MISSING_ARTIFACT,
                    manifest = manifest,
                    reasons = listOf("Atomic rename failed; rollback artifact restored.")
                )
            }
            if (sourceTokenizer != null && tokTmp.exists()) {
                if (tokDest.exists()) {
                    if (tokBackup.exists()) tokBackup.delete()
                    tokDest.renameTo(tokBackup)
                }
                if (!tokTmp.renameTo(tokDest)) {
                    if (tokBackup.exists() && !tokDest.exists()) tokBackup.renameTo(tokDest)
                }
            }
            tmpCheck
        } catch (e: Exception) {
            tmpFile.delete()
            tokTmp.delete()
            if (backupFile.exists() && !destFile.exists()) backupFile.renameTo(destFile)
            if (tokBackup.exists() && !tokDest.exists()) tokBackup.renameTo(tokDest)
            ModelVerificationReport(
                status = ManifestActivationStatus.BLOCKED_CHECKSUM_MISMATCH,
                manifest = manifest,
                reasons = listOf("Atomic staging error: ${e.message}")
            )
        }
    }

    fun computeSha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(256 * 1024)
        file.inputStream().buffered(256 * 1024).use { input ->
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                digest.update(buf, 0, n)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }
}
