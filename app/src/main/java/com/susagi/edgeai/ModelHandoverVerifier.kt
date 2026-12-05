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
    BLOCKED_EXPORT_INCOMPLETE,
    RESEARCH_REFERENCE_NOT_FOR_ACTIVATION,
    BLOCKED_FAILED_EVALUATION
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

    fun parseManifestJson(rawJson: String): Result<ModelHandoverManifest> {
        return try {
        val root = JSONObject(rawJson)
        if (root.has("recommended_primary_candidate") && root.isNull("recommended_primary_candidate")) {
            return Result.success(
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
                    contextLimit = 1024,
                    expectedMemoryMb = 0,
                    artifactSizeBytes = 0L,
                    sha256 = "",
                    license = "",
                    approvedProvisioningUrl = "",
                    runtimeVersion = SUPPORTED_RUNTIME_VERSION,
                    evaluationReport = "",
                    deploymentStatus = root.optString("deployment_status", "REJECTED")
                )
            )
        }
        val obj = root.optJSONObject("recommended_primary_candidate") ?: root
        val chatRaw = obj.optString("chat_template", "QWEN2_CHATML").uppercase()
        val template = ModelChatTemplate.values().firstOrNull { it.name == chatRaw } ?: ModelChatTemplate.QWEN2_CHATML
        val rawDeployStatus = obj.optString(
            "deployment_status",
            root.optString("deployment_status", obj.optString("status", "UNSPECIFIED"))
        )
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
                deploymentStatus = rawDeployStatus
            )
        )
        } catch (e: Exception) {
            Result.failure(IllegalArgumentException("INVALID_HANDOVER_MANIFEST:${e.message}"))
        }
    }

    fun verifyCandidate(
        manifest: ModelHandoverManifest,
        artifactFile: File?,
        supportedDeviceAbis: List<String> = listOf("arm64-v8a")
    ): ModelVerificationReport {
        val reasons = mutableListOf<String>()
        val statusUpper = manifest.deploymentStatus.uppercase()
        if (manifest.modelIdentifier == "NONE_APPROVED" ||
            (!statusUpper.contains("PENDING") && listOf("REJECTED", "FAILED", "REGRESSION", "UNAPPROVED").any { it in statusUpper })
        ) {
            reasons.add("Candidate rejected by evaluation gate (deployment_status=${manifest.deploymentStatus}); checksum alone does not permit deployment.")
            return ModelVerificationReport(
                status = ManifestActivationStatus.BLOCKED_FAILED_EVALUATION,
                manifest = manifest,
                reasons = reasons
            )
        }
        if (!statusUpper.contains("PENDING") && statusUpper.contains("RESEARCH_REFERENCE")) {
            reasons.add("Candidate marked RESEARCH_REFERENCE only (${manifest.deploymentStatus}).")
            return ModelVerificationReport(
                status = ManifestActivationStatus.RESEARCH_REFERENCE_NOT_FOR_ACTIVATION,
                manifest = manifest,
                reasons = reasons
            )
        }
        if (statusUpper.contains("EXPORT_INCOMPLETE") ||
            (manifest.approvedProvisioningUrl.endsWith(".pt2", ignoreCase = true) ||
                manifest.approvedProvisioningUrl.contains(".pt2 ", ignoreCase = true))
        ) {
            reasons.add("Artifact is incomplete or intermediate (.pt2 rather than runnable .pte): ${manifest.deploymentStatus}.")
            return ModelVerificationReport(
                status = ManifestActivationStatus.BLOCKED_EXPORT_INCOMPLETE,
                manifest = manifest,
                reasons = reasons
            )
        }
        if (manifest.sha256.startsWith("PENDING", ignoreCase = true) ||
            manifest.adapterRevision.startsWith("PENDING", ignoreCase = true) ||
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
        if (supportedDeviceAbis.none { it.equals(manifest.targetAbi, ignoreCase = true) }) {
            reasons.add("ABI mismatch: manifest=${manifest.targetAbi}, device=${supportedDeviceAbis.joinToString()}.")
        }
        if (manifest.license.isBlank() || manifest.baseModelRevision.isBlank() || manifest.datasetFingerprint.isBlank()) {
            reasons.add("Incomplete provenance metadata (license/revision/dataset_fingerprint required).")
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
        supportedDeviceAbis: List<String> = listOf("arm64-v8a")
    ): ModelVerificationReport {
        val precheck = verifyCandidate(manifest, sourceArtifact, supportedDeviceAbis)
        if (precheck.status != ManifestActivationStatus.VERIFIED_FOR_ACTIVATION) {
            return precheck
        }
        if (!targetDir.exists()) targetDir.mkdirs()
        val destFile = File(targetDir, targetFilename)
        val tmpFile = File(targetDir, "$targetFilename.tmp")
        val backupFile = File(targetDir, "$targetFilename.rollback")
        return try {
            sourceArtifact.copyTo(tmpFile, overwrite = true)
            val tmpCheck = verifyCandidate(manifest, tmpFile, supportedDeviceAbis)
            if (tmpCheck.status != ManifestActivationStatus.VERIFIED_FOR_ACTIVATION) {
                tmpFile.delete()
                return tmpCheck
            }
            if (destFile.exists()) {
                if (backupFile.exists()) backupFile.delete()
                destFile.renameTo(backupFile)
            }
            if (!tmpFile.renameTo(destFile)) {
                if (backupFile.exists() && !destFile.exists()) backupFile.renameTo(destFile)
                return ModelVerificationReport(
                    status = ManifestActivationStatus.BLOCKED_MISSING_ARTIFACT,
                    manifest = manifest,
                    reasons = listOf("Atomic rename failed; rollback artifact restored.")
                )
            }
            tmpCheck
        } catch (e: Exception) {
            tmpFile.delete()
            if (backupFile.exists() && !destFile.exists()) backupFile.renameTo(destFile)
            ModelVerificationReport(
                status = ManifestActivationStatus.BLOCKED_CHECKSUM_MISMATCH,
                manifest = manifest,
                reasons = listOf("Atomic staging error: ${e.message}")
            )
        }
    }

    fun computeSha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().buffered().use { input ->
            val buf = ByteArray(8192)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                digest.update(buf, 0, n)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }
}
