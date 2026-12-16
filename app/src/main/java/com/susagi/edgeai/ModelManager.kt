package com.susagi.edgeai

import android.app.ActivityManager
import android.content.Context
import android.os.Build
import android.os.StatFs
import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL

/**
 * Manages ExecuTorch Llama model files (.pte) and tokenizer assets on the device.
 * Implements strict Pre-Flight verification to guarantee zero native SIGABRT crashes.
 */
class ModelManager(
    private val context: Context? = null,
    private val overrideModelsDir: File? = null
) {

    companion object {
        private const val TAG = "ModelManager"
        const val MODEL_DIR_NAME = "models"
        const val DEFAULT_MODEL_NAME = "llama_3_2_1b_xnnpack_spinquant.pte"
        const val DEFAULT_TOKENIZER_NAME = "tokenizer.json"
        const val ACTIVE_HANDOVER_MANIFEST_NAME = "active_model_manifest.json"

        // Candidate model filenames supported by ExecuTorch runtime
        val CANDIDATE_MODEL_NAMES = listOf(
            "qwen2_5_1_5b_v33_8w_emb8w_xnnpack.pte",
            "qwen2_5_1_5b_sgi_xnnpack.pte",
            "qwen2.5-1.5b-sgi.pte",
            "model.pte",
            "llama_3_2_1b_xnnpack_spinquant.pte",
            "llama3_2-1B.pte",
            "llama3_2_1b_instruct_q4.pte",
            "stories110M.pte"
        )

        // Candidate tokenizer filenames
        val CANDIDATE_TOKENIZER_NAMES = listOf(
            "tokenizer.json",
            "tokenizer.model",
            "tokenizer.bin"
        )
    }

    /**
     * Explicit 9-state user-facing local model lifecycle (Directive 014 Phase 1.H).
     */
    enum class ModelLifecycleState(val label: String) {
        NOT_INSTALLED("Model not installed"),
        DOWNLOADING("Downloading"),
        VERIFYING("Verifying"),
        INSTALLING("Installing"),
        READY("Ready"),
        LOADING("Loading"),
        RUNNING("Running"),
        FAILED("Failed"),
        UPDATE_AVAILABLE("Update available")
    }

    enum class ModelState {
        NOT_PROVISIONED,
        PROVISIONING,
        READY,
        MODEL_INVALID,
        MODEL_INCOMPATIBLE,
        TOKENIZER_MISMATCH,
        UNVERIFIED,
        ERROR
    }

    sealed class ModelValidationResult {
        object NotFound : ModelValidationResult()
        data class InvalidHeader(val reason: String) : ModelValidationResult()
        data class Truncated(val actualBytes: Long, val expectedBytes: Long, val profileName: String) : ModelValidationResult()
        data class Incompatible(val reason: String) : ModelValidationResult()
        data class UnknownIdentity(val filename: String, val actualBytes: Long) : ModelValidationResult()
        data class Valid(val profile: ModelManifest.LlamaAssetSpec, val hasExecuTorchMagic: Boolean) : ModelValidationResult()
    }

    sealed class TokenizerValidationResult {
        object NotFound : TokenizerValidationResult()
        data class Invalid(val reason: String) : TokenizerValidationResult()
        data class FormatMismatch(val reason: String) : TokenizerValidationResult()
        data class Valid(val isJson: Boolean) : TokenizerValidationResult()
    }

    enum class DownloadControlState {
        IDLE,
        ACTIVE,
        PAUSED,
        CANCELLED
    }

    @Volatile
    var downloadControlState: DownloadControlState = DownloadControlState.IDLE
        private set

    @Volatile
    private var transientLifecyclePhase: ModelLifecycleState? = null

    @Volatile
    var lastLifecycleError: String? = null
        private set

    @Volatile
    var availableUpdateManifest: com.susagi.agent.contracts.ModelHandoverManifest? = null
        private set

    @Volatile
    private var lastVerifiedFingerprint: String? = null

    private fun computeFingerprintKey(file: File, hash: String): String =
        "${file.absolutePath}|${file.length()}|${file.lastModified()}|$hash"

    private fun readVerifiedShaFromSidecar(file: File): String? {
        val sidecar = File(modelsDir, ".integrity_cache")
        if (!sidecar.exists()) return null
        val parts = runCatching { sidecar.readText().trim().split("|") }.getOrNull() ?: return null
        if (parts.size != 4) return null
        return if (parts[0] == file.absolutePath &&
            parts[1].toLongOrNull() == file.length() &&
            parts[2].toLongOrNull() == file.lastModified()
        ) {
            parts[3].takeIf { it.length == 64 }
        } else {
            null
        }
    }

    private fun writeVerifiedShaSidecar(file: File, sha256: String) {
        if (sha256.length != 64) return
        lastVerifiedFingerprint = computeFingerprintKey(file, sha256)
        runCatching {
            File(modelsDir, ".integrity_cache").writeText(computeFingerprintKey(file, sha256))
        }
    }

    private fun clearVerifiedShaSidecar() {
        lastVerifiedFingerprint = null
        runCatching { File(modelsDir, ".integrity_cache").delete() }
    }

    fun getLifecycleState(
        isEngineLoading: Boolean = false,
        isEngineRunning: Boolean = false
    ): ModelLifecycleState {
        transientLifecyclePhase?.let { return it }
        if (lastLifecycleError != null) return ModelLifecycleState.FAILED
        if (downloadControlState == DownloadControlState.ACTIVE) return ModelLifecycleState.DOWNLOADING
        if (isEngineRunning) return ModelLifecycleState.RUNNING
        if (isEngineLoading) return ModelLifecycleState.LOADING

        return when (getModelState()) {
            ModelState.NOT_PROVISIONED -> ModelLifecycleState.NOT_INSTALLED
            ModelState.PROVISIONING -> ModelLifecycleState.DOWNLOADING
            ModelState.MODEL_INVALID,
            ModelState.MODEL_INCOMPATIBLE,
            ModelState.TOKENIZER_MISMATCH,
            ModelState.ERROR -> ModelLifecycleState.FAILED
            ModelState.READY, ModelState.UNVERIFIED -> {
                if (availableUpdateManifest != null) ModelLifecycleState.UPDATE_AVAILABLE else ModelLifecycleState.READY
            }
        }
    }

    fun checkForManifestUpdate(candidateManifestJson: String): ModelLifecycleState {
        val parsed = ModelHandoverVerifier.parseManifestJson(candidateManifestJson).getOrNull()
        val m = modelFile
        if (parsed != null && parsed.sha256.length == 64 && parsed.artifactSizeBytes > 0L && m.exists()) {
            val currentSha = readVerifiedShaFromSidecar(m) ?: computeSha256(m)
            if (!currentSha.equals(parsed.sha256, ignoreCase = true) &&
                !parsed.deploymentStatus.contains("REJECTED", ignoreCase = true) &&
                !parsed.deploymentStatus.contains("EXPORT_INCOMPLETE", ignoreCase = true)
            ) {
                availableUpdateManifest = parsed
                return ModelLifecycleState.UPDATE_AVAILABLE
            }
        }
        return getLifecycleState()
    }

    fun clearLifecycleError() {
        lastLifecycleError = null
        transientLifecyclePhase = null
    }

    fun pauseDownload() {
        downloadControlState = DownloadControlState.PAUSED
        transientLifecyclePhase = null
    }

    fun cancelDownload() {
        downloadControlState = DownloadControlState.CANCELLED
        transientLifecyclePhase = null
        runCatching {
            modelsDir.listFiles { _, name -> name.endsWith(".part") }?.forEach { it.delete() }
        }
    }

    fun hasPartialDownload(fileName: String = DEFAULT_MODEL_NAME): Boolean {
        val partFile = File(modelsDir, "$fileName.part")
        return partFile.exists() && partFile.length() > 0L
    }

    fun hasRollbackBaseline(): Boolean {
        return modelsDir.listFiles { _, name -> name.endsWith(".rollback") }?.isNotEmpty() == true
    }

    fun removeActiveModelAndReset(): Boolean {
        clearCapabilityCache()
        return try {
            var deleted = false
            if (modelFile.exists() && modelFile.delete()) deleted = true
            if (tokenizerFile.exists() && tokenizerFile.delete()) deleted = true
            File(modelsDir, ACTIVE_HANDOVER_MANIFEST_NAME).takeIf { it.exists() }?.delete()
            clearVerifiedShaSidecar()
            lastLifecycleError = null
            transientLifecyclePhase = null
            availableUpdateManifest = null
            modelsDir.listFiles { _, name -> name.endsWith(".part") }?.forEach { it.delete() }
            downloadControlState = DownloadControlState.IDLE
            deleted || !modelFile.exists()
        } catch (e: Exception) {
            Log.e(TAG, "Failed to remove active model: ${e.message}", e)
            false
        }
    }

    data class DownloadProgress(
        val bytesDownloaded: Long,
        val totalBytes: Long,
        val percent: Float,
        val currentFileName: String,
        val speedMbPerSec: Float,
        val isComplete: Boolean = false,
        val error: String? = null
    )

    val modelsDir: File
        get() {
            if (overrideModelsDir != null) {
                if (!overrideModelsDir.exists()) overrideModelsDir.mkdirs()
                return overrideModelsDir
            }
            val base = context?.filesDir ?: File(System.getProperty("java.io.tmpdir") ?: ".", "susagi_models")
            return File(base, MODEL_DIR_NAME).apply { if (!exists()) mkdirs() }
        }

    /**
     * Resolves all candidate directories where model assets might be located.
     * Includes app-internal storage, device Downloads folder, external files, and adb tmp.
     */
    fun getCandidateDirectories(): List<File> {
        val dirs = mutableListOf<File>()
        dirs.add(modelsDir)

        // 1. Android public Download directory
        try {
            val pubDownload = android.os.Environment.getExternalStoragePublicDirectory(android.os.Environment.DIRECTORY_DOWNLOADS)
            if (pubDownload != null && pubDownload.exists() && pubDownload.canRead()) {
                dirs.add(pubDownload)
                dirs.add(File(pubDownload, "llama"))
                dirs.add(File(pubDownload, "susagi"))
            }
        } catch (_: Throwable) {}

        // 2. App-specific external storage
        try {
            context?.getExternalFilesDir(android.os.Environment.DIRECTORY_DOWNLOADS)?.let {
                if (it.exists() && it.canRead()) dirs.add(it)
            }
            context?.getExternalFilesDir(null)?.let {
                if (it.exists() && it.canRead()) {
                    dirs.add(it)
                    dirs.add(File(it, "models"))
                    dirs.add(File(it, "Download"))
                }
            }
        } catch (_: Throwable) {}

        // 3. Well-known Android filesystem locations
        val wellKnownPaths = listOf(
            "/sdcard/Download",
            "/sdcard/Download/llama",
            "/sdcard/Download/susagi",
            "/storage/emulated/0/Download",
            "/storage/emulated/0/Download/llama",
            "/storage/emulated/0/Download/susagi",
            "/data/local/tmp/llama"
        )
        for (p in wellKnownPaths) {
            val d = File(p)
            if (d.exists() && d.canRead() && !dirs.any { it.absolutePath == d.absolutePath }) {
                dirs.add(d)
            }
        }
        return dirs
    }

    /**
     * Resolves the active model file by checking known candidates or any valid .pte > 50MB.
     */
    val modelFile: File
        get() {
            val stagedManifest = File(modelsDir, ACTIVE_HANDOVER_MANIFEST_NAME)
            if (stagedManifest.exists()) {
                val parsed = runCatching {
                    ModelHandoverVerifier.parseManifestJson(stagedManifest.readText()).getOrNull()
                }.getOrNull()
                if (parsed != null && parsed.artifactSizeBytes >= 1024L && parsed.sha256.length == 64) {
                    for (name in CANDIDATE_MODEL_NAMES) {
                        val stagedFile = File(modelsDir, name)
                        if (stagedFile.exists() && stagedFile.length() == parsed.artifactSizeBytes) {
                            return stagedFile
                        }
                    }
                    val anyMatchedPte = modelsDir.listFiles { _, n -> n.endsWith(".pte") }
                        ?.firstOrNull { it.length() == parsed.artifactSizeBytes }
                    if (anyMatchedPte != null) return anyMatchedPte
                }
            }

            val searchDirs = getCandidateDirectories()

            // 1. Check preferred candidate names across search directories
            for (dir in searchDirs) {
                for (name in CANDIDATE_MODEL_NAMES) {
                    val f = File(dir, name)
                    if (f.exists() && f.length() > 50_000_000L) return f
                }
            }

            // 2. Check any .pte file > 50MB across search directories
            for (dir in searchDirs) {
                try {
                    val anyPte = dir.listFiles { _, n -> n.endsWith(".pte") }?.firstOrNull { it.length() > 50_000_000L }
                    if (anyPte != null) return anyPte
                } catch (_: Throwable) {}
            }

            // Default fallback pointer in app-private storage
            return File(modelsDir, DEFAULT_MODEL_NAME)
        }

    /**
     * Resolves the active tokenizer file.
     */
    val tokenizerFile: File
        get() {
            val searchDirs = getCandidateDirectories()

            // 1. Check preferred candidate names across search directories
            for (dir in searchDirs) {
                for (name in CANDIDATE_TOKENIZER_NAMES) {
                    val f = File(dir, name)
                    if (f.exists() && f.length() > 1024L) return f
                }
            }

            // 2. Check any tokenizer file across search directories
            for (dir in searchDirs) {
                try {
                    val anyTok = dir.listFiles { _, n -> n.contains("tokenizer") }?.firstOrNull { it.length() > 1024L }
                    if (anyTok != null) return anyTok
                } catch (_: Throwable) {}
            }

            return File(modelsDir, DEFAULT_TOKENIZER_NAME)
        }

    /**
     * Copies a user-selected file from a content URI (e.g. from file picker) into modelsDir.
     */
    fun importFileFromUri(
        contentResolver: android.content.ContentResolver,
        uri: android.net.Uri,
        targetFilename: String
    ): Boolean {
        return try {
            val target = File(modelsDir, targetFilename)
            contentResolver.openInputStream(uri)?.use { input ->
                target.outputStream().use { output ->
                    input.copyTo(output)
                }
            }
            target.exists() && target.length() > 0
        } catch (e: Exception) {
            Log.e(TAG, "Error importing file from URI: ${e.message}", e)
            false
        }
    }

    fun validateModelAsset(file: File, verifySha256: Boolean = false): ModelValidationResult {
        if (!file.exists() || !file.canRead()) return ModelValidationResult.NotFound
        val size = file.length()
        if (size < 1024L) return ModelValidationResult.InvalidHeader("File too small (< 1KB)")

        // 1. Inspect header bytes for ExecuTorch flatbuffer identifier (ET12)
        // In FlatBuffers schema: bytes 0..3 are the root table uoffset_t (little-endian uint32),
        // and bytes 4..7 contain the 4-byte file_identifier ("ET12" = 0x45, 0x54, 0x31, 0x32).
        var hasMagic = false
        try {
            val header = ByteArray(16)
            val readCount = file.inputStream().use { it.read(header) }
            if (readCount >= 8) {
                val hasIdentifierAtOffset4 = (header[4] == 'E'.code.toByte() && header[5] == 'T'.code.toByte() && header[6] == '1'.code.toByte() && header[7] == '2'.code.toByte())
                val hasIdentifierAtOffset0 = (header[0] == 'E'.code.toByte() && header[1] == 'T'.code.toByte() && header[2] == '1'.code.toByte() && header[3] == '2'.code.toByte())

                if (hasIdentifierAtOffset4) {
                    val rootTableOffset = (header[0].toInt() and 0xFF) or
                        ((header[1].toInt() and 0xFF) shl 8) or
                        ((header[2].toInt() and 0xFF) shl 16) or
                        ((header[3].toInt() and 0xFF) shl 24)
                    // Valid FlatBuffer requires rootTableOffset > 0 and within file bounds
                    if (rootTableOffset in 4 until size) {
                        hasMagic = true
                    }
                } else if (hasIdentifierAtOffset0) {
                    hasMagic = true
                }
            }
        } catch (_: Exception) {}

        if (!hasMagic) {
            return ModelValidationResult.InvalidHeader("Missing or malformed ExecuTorch flatbuffer header (ET12)")
        }

        // 2. Match against active handover manifest if staged, else authoritative ModelManifest profiles
        val activeManifestFile = File(modelsDir, ACTIVE_HANDOVER_MANIFEST_NAME)
        val activeManifest = if (activeManifestFile.exists()) {
            runCatching { ModelHandoverVerifier.parseManifestJson(activeManifestFile.readText()).getOrNull() }.getOrNull()
        } else null
        if (activeManifest != null &&
            activeManifest.artifactSizeBytes > 0L &&
            activeManifest.sha256.length == 64
        ) {
            if (size != activeManifest.artifactSizeBytes) {
                clearVerifiedShaSidecar()
                lastLifecycleError = "Size mismatch for ${activeManifest.modelIdentifier}: expected ${activeManifest.artifactSizeBytes} bytes, got $size"
                return ModelValidationResult.Truncated(
                    actualBytes = size,
                    expectedBytes = activeManifest.artifactSizeBytes,
                    profileName = activeManifest.modelIdentifier
                )
            }
            val cachedSha = if (!verifySha256) readVerifiedShaFromSidecar(file) else null
            if (verifySha256 || cachedSha == null) {
                val actualHash = computeSha256(file)
                if (!actualHash.equals(activeManifest.sha256, ignoreCase = true)) {
                    clearVerifiedShaSidecar()
                    lastLifecycleError = "Cryptographic SHA-256 mismatch for ${activeManifest.modelIdentifier}: expected ${activeManifest.sha256}, got $actualHash"
                    return ModelValidationResult.Incompatible(lastLifecycleError!!)
                }
                writeVerifiedShaSidecar(file, actualHash)
            } else if (!cachedSha.equals(activeManifest.sha256, ignoreCase = true)) {
                clearVerifiedShaSidecar()
                lastLifecycleError = "Cached SHA-256 mismatch for ${activeManifest.modelIdentifier}"
                return ModelValidationResult.Incompatible(lastLifecycleError!!)
            }
            val manifestSpec = ModelManifest.LlamaAssetSpec(
                profileId = activeManifest.modelIdentifier,
                displayName = "${activeManifest.modelIdentifier} (${activeManifest.quantization})",
                repository = activeManifest.approvedProvisioningUrl,
                commitRevision = activeManifest.adapterRevision.ifBlank { activeManifest.baseModelRevision },
                modelFileName = file.name,
                modelDownloadUrl = activeManifest.approvedProvisioningUrl,
                modelSizeBytes = activeManifest.artifactSizeBytes,
                modelSha256 = activeManifest.sha256,
                tokenizerFileName = "tokenizer.json",
                tokenizerDownloadUrl = activeManifest.approvedTokenizerUrl,
                tokenizerSizeBytes = 0L,
                tokenizerSha256 = activeManifest.tokenizerSha256,
                tokenizerFormat = activeManifest.tokenizerFormat,
                architecture = activeManifest.modelIdentifier,
                quantization = activeManifest.quantization,
                recommendedUse = "Verified SuSagi fine-tuned handover artifact (${activeManifest.deploymentStatus})"
            )
            return ModelValidationResult.Valid(profile = manifestSpec, hasExecuTorchMagic = true)
        }

        val spinQuantExpected = ModelManifest.LLAMA_3_2_1B_SPINQUANT.modelSizeBytes
        val communityExpected = ModelManifest.LLAMA_3_2_1B_COMMUNITY.modelSizeBytes
        val isSpinQuantSize = Math.abs(size - spinQuantExpected) < 50_000_000L // within 50MB tolerance
        val isCommunitySize = Math.abs(size - communityExpected) < 50_000_000L

        // Check for specific truncated partial downloads
        if (file.name.contains("spinquant", ignoreCase = true) && !isSpinQuantSize) {
            return ModelValidationResult.Truncated(
                actualBytes = size,
                expectedBytes = spinQuantExpected,
                profileName = ModelManifest.LLAMA_3_2_1B_SPINQUANT.displayName
            )
        }
        if (file.name.contains("llama3_2-1B", ignoreCase = true) && !isCommunitySize) {
            return ModelValidationResult.Truncated(
                actualBytes = size,
                expectedBytes = communityExpected,
                profileName = ModelManifest.LLAMA_3_2_1B_COMMUNITY.displayName
            )
        }

        // Detect unknown model identity if size matches neither profile
        if (!isSpinQuantSize && !isCommunitySize) {
            return if ((file.name.contains("spinquant", ignoreCase = true) || file.name.contains("llama3_2-1B", ignoreCase = true)) && size in 100_000_000L..2_700_000_000L) {
                // Suspicious intermediate truncation
                ModelValidationResult.Truncated(
                    actualBytes = size,
                    expectedBytes = communityExpected,
                    profileName = "Truncated Llama 3.2 1B Download"
                )
            } else {
                ModelValidationResult.UnknownIdentity(file.name, size)
            }
        }

        val matchedProfile = if (isSpinQuantSize) ModelManifest.LLAMA_3_2_1B_SPINQUANT else ModelManifest.LLAMA_3_2_1B_COMMUNITY

        // 3. Cryptographic SHA-256 verification when requested (e.g. pre-activation in ExecuTorchLlamaEngine),
        // or tamper check if a cached SHA sidecar disagrees with the pinned profile.
        val cachedSha = readVerifiedShaFromSidecar(file)
        if (verifySha256 || (cachedSha != null && !cachedSha.equals(matchedProfile.modelSha256, ignoreCase = true))) {
            val hash = computeSha256(file)
            if (!hash.equals(matchedProfile.modelSha256, ignoreCase = true)) {
                clearVerifiedShaSidecar()
                lastLifecycleError = "Cryptographic SHA-256 mismatch for ${matchedProfile.displayName}: expected ${matchedProfile.modelSha256}, got $hash"
                return ModelValidationResult.Incompatible(lastLifecycleError!!)
            }
            writeVerifiedShaSidecar(file, hash)
        }

        return ModelValidationResult.Valid(
            profile = matchedProfile,
            hasExecuTorchMagic = true
        )
    }

    fun validateTokenizerAsset(file: File): TokenizerValidationResult {
        if (!file.exists() || !file.canRead()) return TokenizerValidationResult.NotFound
        val size = file.length()
        if (size < 1024L) return TokenizerValidationResult.Invalid("File too small (< 1KB)")

        var actualIsJson = false
        try {
            val buf = ByteArray(256)
            val read = file.inputStream().use { it.read(buf) }
            val snippet = if (read > 0) String(buf, 0, read, Charsets.UTF_8).trim() else ""
            actualIsJson = snippet.startsWith("{")
        } catch (_: Exception) {}

        val isNamedJson = file.name.endsWith(".json")
        val isNamedModel = file.name.endsWith(".model") || file.name.endsWith(".bin")

        if (isNamedJson && !actualIsJson) {
            return TokenizerValidationResult.FormatMismatch("File is named .json but contains binary non-JSON data")
        }
        if (isNamedModel && actualIsJson) {
            return TokenizerValidationResult.FormatMismatch("File is named .model but contains JSON text")
        }

        return TokenizerValidationResult.Valid(isJson = actualIsJson)
    }

    fun getModelState(): ModelState {
        val m = modelFile
        val t = tokenizerFile
        if (!m.exists() || !t.exists()) {
            return ModelState.NOT_PROVISIONED
        }

        val modelVal = validateModelAsset(m)
        when (modelVal) {
            is ModelValidationResult.NotFound -> return ModelState.NOT_PROVISIONED
            is ModelValidationResult.InvalidHeader -> return ModelState.MODEL_INVALID
            is ModelValidationResult.Truncated -> return ModelState.MODEL_INVALID
            is ModelValidationResult.Incompatible -> return ModelState.MODEL_INCOMPATIBLE
            is ModelValidationResult.UnknownIdentity -> {
                val tokVal = validateTokenizerAsset(t)
                when (tokVal) {
                    is TokenizerValidationResult.NotFound -> return ModelState.NOT_PROVISIONED
                    is TokenizerValidationResult.Valid -> return ModelState.UNVERIFIED
                    else -> return ModelState.TOKENIZER_MISMATCH
                }
            }
            is ModelValidationResult.Valid -> {
                val tokVal = validateTokenizerAsset(t)
                when (tokVal) {
                    is TokenizerValidationResult.NotFound -> return ModelState.NOT_PROVISIONED
                    is TokenizerValidationResult.Invalid -> return ModelState.TOKENIZER_MISMATCH
                    is TokenizerValidationResult.FormatMismatch -> return ModelState.TOKENIZER_MISMATCH
                    is TokenizerValidationResult.Valid -> {
                        // Check pairing compatibility
                        val isSpinQuant = modelVal.profile.profileId == ModelManifest.LLAMA_3_2_1B_SPINQUANT.profileId
                        if (isSpinQuant && !tokVal.isJson) {
                            return ModelState.TOKENIZER_MISMATCH
                        }
                        return ModelState.READY
                    }
                }
            }
        }
    }

    fun getModelValidationReport(): String {
        val m = modelFile
        val t = tokenizerFile
        val sb = StringBuilder()
        sb.appendLine("Model File: ${m.name} (${if (m.exists()) "${m.length()} bytes" else "MISSING"})")
        when (val mv = validateModelAsset(m)) {
            is ModelValidationResult.NotFound -> sb.appendLine("  Status: NOT FOUND")
            is ModelValidationResult.InvalidHeader -> sb.appendLine("  Status: INVALID HEADER (${mv.reason})")
            is ModelValidationResult.Truncated -> sb.appendLine("  Status: TRUNCATED (${mv.actualBytes} bytes vs expected ${mv.expectedBytes} for ${mv.profileName})")
            is ModelValidationResult.Incompatible -> sb.appendLine("  Status: INCOMPATIBLE (${mv.reason})")
            is ModelValidationResult.UnknownIdentity -> sb.appendLine("  Status: UNVERIFIED IDENTITY (${mv.filename}, ${mv.actualBytes} bytes)")
            is ModelValidationResult.Valid -> sb.appendLine("  Status: VALID (Profile: ${mv.profile.displayName}, Magic: ${mv.hasExecuTorchMagic})")
        }
        sb.appendLine("Tokenizer File: ${t.name} (${if (t.exists()) "${t.length()} bytes" else "MISSING"})")
        when (val tv = validateTokenizerAsset(t)) {
            is TokenizerValidationResult.NotFound -> sb.appendLine("  Status: NOT FOUND")
            is TokenizerValidationResult.Invalid -> sb.appendLine("  Status: INVALID (${tv.reason})")
            is TokenizerValidationResult.FormatMismatch -> sb.appendLine("  Status: MISMATCH (${tv.reason})")
            is TokenizerValidationResult.Valid -> sb.appendLine("  Status: VALID (isJson=${tv.isJson})")
        }
        sb.appendLine("Composite State: ${getModelState()}")
        return sb.toString().trim()
    }

    fun isReady(): Boolean = getModelState() == ModelState.READY || getModelState() == ModelState.UNVERIFIED

    fun getAvailableStorageBytes(): Long {
        if (context == null) {
            return modelsDir.usableSpace.takeIf { it > 0L } ?: -1L
        }
        return try {
            val stat = StatFs(context.filesDir?.absolutePath ?: modelsDir.absolutePath)
            val statBytes = stat.availableBlocksLong * stat.blockSizeLong
            if (statBytes > 0L) statBytes else (modelsDir.usableSpace.takeIf { it > 0L } ?: -1L)
        } catch (e: Exception) {
            modelsDir.usableSpace.takeIf { it > 0L } ?: -1L
        }
    }

    fun getAvailableRamBytes(): Long {
        return try {
            val actManager = context?.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
            if (actManager != null) {
                val memInfo = ActivityManager.MemoryInfo()
                actManager.getMemoryInfo(memInfo)
                memInfo.availMem
            } else {
                -1L
            }
        } catch (e: Exception) {
            -1L
        }
    }

    fun isArm64Supported(): Boolean {
        val abis = Build.SUPPORTED_ABIS ?: emptyArray()
        return abis.any { it.contains("arm64") || it.contains("aarch64") }
    }

    fun getHardwareSummary(): Map<String, String> {
        val actManager = context?.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val memInfo = ActivityManager.MemoryInfo()
        actManager?.getMemoryInfo(memInfo)

        return mapOf(
            "supported_abis" to (Build.SUPPORTED_ABIS?.joinToString() ?: "unknown"),
            "cpu_abi" to (Build.CPU_ABI ?: "unknown"),
            "is_arm64" to isArm64Supported().toString(),
            "available_ram_mb" to ((memInfo.availMem) / (1024 * 1024)).toString(),
            "total_ram_mb" to ((memInfo.totalMem) / (1024 * 1024)).toString(),
            "low_memory" to memInfo.lowMemory.toString(),
            "storage_free_mb" to (getAvailableStorageBytes() / (1024 * 1024)).toString(),
            "model_ready" to isReady().toString(),
            "model_size_mb" to (if (modelFile.exists()) (modelFile.length() / (1024 * 1024)).toString() else "0")
        )
    }

    /**
     * Downloads the pinned Llama 3.2 1B SpinQuant rollback baseline and matching tokenizer
     * into app-private storage with resumable HTTP Range transfers & SHA-256 verification.
     */
    suspend fun downloadModelAndTokenizer(
        onProgress: (DownloadProgress) -> Unit
    ): Boolean {
        val spec = ModelManifest.LLAMA_3_2_1B_SPINQUANT
        return downloadVerifiedRelease(
            modelUrls = listOf(spec.modelDownloadUrl),
            modelDestName = DEFAULT_MODEL_NAME,
            expectedModelSha256 = spec.modelSha256,
            expectedModelSizeBytes = spec.modelSizeBytes,
            tokenizerUrls = listOf(spec.tokenizerDownloadUrl),
            tokenizerDestName = DEFAULT_TOKENIZER_NAME,
            expectedTokenizerSha256 = spec.tokenizerSha256,
            onProgress = onProgress
        )
    }

    /**
     * Resumable, SHA-256 verified release downloader supporting both the rollback Llama baseline
     * and Harsh's future Qwen 2.5 1.5B `.pte` handover release.
     */
    suspend fun downloadVerifiedRelease(
        modelUrls: List<String>,
        modelDestName: String = DEFAULT_MODEL_NAME,
        expectedModelSha256: String,
        expectedModelSizeBytes: Long,
        tokenizerUrls: List<String>,
        tokenizerDestName: String = DEFAULT_TOKENIZER_NAME,
        expectedTokenizerSha256: String = "",
        onProgress: (DownloadProgress) -> Unit
    ): Boolean = withContext(Dispatchers.IO) {
        downloadControlState = DownloadControlState.ACTIVE
        transientLifecyclePhase = ModelLifecycleState.DOWNLOADING
        lastLifecycleError = null
        val freeSpace = getAvailableStorageBytes()
        val minRequiredSpace = (expectedModelSizeBytes + 250_000_000L).coerceAtLeast(128_000_000L)
        if (freeSpace in 0 until minRequiredSpace) {
            transientLifecyclePhase = null
            lastLifecycleError = "Insufficient storage: ${freeSpace / (1024 * 1024)}MB available, ${minRequiredSpace / (1024 * 1024)}MB required"
            onProgress(
                DownloadProgress(
                    bytesDownloaded = 0,
                    totalBytes = minRequiredSpace,
                    percent = 0f,
                    currentFileName = modelDestName,
                    speedMbPerSec = 0f,
                    error = lastLifecycleError
                )
            )
            return@withContext false
        }

        // 1. Download Tokenizer first (with SHA-256 verification when pinned)
        val tokenizerDest = File(modelsDir, tokenizerDestName)
        val tokValidAlready = validateTokenizerAsset(tokenizerDest) is TokenizerValidationResult.Valid &&
            (expectedTokenizerSha256.length != 64 || computeSha256(tokenizerDest).equals(expectedTokenizerSha256, ignoreCase = true))
        if (!tokValidAlready) {
            val tokSuccess = downloadFileWithFallback(
                urls = tokenizerUrls,
                dest = tokenizerDest,
                expectedSha256 = expectedTokenizerSha256.takeIf { it.length == 64 },
                expectedSizeBytes = null
            ) { bytes, total, pct, speed ->
                onProgress(DownloadProgress(bytes, total, pct, tokenizerDestName, speed))
            }
            if (!tokSuccess || validateTokenizerAsset(tokenizerDest) !is TokenizerValidationResult.Valid) {
                transientLifecyclePhase = null
                lastLifecycleError = "Failed to download valid tokenizer (checksum or format invalid)"
                onProgress(DownloadProgress(0, 0, 0f, tokenizerDestName, 0f, error = lastLifecycleError))
                return@withContext false
            }
        }

        // 2. Download Model .pte file with resumable Range + pre-activation SHA-256 validation
        val modelDest = File(modelsDir, modelDestName)
        val modelAlreadyOk = modelDest.exists() &&
            (expectedModelSizeBytes <= 0L || modelDest.length() == expectedModelSizeBytes) &&
            (expectedModelSha256.length != 64 || computeSha256(modelDest).equals(expectedModelSha256, ignoreCase = true))
        if (!modelAlreadyOk) {
            val modelSuccess = downloadFileWithFallback(
                urls = modelUrls,
                dest = modelDest,
                expectedSha256 = expectedModelSha256.takeIf { it.length == 64 },
                expectedSizeBytes = expectedModelSizeBytes.takeIf { it > 0L }
            ) { bytes, total, pct, speed ->
                onProgress(DownloadProgress(bytes, total, pct, modelDestName, speed))
            }
            if (!modelSuccess) {
                val errMsg = when (downloadControlState) {
                    DownloadControlState.PAUSED -> "Download paused — partial progress saved for resume"
                    DownloadControlState.CANCELLED -> "Download cancelled"
                    else -> "Failed to download valid model weights (checksum or transport error)"
                }
                transientLifecyclePhase = null
                if (downloadControlState != DownloadControlState.PAUSED && downloadControlState != DownloadControlState.CANCELLED) {
                    lastLifecycleError = errMsg
                }
                onProgress(DownloadProgress(0, 0, 0f, modelDestName, 0f, error = errMsg))
                return@withContext false
            }
        }

        transientLifecyclePhase = ModelLifecycleState.VERIFYING
        if (!modelDest.exists() || modelDest.length() < 1024L) {
            transientLifecyclePhase = null
            lastLifecycleError = "Integrity verification failed before installation: file missing or too small"
            onProgress(DownloadProgress(0, 0, 0f, modelDestName, 0f, error = lastLifecycleError))
            return@withContext false
        }
        transientLifecyclePhase = ModelLifecycleState.INSTALLING
        val computedModelSha = expectedModelSha256.takeIf { it.length == 64 } ?: computeSha256(modelDest)
        writeVerifiedShaSidecar(modelDest, computedModelSha)
        availableUpdateManifest = null
        transientLifecyclePhase = null
        downloadControlState = DownloadControlState.IDLE
        onProgress(DownloadProgress(modelDest.length(), modelDest.length(), 100f, modelDestName, 0f, isComplete = true))
        return@withContext true
    }

    private fun downloadFileWithFallback(
        urls: List<String>,
        dest: File,
        expectedSha256: String? = null,
        expectedSizeBytes: Long? = null,
        progress: (bytes: Long, total: Long, pct: Float, speed: Float) -> Unit
    ): Boolean {
        for (urlStr in urls) {
            if (downloadControlState == DownloadControlState.PAUSED || downloadControlState == DownloadControlState.CANCELLED) {
                return false
            }
            try {
                Log.i(TAG, "Attempting download from: $urlStr")
                val success = downloadSingleFile(urlStr, dest, expectedSha256, expectedSizeBytes, progress)
                if (downloadControlState == DownloadControlState.PAUSED || downloadControlState == DownloadControlState.CANCELLED) {
                    return false
                }
                if (success && dest.exists() && dest.length() > 1024L) {
                    Log.i(TAG, "Download succeeded from $urlStr: ${dest.length()} bytes")
                    return true
                }
            } catch (e: Exception) {
                Log.w(TAG, "Download attempt failed for $urlStr: ${e.message}")
            }
        }
        return false
    }

    private fun downloadSingleFile(
        urlStr: String,
        dest: File,
        expectedSha256: String? = null,
        expectedSizeBytes: Long? = null,
        progress: (bytes: Long, total: Long, pct: Float, speed: Float) -> Unit
    ): Boolean {
        var currentUrl = urlStr
        var redirects = 0
        val maxRedirects = 8
        var retried416 = false

        val partFile = File(dest.parentFile, dest.name + ".part")
        var existingBytes = if (partFile.exists()) partFile.length() else 0L

        while (redirects < maxRedirects) {
            val url = URL(currentUrl)
            val conn = (url.openConnection() as HttpURLConnection).apply {
                connectTimeout = 15000
                readTimeout = 60000
                instanceFollowRedirects = true
                setRequestProperty("User-Agent", "SuSagiGuardian/3.0 (Android; Arm64)")
                if (existingBytes > 0L) {
                    setRequestProperty("Range", "bytes=$existingBytes-")
                }
            }

            val responseCode = conn.responseCode
            if (responseCode == HttpURLConnection.HTTP_MOVED_TEMP ||
                responseCode == HttpURLConnection.HTTP_MOVED_PERM ||
                responseCode == HttpURLConnection.HTTP_SEE_OTHER ||
                responseCode == 307 || responseCode == 308
            ) {
                val newUrl = conn.getHeaderField("Location")
                conn.disconnect()
                if (!newUrl.isNullOrBlank()) {
                    currentUrl = if (newUrl.startsWith("http")) newUrl else URL(url, newUrl).toString()
                    redirects++
                    Log.i(TAG, "Following HTTP $responseCode redirect ($redirects/$maxRedirects) to: $currentUrl")
                    continue
                } else {
                    return false
                }
            }

            if (responseCode == 416 && !retried416) {
                conn.disconnect()
                retried416 = true
                if (expectedSizeBytes != null && partFile.exists() && partFile.length() == expectedSizeBytes) {
                    // Partial file already holds complete payload; jump straight to hash verification
                    if (expectedSha256 == null || computeSha256(partFile).equals(expectedSha256, ignoreCase = true)) {
                        if (dest.exists()) dest.delete()
                        return partFile.renameTo(dest) && dest.exists()
                    }
                }
                partFile.delete()
                existingBytes = 0L
                continue
            }

            val isResume = (responseCode == HttpURLConnection.HTTP_PARTIAL)
            val isOk = (responseCode == HttpURLConnection.HTTP_OK)

            if (!isOk && !isResume) {
                Log.w(TAG, "Download failed with HTTP response $responseCode from $currentUrl")
                conn.disconnect()
                return false
            }

            val totalLength = if (isResume) {
                conn.contentLengthLong + existingBytes
            } else {
                existingBytes = 0L
                conn.contentLengthLong
            }

            val fos = FileOutputStream(partFile, isResume)
            val buffer = ByteArray(128 * 1024)
            var bytesRead: Int
            var downloaded = existingBytes
            val startTime = System.currentTimeMillis()
            var lastUpdate = System.currentTimeMillis()

            try {
                conn.inputStream.use { input ->
                    fos.use { output ->
                        while (input.read(buffer).also { bytesRead = it } != -1) {
                            when (downloadControlState) {
                                DownloadControlState.PAUSED -> {
                                    output.flush()
                                    return false
                                }
                                DownloadControlState.CANCELLED -> {
                                    partFile.delete()
                                    return false
                                }
                                else -> Unit
                            }
                            output.write(buffer, 0, bytesRead)
                            downloaded += bytesRead

                            val now = System.currentTimeMillis()
                            if (now - lastUpdate > 500) {
                                val elapsedSec = (now - startTime) / 1000f
                                val speedMb = if (elapsedSec > 0) (downloaded - existingBytes) / (1024f * 1024f) / elapsedSec else 0f
                                val pct = if (totalLength > 0) (downloaded.toFloat() / totalLength.toFloat()) * 100f else 0f
                                progress(downloaded, totalLength, pct, speedMb)
                                lastUpdate = now
                            }
                        }
                    }
                }
            } finally {
                conn.disconnect()
            }

            if (expectedSizeBytes != null && partFile.length() != expectedSizeBytes) {
                Log.w(TAG, "Size check failed for ${partFile.name}: got ${partFile.length()}, expected $expectedSizeBytes")
                return false
            }
            if (expectedSha256 != null) {
                val actualHash = computeSha256(partFile)
                if (!actualHash.equals(expectedSha256, ignoreCase = true)) {
                    Log.e(TAG, "SHA-256 verification failed for ${partFile.name}: expected $expectedSha256 got $actualHash")
                    partFile.delete()
                    return false
                }
            }

            if (dest.exists()) dest.delete()
            val renamed = partFile.renameTo(dest)
            return renamed && dest.exists()
        }

        return false
    }

    fun provisionFromLocalFile(sourceModel: File, sourceTokenizer: File): Boolean {
        return try {
            if (!sourceModel.exists() || !sourceTokenizer.exists()) {
                Log.e(TAG, "Source files do not exist for provisioning")
                return false
            }
            sourceModel.copyTo(File(modelsDir, sourceModel.name), overwrite = true)
            sourceTokenizer.copyTo(File(modelsDir, sourceTokenizer.name), overwrite = true)
            Log.i(TAG, "Successfully provisioned ExecuTorch Llama model: ${modelFile.length()} bytes")
            true
        } catch (e: Exception) {
            Log.e(TAG, "Failed to copy model files: ${e.message}", e)
            false
        }
    }

    fun importFromUri(uri: android.net.Uri, isTokenizer: Boolean): Boolean {
        return try {
            val destFile = if (isTokenizer) File(modelsDir, DEFAULT_TOKENIZER_NAME) else File(modelsDir, DEFAULT_MODEL_NAME)
            context?.contentResolver?.openInputStream(uri)?.use { input ->
                destFile.outputStream().use { output ->
                    input.copyTo(output)
                }
            }
            Log.i(TAG, "Imported file from URI into ${destFile.absolutePath}: ${destFile.length()} bytes")
            destFile.exists() && destFile.length() > (if (isTokenizer) 1024L else 50_000_000L)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to import from URI: ${e.message}", e)
            false
        }
    }

    fun computeSha256(file: File): String {
        return try {
            val digest = java.security.MessageDigest.getInstance("SHA-256")
            file.inputStream().use { input ->
                val buffer = ByteArray(256 * 1024)
                var bytesRead: Int
                while (input.read(buffer).also { bytesRead = it } != -1) {
                    digest.update(buffer, 0, bytesRead)
                }
            }
            digest.digest().joinToString("") { "%02x".format(it) }
        } catch (e: Exception) {
            ""
        }
    }

    data class ModelIntegrityInfo(
        val fileName: String,
        val sizeBytes: Long,
        val sha256: String,
        val isValid: Boolean
    )

    fun getModelIntegrity(): ModelIntegrityInfo? {
        val f = modelFile
        if (!f.exists() || f.length() < 1024) return null
        val hash = computeSha256(f)
        val validation = validateModelAsset(f)
        val isCryptographicallyValid = if (validation is ModelValidationResult.Valid) {
            hash.equals(validation.profile.modelSha256, ignoreCase = true)
        } else {
            false
        }
        return ModelIntegrityInfo(
            fileName = f.name,
            sizeBytes = f.length(),
            sha256 = hash,
            isValid = isCryptographicallyValid
        )
    }

    /**
     * Validates a candidate model against Harsh's versioned handover manifest and stages it
     * atomically into [modelsDir], preserving rollback safety on mismatch (Directive 021 §10 / Directive 025 Phase 5).
     */
    fun verifyAndStageHandoverCandidate(
        manifestJson: String,
        sourceArtifact: File,
        targetFilename: String = DEFAULT_MODEL_NAME,
        supportedAbis: List<String> = Build.SUPPORTED_ABIS?.toList().orEmpty().ifEmpty { listOf("arm64-v8a") },
        sourceTokenizer: File? = null,
        availableRamMb: Long? = (getAvailableRamBytes() / (1024L * 1024L)).takeIf { it > 0L }
    ): ModelVerificationReport {
        val parsed = ModelHandoverVerifier.parseManifestJson(manifestJson)
        if (parsed.isFailure) {
            return ModelVerificationReport(
                status = ManifestActivationStatus.BLOCKED_ABI_OR_RUNTIME_INCOMPATIBLE,
                manifest = null,
                reasons = listOf(parsed.exceptionOrNull()?.message ?: "INVALID_MANIFEST")
            )
        }
        val report = ModelHandoverVerifier.stageVerifiedArtifactAtomically(
            manifest = parsed.getOrThrow(),
            sourceArtifact = sourceArtifact,
            targetDir = modelsDir,
            targetFilename = targetFilename,
            supportedDeviceAbis = supportedAbis,
            sourceTokenizer = sourceTokenizer,
            availableDeviceRamMb = availableRamMb
        )
        if (report.status == ManifestActivationStatus.VERIFIED_FOR_ACTIVATION) {
            runCatching {
                File(modelsDir, ACTIVE_HANDOVER_MANIFEST_NAME).writeText(manifestJson)
            }
            clearCapabilityCache()
        }
        return report
    }

    fun getActiveHandoverManifest(): com.susagi.agent.contracts.ModelHandoverManifest? {
        val manifestFile = File(modelsDir, ACTIVE_HANDOVER_MANIFEST_NAME)
        if (!manifestFile.exists()) return null
        return runCatching { ModelHandoverVerifier.parseManifestJson(manifestFile.readText()).getOrNull() }.getOrNull()
    }

    @Volatile
    private var cachedCapabilityKey: String? = null

    @Volatile
    private var cachedCapabilityValue: com.susagi.agent.contracts.ModelCapability? = null

    private fun clearCapabilityCache() {
        cachedCapabilityKey = null
        cachedCapabilityValue = null
    }

    /**
     * Resolves the runtime [ModelCapability] dynamically from any verified staged handover manifest
     * (e.g. Harsh's trained Qwen 2.5 1.5B `.pte` using ChatML), preserving exact specialized vs
     * pretrained distinction, falling back cleanly to the pinned Llama 3.2 1B SpinQuant baseline.
     * Caches the verified manifest capability keyed by artifact, tokenizer, manifest file metadata,
     * and device ABIs to avoid re-hashing multi-GB `.pte` files on every orchestrator loop iteration.
     */
    fun resolveActiveModelCapability(): com.susagi.agent.contracts.ModelCapability {
        val manifestFile = File(modelsDir, ACTIVE_HANDOVER_MANIFEST_NAME)
        val activeFile = modelFile
        val tokFile = tokenizerFile
        val supportedAbis = Build.SUPPORTED_ABIS?.toList().orEmpty().ifEmpty { listOf("arm64-v8a") }
        val cacheKey = buildString {
            append(manifestFile.absolutePath).append(':').append(manifestFile.exists()).append(':')
                .append(manifestFile.length()).append(':').append(manifestFile.lastModified()).append('|')
            append(activeFile.absolutePath).append(':').append(activeFile.exists()).append(':')
                .append(activeFile.length()).append(':').append(activeFile.lastModified()).append('|')
            append(tokFile.absolutePath).append(':').append(tokFile.exists()).append(':')
                .append(tokFile.length()).append(':').append(tokFile.lastModified()).append('|')
            append(supportedAbis.joinToString(","))
        }
        val existingKey = cachedCapabilityKey
        val existingCap = cachedCapabilityValue
        if (existingKey == cacheKey && existingCap != null) {
            return existingCap
        }

        val resolved: com.susagi.agent.contracts.ModelCapability = run {
            if (manifestFile.exists()) {
                val manifest = runCatching {
                    ModelHandoverVerifier.parseManifestJson(manifestFile.readText()).getOrNull()
                }.getOrNull()
                if (manifest != null) {
                    val report = ModelHandoverVerifier.verifyCandidate(
                        manifest = manifest,
                        artifactFile = activeFile.takeIf { it.exists() },
                        supportedDeviceAbis = supportedAbis,
                        tokenizerFile = tokFile.takeIf { it.exists() }
                    )
                    val specializedOk = manifest.isSpecializedModel &&
                        !manifest.adapterRevision.startsWith("NONE", ignoreCase = true)
                    if (report.status == ManifestActivationStatus.VERIFIED_FOR_ACTIVATION) {
                        return@run com.susagi.agent.contracts.ModelCapability(
                            modelId = manifest.modelIdentifier,
                            revision = manifest.adapterRevision.ifBlank { manifest.baseModelRevision },
                            chatTemplate = manifest.chatTemplate,
                            supportsNativeToolCalling = true,
                            supportsStructuredJson = manifest.structuredOutputVerified,
                            maxContextTokens = manifest.contextLimit.coerceIn(1024, 4096),
                            runtimeBackend = manifest.targetRuntime.ifBlank { ModelHandoverVerifier.SUPPORTED_RUNTIME },
                            isPretrainedOnly = !specializedOk,
                            originClassification = if (specializedOk) {
                                com.susagi.agent.contracts.ModelOriginClassification.FINE_TUNED_VALIDATED
                            } else {
                                com.susagi.agent.contracts.ModelOriginClassification.PRETRAINED_REFERENCE
                            },
                            adapterSha256 = manifest.adapterRevision.takeIf { it.length == 64 },
                            isSpecializedModel = specializedOk
                        )
                    }
                }
            }
            val baseline = ModelManifest.LLAMA_3_2_1B_SPINQUANT
            com.susagi.agent.contracts.ModelCapability(
                modelId = baseline.profileId,
                revision = baseline.commitRevision,
                chatTemplate = com.susagi.agent.contracts.ModelChatTemplate.LLAMA3_INSTRUCT,
                supportsNativeToolCalling = true,
                supportsStructuredJson = true,
                maxContextTokens = 2048,
                runtimeBackend = ModelHandoverVerifier.SUPPORTED_RUNTIME,
                isPretrainedOnly = true,
                originClassification = com.susagi.agent.contracts.ModelOriginClassification.PRETRAINED_REFERENCE
            )
        }
        cachedCapabilityKey = cacheKey
        cachedCapabilityValue = resolved
        return resolved
    }

    suspend fun installFromHandoverManifestJson(
        manifestJson: String,
        targetFilename: String = "qwen2_5_1_5b_v33_8w_emb8w_xnnpack.pte",
        onProgress: (DownloadProgress) -> Unit
    ): ModelVerificationReport = withContext(Dispatchers.IO) {
        val parsed = ModelHandoverVerifier.parseManifestJson(manifestJson)
        if (parsed.isFailure) {
            lastLifecycleError = parsed.exceptionOrNull()?.message ?: "INVALID_HANDOVER_MANIFEST"
            return@withContext ModelVerificationReport(
                status = ManifestActivationStatus.BLOCKED_ABI_OR_RUNTIME_INCOMPATIBLE,
                manifest = null,
                reasons = listOf(lastLifecycleError!!)
            )
        }
        val manifest = parsed.getOrThrow()
        if (!manifest.approvedProvisioningUrl.startsWith("https://", ignoreCase = true) &&
            !manifest.approvedProvisioningUrl.startsWith("http://127.0.0.1", ignoreCase = true) &&
            !manifest.approvedProvisioningUrl.startsWith("http://10.0.2.2", ignoreCase = true)
        ) {
            lastLifecycleError = "Insecure or unprovisioned download URL: ${manifest.approvedProvisioningUrl}"
            return@withContext ModelVerificationReport(
                status = ManifestActivationStatus.BLOCKED_PENDING_TRAINING_EXPORT,
                manifest = manifest,
                reasons = listOf(lastLifecycleError!!)
            )
        }
        val tmpDir = File(modelsDir, "staging_tmp").apply { mkdirs() }
        val tmpModel = File(tmpDir, targetFilename)
        val tmpTok = File(tmpDir, DEFAULT_TOKENIZER_NAME)
        transientLifecyclePhase = ModelLifecycleState.DOWNLOADING
        lastLifecycleError = null
        try {
            if (manifest.approvedTokenizerUrl.isNotBlank()) {
                val tokOk = downloadFileWithFallback(
                    urls = listOf(manifest.approvedTokenizerUrl),
                    dest = tmpTok,
                    expectedSha256 = manifest.tokenizerSha256.takeIf { it.length == 64 }
                ) { bytes, total, pct, speed ->
                    onProgress(DownloadProgress(bytes, total, pct, DEFAULT_TOKENIZER_NAME, speed))
                }
                if (!tokOk) {
                    lastLifecycleError = "Tokenizer download or checksum verification failed"
                    return@withContext ModelVerificationReport(
                        status = ManifestActivationStatus.BLOCKED_CHECKSUM_MISMATCH,
                        manifest = manifest,
                        reasons = listOf(lastLifecycleError!!)
                    )
                }
            }
            val modelOk = downloadFileWithFallback(
                urls = listOf(manifest.approvedProvisioningUrl),
                dest = tmpModel,
                expectedSha256 = manifest.sha256.takeIf { it.length == 64 },
                expectedSizeBytes = manifest.artifactSizeBytes.takeIf { it > 0L }
            ) { bytes, total, pct, speed ->
                onProgress(DownloadProgress(bytes, total, pct, targetFilename, speed))
            }
            if (!modelOk) {
                lastLifecycleError = "Model package download or SHA-256 verification failed"
                return@withContext ModelVerificationReport(
                    status = ManifestActivationStatus.BLOCKED_CHECKSUM_MISMATCH,
                    manifest = manifest,
                    reasons = listOf(lastLifecycleError!!)
                )
            }
            transientLifecyclePhase = ModelLifecycleState.VERIFYING
            val report = verifyAndStageHandoverCandidate(
                manifestJson = manifestJson,
                sourceArtifact = tmpModel,
                targetFilename = targetFilename,
                sourceTokenizer = tmpTok.takeIf { it.exists() }
            )
            if (report.status == ManifestActivationStatus.VERIFIED_FOR_ACTIVATION) {
                transientLifecyclePhase = ModelLifecycleState.INSTALLING
                writeVerifiedShaSidecar(File(modelsDir, targetFilename), manifest.sha256)
                availableUpdateManifest = null
                onProgress(DownloadProgress(tmpModel.length(), tmpModel.length(), 100f, targetFilename, 0f, isComplete = true))
            } else {
                lastLifecycleError = report.reasons.joinToString("; ")
            }
            report
        } finally {
            transientLifecyclePhase = null
            runCatching { tmpDir.deleteRecursively() }
        }
    }

    /**
     * Rolls back from a staged handover candidate to the preserved `.rollback` baseline artifacts.
     */
    fun rollbackToBaseline(): Boolean {
        clearCapabilityCache()
        return try {
            var restoredAny = false
            modelsDir.listFiles { _, name -> name.endsWith(".rollback") }?.forEach { backup ->
                val targetName = backup.name.removeSuffix(".rollback")
                val target = File(modelsDir, targetName)
                if (target.exists()) target.delete()
                if (backup.renameTo(target)) {
                    restoredAny = true
                }
            }
            if (restoredAny) {
                File(modelsDir, ACTIVE_HANDOVER_MANIFEST_NAME).delete()
                listOf("qwen2_5_1_5b_sgi_xnnpack.pte", "qwen2.5-1.5b-sgi.pte").forEach { staged ->
                    val f = File(modelsDir, staged)
                    if (f.exists() && !File(modelsDir, "$staged.rollback").exists()) {
                        f.delete()
                    }
                }
            }
            restoredAny
        } catch (e: Exception) {
            Log.e(TAG, "Rollback to baseline failed: ${e.message}", e)
            false
        }
    }
}
