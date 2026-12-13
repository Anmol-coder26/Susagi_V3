package com.susagi.stt.whisper

import android.app.ActivityManager
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.StatFs
import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * WhisperModelManager
 *
 * Manages ExecuTorch Whisper speech recognition model files (.pte), preprocessor (.pte),
 * and tokenizer assets on the Android device.
 * Supports:
 * - App-private storage provisioning (/data/user/0/com.guardian.app/files/whisper)
 * - In-app direct downloads with multi-hop HTTP 301/302/307 redirect resolution
 * - Safe URI file importing from phone storage or SD card
 * - SHA-256 integrity verification
 * - Hardware and memory capacity checks
 */
class WhisperModelManager(private val context: Context) {

    companion object {
        private const val TAG = "WhisperModelManager"
        const val WHISPER_DIR_NAME = "whisper"

        const val DEFAULT_MODEL_NAME = "whisper_small_vivo_executorch_optimized.pte"
        const val DEFAULT_PREPROCESSOR_NAME = "whisper_preprocessor.pte"
        const val DEFAULT_TOKENIZER_NAME = "tokenizer.json"

        const val TINY_MODEL_NAME = "whisper_tiny_vivo_executorch_optimized.pte"

        // Candidate model filenames supported by ExecuTorch runtime
        val CANDIDATE_MODEL_NAMES = listOf(
            "whisper_small_vivo_executorch_optimized.pte",
            "whisper_tiny_vivo_executorch_optimized.pte",
            "whisper_small.pte",
            "whisper.pte",
            "whisper_tiny.pte"
        )

        val CANDIDATE_PREPROCESSOR_NAMES = listOf(
            "whisper_preprocessor.pte",
            "preprocessor.pte"
        )

        val CANDIDATE_TOKENIZER_NAMES = listOf(
            "tokenizer.json",
            "tokenizer.bin",
            "tokenizer.model"
        )

        // Official Arm Whisper ExecuTorch model endpoints on Hugging Face (Arm/whisper-small-int8-xnnpack-executorch)
        const val HF_MODEL_URL = "https://huggingface.co/Arm/whisper-small-int8-xnnpack-executorch/resolve/main/whisper_small_vivo_executorch_optimized.pte"
        const val HF_PREPROCESSOR_URL = "https://huggingface.co/Arm/whisper-small-int8-xnnpack-executorch/resolve/main/whisper_preprocessor.pte"
        const val HF_TOKENIZER_URL = "https://huggingface.co/Arm/whisper-small-int8-xnnpack-executorch/resolve/main/tokenizer.json"

        const val HF_TINY_MODEL_URL = "https://huggingface.co/Arm/whisper-tiny-int8-xnnpack-executorch/resolve/main/whisper_tiny_vivo_executorch_optimized.pte"

        private fun logD(msg: String) { try { Log.d(TAG, msg) } catch (_: Throwable) { println("[$TAG] $msg") } }
        private fun logI(msg: String) { try { Log.i(TAG, msg) } catch (_: Throwable) { println("[$TAG] $msg") } }
        private fun logW(msg: String) { try { Log.w(TAG, msg) } catch (_: Throwable) { println("[$TAG] $msg") } }
        private fun logE(msg: String, t: Throwable? = null) { try { Log.e(TAG, msg, t) } catch (_: Throwable) { println("[$TAG] $msg ${t?.message ?: ""}") } }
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

    val whisperDir: File
        get() = File(context.filesDir, WHISPER_DIR_NAME).apply { if (!exists()) mkdirs() }

    val tempAudioDir: File
        get() = File(context.cacheDir, "whisper_temp").apply { if (!exists()) mkdirs() }

    /**
     * Resolves all candidate directories where Whisper assets might be located.
     * Includes app-internal storage, device Downloads folder, external files, and adb tmp.
     */
    fun getCandidateDirectories(): List<File> {
        val dirs = mutableListOf<File>()
        dirs.add(whisperDir)

        // 1. Android public Download directory
        try {
            val pubDownload = android.os.Environment.getExternalStoragePublicDirectory(android.os.Environment.DIRECTORY_DOWNLOADS)
            if (pubDownload != null && pubDownload.exists() && pubDownload.canRead()) {
                dirs.add(pubDownload)
                dirs.add(File(pubDownload, "whisper"))
                dirs.add(File(pubDownload, "susagi"))
            }
        } catch (_: Throwable) {}

        // 2. App-specific external storage
        try {
            context.getExternalFilesDir(android.os.Environment.DIRECTORY_DOWNLOADS)?.let {
                if (it.exists() && it.canRead()) dirs.add(it)
            }
            context.getExternalFilesDir(null)?.let {
                if (it.exists() && it.canRead()) {
                    dirs.add(it)
                    dirs.add(File(it, "whisper"))
                    dirs.add(File(it, "models"))
                    dirs.add(File(it, "Download"))
                }
            }
        } catch (_: Throwable) {}

        // 3. Well-known Android filesystem locations
        val wellKnownPaths = listOf(
            "/sdcard/Download",
            "/sdcard/Download/whisper",
            "/sdcard/Download/susagi",
            "/storage/emulated/0/Download",
            "/storage/emulated/0/Download/whisper",
            "/storage/emulated/0/Download/susagi",
            "/data/local/tmp/whisper"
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
     * Resolves the active Whisper model file (> 30MB).
     */
    val modelFile: File
        get() {
            val searchDirs = getCandidateDirectories()
            for (dir in searchDirs) {
                for (name in CANDIDATE_MODEL_NAMES) {
                    val f = File(dir, name)
                    if (f.exists() && f.length() > 30_000_000L) return f
                }
            }
            for (dir in searchDirs) {
                try {
                    val anyPte = dir.listFiles { _, n -> n.endsWith(".pte") && !n.contains("preprocessor") }
                        ?.firstOrNull { it.length() > 30_000_000L }
                    if (anyPte != null) return anyPte
                } catch (_: Throwable) {}
            }

            return File(whisperDir, DEFAULT_MODEL_NAME)
        }

    /**
     * Resolves the active preprocessor file (> 10KB).
     */
    val preprocessorFile: File
        get() {
            val searchDirs = getCandidateDirectories()
            for (dir in searchDirs) {
                for (name in CANDIDATE_PREPROCESSOR_NAMES) {
                    val f = File(dir, name)
                    if (f.exists() && f.length() > 10_000L) return f
                }
            }
            for (dir in searchDirs) {
                try {
                    val anyPrep = dir.listFiles { _, n -> n.contains("preprocessor") && n.endsWith(".pte") }
                        ?.firstOrNull { it.length() > 10_000L }
                    if (anyPrep != null) return anyPrep
                } catch (_: Throwable) {}
            }

            return File(whisperDir, DEFAULT_PREPROCESSOR_NAME)
        }

    /**
     * Resolves the active tokenizer file (> 1KB).
     */
    val tokenizerFile: File
        get() {
            val searchDirs = getCandidateDirectories()
            for (dir in searchDirs) {
                for (name in CANDIDATE_TOKENIZER_NAMES) {
                    val f = File(dir, name)
                    if (f.exists() && f.length() > 1024L) return f
                }
            }
            for (dir in searchDirs) {
                try {
                    val anyTok = dir.listFiles { _, n -> n.contains("tokenizer") }
                        ?.firstOrNull { it.length() > 1024L }
                    if (anyTok != null) return anyTok
                } catch (_: Throwable) {}
            }

            return File(whisperDir, DEFAULT_TOKENIZER_NAME)
        }

    /**
     * Synchronous URI import helper for file pickers.
     */
    fun importFromUriSync(uri: Uri, targetFileName: String): Boolean {
        return try {
            val targetFile = File(whisperDir, targetFileName)
            context.contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(targetFile).use { output ->
                    input.copyTo(output)
                }
            }
            targetFile.exists() && targetFile.length() > 0
        } catch (e: Exception) {
            logE("Error importing $targetFileName: ${e.message}", e)
            false
        }
    }

    /**
     * Returns true if all required model assets are present on device storage.
     */
    fun isReady(): Boolean {
        val modelOk = modelFile.exists() && modelFile.length() > 30_000_000L
        val prepOk = preprocessorFile.exists() && preprocessorFile.length() > 10_000L
        val tokOk = tokenizerFile.exists() && tokenizerFile.length() > 1024L
        return modelOk && prepOk && tokOk
    }

    /**
     * Checks ExecuTorch FlatBuffer magic ("ET12" at bytes 4..7) before native JNI load.
     */
    fun hasValidExecuTorchMagic(file: File): Boolean {
        if (!file.exists() || !file.isFile || file.length() < 1024L) return false
        return try {
            val header = ByteArray(16)
            val read = file.inputStream().use { it.read(header) }
            read >= 8 &&
                header[4] == 0x45.toByte() && // 'E'
                header[5] == 0x54.toByte() && // 'T'
                header[6] == 0x31.toByte() && // '1'
                header[7] == 0x32.toByte()    // '2'
        } catch (_: Throwable) {
            false
        }
    }

    /**
     * Validates asset presence, minimum bounds, ET12 magic headers, and pinned SHA-256 integrity
     * (when file size matches a known Whisper release or strict check requested) before native load.
     */
    fun validateAssetsForNativeLoad(verifySha256: Boolean = true): Pair<Boolean, String?> {
        if (!isReady()) {
            return false to "Whisper model assets missing (model, preprocessor, or tokenizer)"
        }
        val m = modelFile
        val p = preprocessorFile
        if (!hasValidExecuTorchMagic(m)) {
            return false to "Whisper model failed ET12 FlatBuffer header check: ${m.name}"
        }
        if (!hasValidExecuTorchMagic(p)) {
            return false to "Whisper preprocessor failed ET12 FlatBuffer header check: ${p.name}"
        }
        if (verifySha256) {
            val matchedSpec = listOf(
                com.susagi.edgeai.ModelManifest.WHISPER_SMALL_ARM,
                com.susagi.edgeai.ModelManifest.WHISPER_TINY_ARM
            ).firstOrNull { spec ->
                m.name.equals(spec.modelFileName, ignoreCase = true) || m.length() == spec.modelSizeBytes
            }
            if (matchedSpec != null) {
                if (m.length() != matchedSpec.modelSizeBytes) {
                    return false to "Whisper model size mismatch for ${matchedSpec.profileId}: expected ${matchedSpec.modelSizeBytes}, got ${m.length()}"
                }
                val digest = MessageDigest.getInstance("SHA-256")
                val buf = ByteArray(65536)
                m.inputStream().use { fis ->
                    var n: Int
                    while (fis.read(buf).also { n = it } != -1) digest.update(buf, 0, n)
                }
                val actualSha = digest.digest().joinToString("") { "%02x".format(it) }
                if (!actualSha.equals(matchedSpec.modelSha256, ignoreCase = true)) {
                    return false to "Whisper SHA-256 mismatch for ${matchedSpec.profileId}: expected ${matchedSpec.modelSha256}, got $actualSha"
                }
            }
        }
        return true to null
    }

    /**
     * Imports a file from an Android content Uri into the whisper directory.
     */
    suspend fun importFromUri(uri: Uri, targetFileName: String): Result<File> = withContext(Dispatchers.IO) {
        try {
            logI("Importing $targetFileName from URI: $uri")
            val targetFile = File(whisperDir, targetFileName)
            val tempFile = File(whisperDir, "$targetFileName.import.tmp")

            context.contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(tempFile).use { output ->
                    val buffer = ByteArray(65536)
                    var bytesRead: Int
                    while (input.read(buffer).also { bytesRead = it } != -1) {
                        output.write(buffer, 0, bytesRead)
                    }
                    output.flush()
                }
            } ?: return@withContext Result.failure(Exception("Cannot open input stream for URI"))

            if (tempFile.length() < 100L) {
                tempFile.delete()
                return@withContext Result.failure(Exception("Imported file is too small or empty (${tempFile.length()} bytes)"))
            }

            if (targetFile.exists()) targetFile.delete()
            if (!tempFile.renameTo(targetFile)) {
                tempFile.copyTo(targetFile, overwrite = true)
                tempFile.delete()
            }

            logI("Imported $targetFileName successfully: ${targetFile.length()} bytes")
            Result.success(targetFile)
        } catch (e: Exception) {
            logE("Failed to import from URI: ${e.message}", e)
            Result.failure(e)
        }
    }

    /**
     * Downloads all three Whisper assets (model, preprocessor, tokenizer) sequentially.
     */
    suspend fun downloadWhisperAssets(
        onProgress: (DownloadProgress) -> Unit
    ): Result<Unit> = withContext(Dispatchers.IO) {
        try {
            // Check disk space (need at least 450 MB free)
            val freeSpace = getFreeStorageBytes()
            if (freeSpace < 450_000_000L) {
                return@withContext Result.failure(
                    Exception("Insufficient mobile storage: ${freeSpace / (1024 * 1024)} MB available, 450 MB required.")
                )
            }

            val spec = com.susagi.edgeai.ModelManifest.WHISPER_SMALL_ARM
            val itemsToDownload = listOf(
                Triple(spec.tokenizerDownloadUrl, DEFAULT_TOKENIZER_NAME, spec.tokenizerSha256 to spec.tokenizerSizeBytes),
                Triple(spec.preprocessorDownloadUrl, DEFAULT_PREPROCESSOR_NAME, spec.preprocessorSha256 to spec.preprocessorSizeBytes),
                Triple(spec.modelDownloadUrl, DEFAULT_MODEL_NAME, spec.modelSha256 to spec.modelSizeBytes)
            )

            for ((url, fileName, expectedMeta) in itemsToDownload) {
                val (expectedSha, expectedSize) = expectedMeta
                val targetFile = File(whisperDir, fileName)
                if (targetFile.exists() && targetFile.length() == expectedSize && computeSha256(targetFile).equals(expectedSha, ignoreCase = true)) {
                    logI("File $fileName already verified (${targetFile.length()} bytes), skipping download.")
                    continue
                }

                logI("Starting pinned download of $fileName from $url")
                val downloadResult = downloadWithRedirects(url, fileName, onProgress)
                if (downloadResult.isFailure) {
                    return@withContext Result.failure(downloadResult.exceptionOrNull() ?: Exception("Failed to download $fileName"))
                }
                val downloadedFile = downloadResult.getOrNull()!!
                val actualSha = computeSha256(downloadedFile)
                if (!actualSha.equals(expectedSha, ignoreCase = true)) {
                    downloadedFile.delete()
                    return@withContext Result.failure(
                        SecurityException("SHA-256 verification failed for $fileName (expected $expectedSha, got $actualSha)")
                    )
                }
            }

            onProgress(
                DownloadProgress(
                    bytesDownloaded = 416_700_000L,
                    totalBytes = 416_700_000L,
                    percent = 100f,
                    currentFileName = "Complete",
                    speedMbPerSec = 0f,
                    isComplete = true
                )
            )

            Result.success(Unit)
        } catch (e: Exception) {
            logE("Whisper asset download error: ${e.message}", e)
            Result.failure(e)
        }
    }

    private suspend fun downloadWithRedirects(
        initialUrl: String,
        targetFileName: String,
        onProgress: (DownloadProgress) -> Unit
    ): Result<File> = withContext(Dispatchers.IO) {
        val targetFile = File(whisperDir, targetFileName)
        val tempFile = File(whisperDir, "$targetFileName.download.tmp")

        try {
            var currentUrl = initialUrl
            var connection: HttpURLConnection? = null
            var redirectCount = 0
            val maxRedirects = 8

            while (redirectCount < maxRedirects) {
                val urlObj = URL(currentUrl)
                connection = (urlObj.openConnection() as HttpURLConnection).apply {
                    connectTimeout = 15000
                    readTimeout = 30000
                    instanceFollowRedirects = false
                    setRequestProperty("User-Agent", "SuSagiGuardian-Android-ExecuTorch/3.1")
                }

                val responseCode = connection.responseCode
                if (responseCode == HttpURLConnection.HTTP_MOVED_PERM ||
                    responseCode == HttpURLConnection.HTTP_MOVED_TEMP ||
                    responseCode == HttpURLConnection.HTTP_SEE_OTHER ||
                    responseCode == 307 || responseCode == 308) {
                    val location = connection.getHeaderField("Location")
                        ?: return@withContext Result.failure(Exception("Redirect with missing Location header"))
                    currentUrl = if (location.startsWith("http://") || location.startsWith("https://")) {
                        location
                    } else {
                        val base = URL(currentUrl)
                        URL(base, location).toString()
                    }
                    redirectCount++
                    connection.disconnect()
                } else if (responseCode in 200..299) {
                    break
                } else {
                    return@withContext Result.failure(Exception("HTTP error $responseCode downloading $targetFileName"))
                }
            }

            val conn = connection ?: return@withContext Result.failure(Exception("Connection failed"))
            val totalBytes = conn.contentLengthLong.let { if (it > 0) it else 414_000_000L }

            var downloadedBytes = 0L
            val startTime = System.currentTimeMillis()
            var lastProgressTime = startTime

            conn.inputStream.use { input ->
                FileOutputStream(tempFile).use { output ->
                    val buffer = ByteArray(65536)
                    var bytesRead: Int
                    while (input.read(buffer).also { bytesRead = it } != -1) {
                        output.write(buffer, 0, bytesRead)
                        downloadedBytes += bytesRead

                        val now = System.currentTimeMillis()
                        if (now - lastProgressTime > 250) {
                            val elapsedSec = (now - startTime) / 1000f
                            val speedMb = if (elapsedSec > 0) (downloadedBytes / (1024f * 1024f)) / elapsedSec else 0f
                            val pct = if (totalBytes > 0) (downloadedBytes.toFloat() / totalBytes) * 100f else 0f
                            onProgress(
                                DownloadProgress(
                                    bytesDownloaded = downloadedBytes,
                                    totalBytes = totalBytes,
                                    percent = pct.coerceIn(0f, 99.9f),
                                    currentFileName = targetFileName,
                                    speedMbPerSec = speedMb
                                )
                            )
                            lastProgressTime = now
                        }
                    }
                    output.flush()
                }
            }

            if (tempFile.length() < 1024L) {
                tempFile.delete()
                return@withContext Result.failure(Exception("Downloaded file too small: ${tempFile.length()} bytes"))
            }

            if (targetFile.exists()) targetFile.delete()
            if (!tempFile.renameTo(targetFile)) {
                tempFile.copyTo(targetFile, overwrite = true)
                tempFile.delete()
            }

            logI("Download complete for $targetFileName (${targetFile.length()} bytes)")
            Result.success(targetFile)
        } catch (e: Exception) {
            if (tempFile.exists()) tempFile.delete()
            Result.failure(e)
        }
    }

    /**
     * Computes the SHA-256 checksum of a file.
     */
    suspend fun computeSha256(file: File): String = withContext(Dispatchers.IO) {
        if (!file.exists()) return@withContext "FILE_NOT_FOUND"
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { fis ->
            val buffer = ByteArray(65536)
            var n: Int
            while (fis.read(buffer).also { n = it } != -1) {
                digest.update(buffer, 0, n)
            }
        }
        digest.digest().joinToString("") { "%02x".format(it) }
    }

    fun getFreeStorageBytes(): Long {
        return try {
            val stat = StatFs(context.filesDir.absolutePath)
            stat.availableBlocksLong * stat.blockSizeLong
        } catch (_: Exception) {
            Long.MAX_VALUE
        }
    }

    fun getAvailableRamBytes(): Long {
        return try {
            val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
            val memInfo = ActivityManager.MemoryInfo()
            am?.getMemoryInfo(memInfo)
            memInfo.availMem
        } catch (_: Exception) {
            Long.MAX_VALUE
        }
    }
}
