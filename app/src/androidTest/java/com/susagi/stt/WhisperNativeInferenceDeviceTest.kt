package com.susagi.stt

import android.test.InstrumentationTestCase
import com.susagi.edgeai.ModelManifest
import com.susagi.stt.whisper.WhisperAudioProcessor
import com.susagi.stt.whisper.WhisperEngineState
import com.susagi.stt.whisper.WhisperModelManager
import com.susagi.stt.whisper.WhisperSttEngine
import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.io.File
import java.security.MessageDigest

/**
 * Strict Arm64 Android on-device acceptance test for real ExecuTorch Whisper ASR.
 * Validates speech asset integrity (Tiny or Small INT8), ET12 headers, native AsrModule loading,
 * and genuine transcription on physical hardware.
 */
class WhisperNativeInferenceDeviceTest : InstrumentationTestCase() {

    private fun computeSha256(file: File): String {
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

    private fun verifyWhisperAssets(): WhisperModelManager {
        val context = instrumentation.targetContext
        val manager = WhisperModelManager(context)
        val modelFile = manager.modelFile
        val preprocessorFile = manager.preprocessorFile
        val tokenizerFile = manager.tokenizerFile

        assertTrue(
            "Whisper model file must exist at ${modelFile.absolutePath}",
            modelFile.exists() && modelFile.isFile && modelFile.length() > 30_000_000L
        )
        assertTrue(
            "Whisper preprocessor file must exist at ${preprocessorFile.absolutePath}",
            preprocessorFile.exists() && preprocessorFile.isFile
        )
        assertTrue(
            "Whisper tokenizer file must exist at ${tokenizerFile.absolutePath}",
            tokenizerFile.exists() && tokenizerFile.isFile
        )

        val (assetsValid, errorReason) = manager.validateAssetsForNativeLoad()
        assertTrue("ET12 pre-flight validation failed: $errorReason", assetsValid)

        val matchedSpec = listOf(ModelManifest.WHISPER_SMALL_ARM, ModelManifest.WHISPER_TINY_ARM)
            .firstOrNull { it.modelFileName == modelFile.name }
        if (matchedSpec != null) {
            assertEquals("Model size must match ModelManifest", matchedSpec.modelSizeBytes, modelFile.length())
            val actualHash = computeSha256(modelFile)
            assertTrue(
                "Model SHA-256 mismatch for ${matchedSpec.profileId}. Expected: ${matchedSpec.modelSha256}, actual: $actualHash",
                actualHash.equals(matchedSpec.modelSha256, ignoreCase = true)
            )
        }

        return manager
    }

    /**
     * Verifies that the native ExecuTorch AsrModule initializes and loads on hardware.
     */
    @Test
    fun testWhisperNativeSmoke_loadAndInitialize() {
        val manager = verifyWhisperAssets()
        val context = instrumentation.targetContext
        val engine = WhisperSttEngine(context, manager)

        try {
            val loaded = engine.load()
            assertTrue("Whisper AsrModule must load successfully with zero error codes", loaded)
            assertTrue("Whisper engine must report ready", engine.isReady)
            assertEquals(WhisperEngineState.LOADED, engine.engineState)
        } finally {
            engine.close()
        }
    }

    /**
     * Verifies native AsrModule.transcribe() completes cleanly on a 16kHz WAV without JNI errors or crashes.
     * Note: a pure 440 Hz tone contains no speech, so empty decoded text is acceptable here; real speech
     * accuracy is validated by [testWhisperNativeAcceptance_realSpeechWavIfProvisioned].
     */
    @Test
    fun testWhisperNativeSmoke_nativeTranscribeInvocationDoesNotCrash() {
        val manager = verifyWhisperAssets()
        val context = instrumentation.targetContext
        val engine = WhisperSttEngine(context, manager)
        assertTrue("Whisper engine load failed", engine.load())

        val processor = WhisperAudioProcessor(manager.tempAudioDir)
        val sampleCount = 25600
        val pcmBytes = ByteArray(sampleCount * 2)
        for (i in 0 until sampleCount) {
            val sample = (Math.sin(2.0 * Math.PI * 440.0 * i / 16000.0) * 16000).toInt().toShort()
            pcmBytes[i * 2] = (sample.toInt() and 0xFF).toByte()
            pcmBytes[i * 2 + 1] = ((sample.toInt() shr 8) and 0xFF).toByte()
        }

        val wavFile = processor.processPcmChunk(pcmBytes) ?: processor.flush()
        assertNotNull("Processor must generate a valid WAV segment", wavFile)

        try {
            runBlocking {
                val result = engine.transcribeWav(wavFile!!, language = "en")
                android.util.Log.i(
                    "WhisperDeviceTest",
                    "Native Whisper invocation: state=${result.state}, latency=${result.latencyMs}ms, tokens=${result.tokensGenerated}"
                )
                assertTrue("Native inference must record non-negative latency", result.latencyMs >= 0L)
                assertNotSame(
                    "Native AsrModule invocation must not enter ERROR state: ${result.errorMessage}",
                    WhisperEngineState.ERROR,
                    result.state
                )
            }
        } finally {
            wavFile?.delete()
            processor.cleanupTempFiles()
            engine.close()
        }
    }

    /**
     * When a consented 16kHz mono speech WAV is staged on the handset at
     * /sdcard/Download/whisper_test_speech.wav or filesDir/whisper/test_speech.wav,
     * verifies genuine non-empty native transcription.
     */
    @Test
    fun testWhisperNativeAcceptance_realSpeechWavIfProvisioned() {
        val manager = verifyWhisperAssets()
        val context = instrumentation.targetContext
        val speechWav = listOf(
            File(manager.whisperDir, "test_speech.wav"),
            File("/sdcard/Download/whisper_test_speech.wav"),
            File("/sdcard/Download/whisper/test_speech.wav")
        ).firstOrNull { it.exists() && WhisperAudioProcessor.isValidWavFile(it) }

        if (speechWav == null) {
            android.util.Log.i(
                "WhisperDeviceTest",
                "SKIPPED real-speech assertion: stage a 16kHz mono WAV at /sdcard/Download/whisper_test_speech.wav to verify live WER/RTF."
            )
            return
        }

        val engine = WhisperSttEngine(context, manager)
        assertTrue("Whisper engine load failed", engine.load())
        try {
            runBlocking {
                val result = engine.transcribeWav(speechWav, language = "en")
                android.util.Log.i(
                    "WhisperDeviceTest",
                    "Real-speech RTF=${result.realTimeFactor}x, latency=${result.latencyMs}ms, chars=${result.text.length}"
                )
                assertTrue("Real speech transcription must succeed: ${result.errorMessage}", result.isSuccess)
                assertTrue("Real speech transcription must be non-blank", result.text.isNotBlank())
            }
        } finally {
            engine.close()
        }
    }
}
