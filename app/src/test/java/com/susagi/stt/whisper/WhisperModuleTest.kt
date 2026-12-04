package com.susagi.stt.whisper

import com.susagi.stt.DualSttController
import com.susagi.stt.SttEngineMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

class WhisperModuleTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private lateinit var testTempDir: File

    @Before
    fun setup() {
        testTempDir = tempFolder.newFolder("whisper_test")
    }

    @Test
    fun testWhisperDecoder_stripsSpecialTokensAndTimestamps() {
        val rawInput = "<|startoftranscript|><|hi|><|transcribe|><|notimestamps|>यह एक डिजिटल अरेस्ट फ्रॉड कॉल है<|endoftext|>"
        val decoded = WhisperDecoder.decode(rawInput)
        assertEquals("यह एक डिजिटल अरेस्ट फ्रॉड कॉल है", decoded)
    }

    @Test
    fun testWhisperDecoder_stripsTimestampTokens() {
        val rawInput = "<|0.00|>Hello Inspector<|1.50|> please stay on the video call <|3.20|><|endoftext|>"
        val decoded = WhisperDecoder.decode(rawInput)
        assertEquals("Hello Inspector please stay on the video call", decoded)
    }

    @Test
    fun testWhisperDecoder_languageTokens() {
        assertEquals("<|hi|>", WhisperDecoder.getLanguageToken("hi"))
        assertEquals("<|en|>", WhisperDecoder.getLanguageToken("en"))
        assertEquals("<|ta|>", WhisperDecoder.getLanguageToken("ta"))
        assertEquals("<|en|>", WhisperDecoder.getLanguageToken("unknown"))
    }

    @Test
    fun testWhisperDecoder_suppressesRepetitions() {
        val repetitive = "transfer transfer transfer transfer transfer transfer money now"
        val cleaned = WhisperDecoder.decode(repetitive)
        assertFalse(cleaned.contains("transfer transfer transfer transfer"))
        assertTrue(cleaned.contains("money now"))
    }

    @Test
    fun testAudioProcessor_calculatesRmsAccurately() {
        val processor = WhisperAudioProcessor(tempDir = testTempDir)

        // Silent audio: all zeroes
        val silence = ByteArray(3200) // 100ms
        val silenceRms = processor.calculateRms(silence)
        assertEquals(0.0, silenceRms, 0.001)

        // Synthetic tone audio: alternating amplitude 1000
        val bb = ByteBuffer.allocate(3200).order(ByteOrder.LITTLE_ENDIAN)
        for (i in 0 until 1600) {
            bb.putShort(if (i % 2 == 0) 1000.toShort() else (-1000).toShort())
        }
        val toneRms = processor.calculateRms(bb.array())
        assertEquals(1000.0, toneRms, 1.0)
    }

    @Test
    fun testAudioProcessor_writesValidRiffWavHeader() {
        val processor = WhisperAudioProcessor(tempDir = testTempDir)

        // Create 1 second of 16kHz 16-bit mono PCM (32,000 bytes)
        val pcm = ByteArray(32_000) { 1 }
        val wavFile = processor.writeWavFile(pcm, sampleRate = 16000, channels = 1)

        assertTrue(wavFile.exists())
        assertEquals(32_000L + 44L, wavFile.length())

        val bytes = wavFile.readBytes()
        val riff = String(bytes, 0, 4)
        val wave = String(bytes, 8, 4)
        val fmt = String(bytes, 12, 4)
        val data = String(bytes, 36, 4)

        assertEquals("RIFF", riff)
        assertEquals("WAVE", wave)
        assertEquals("fmt ", fmt)
        assertEquals("data", data)

        // Check sample rate at offset 24
        val sampleRate = ByteBuffer.wrap(bytes, 24, 4).order(ByteOrder.LITTLE_ENDIAN).int
        assertEquals(16000, sampleRate)

        // Check channels at offset 22
        val channels = ByteBuffer.wrap(bytes, 22, 2).order(ByteOrder.LITTLE_ENDIAN).short
        assertEquals(1.toShort(), channels)

        // Check bits per sample at offset 34
        val bitsPerSample = ByteBuffer.wrap(bytes, 34, 2).order(ByteOrder.LITTLE_ENDIAN).short
        assertEquals(16.toShort(), bitsPerSample)

        wavFile.delete()
    }

    @Test
    fun testDualSttController_modeSwitching() {
        val defaultController = DualSttController(
            language = "hi",
            endpointUrl = "https://dhruva-api.bhashini.gov.in/services/inference/pipeline"
        )
        assertEquals(SttEngineMode.BHASHINI_ONLINE, defaultController.engineMode.value)
        defaultController.close()

        val controller = DualSttController(
            language = "hi",
            endpointUrl = "https://dhruva-api.bhashini.gov.in/services/inference/pipeline",
            initialEngineMode = SttEngineMode.AUTO_HYBRID
        )

        assertEquals(SttEngineMode.AUTO_HYBRID, controller.engineMode.value)

        controller.setEngineMode(SttEngineMode.WHISPER_OFFLINE)
        assertEquals(SttEngineMode.WHISPER_OFFLINE, controller.engineMode.value)
        assertTrue(controller.activeEngineLabel.value.contains("Whisper"))

        controller.setEngineMode(SttEngineMode.BHASHINI_ONLINE)
        assertEquals(SttEngineMode.BHASHINI_ONLINE, controller.engineMode.value)
        assertTrue(controller.activeEngineLabel.value.contains("Bhashini"))

        controller.close()
    }

    @Test
    fun testAudioProcessor_zeroOrInvalidSampleRateGuards() {
        val processor = WhisperAudioProcessor(tempDir = testTempDir)
        val pcm = ByteArray(3200) { 1 }

        // Sample rate 0 or negative must not throw or divide-by-zero
        val wavZeroRate = processor.writeWavFile(pcm, sampleRate = 0, channels = 0)
        assertTrue(wavZeroRate.exists())
        assertEquals(3200L + 44L, wavZeroRate.length())

        val bytes = wavZeroRate.readBytes()
        val sampleRate = ByteBuffer.wrap(bytes, 24, 4).order(ByteOrder.LITTLE_ENDIAN).int
        assertEquals("Zero sample rate must safely default to 16000", 16000, sampleRate)

        val channels = ByteBuffer.wrap(bytes, 22, 2).order(ByteOrder.LITTLE_ENDIAN).short
        assertEquals("Zero channels must safely default to 1", 1.toShort(), channels)
        wavZeroRate.delete()
    }

    @Test
    fun testAudioProcessor_speechTurnSegmentationAndSilenceHangover() {
        val processor = WhisperAudioProcessor(
            tempDir = testTempDir,
            vadThresholdRms = 100.0,
            minTurnBytes = 16_000, // 500ms
            silenceHangoverFrames = 3
        )

        // Generate synthetic voice PCM (RMS ~ 500)
        val voiceChunk = ByteBuffer.allocate(3200).order(ByteOrder.LITTLE_ENDIAN).apply {
            for (i in 0 until 1600) putShort(if (i % 2 == 0) 500.toShort() else (-500).toShort())
        }.array()

        // Generate silence PCM (RMS = 0)
        val silenceChunk = ByteArray(3200) { 0 }

        // Feed 6 frames of voice audio (19,200 bytes > minTurnBytes)
        for (i in 0 until 6) {
            val intermediate = processor.processPcmChunk(voiceChunk)
            // While speech is ongoing, no segment should flush
            org.junit.Assert.assertNull(intermediate)
        }

        // Feed 1st and 2nd silence frames (below hangover threshold of 3)
        org.junit.Assert.assertNull(processor.processPcmChunk(silenceChunk))
        org.junit.Assert.assertNull(processor.processPcmChunk(silenceChunk))

        // 3rd silence frame reaches hangover limit -> flushes WAV segment
        val flushedSegment = processor.processPcmChunk(silenceChunk)
        assertNotNull("Speech segment must flush upon silence hangover", flushedSegment)
        assertTrue(flushedSegment!!.exists())
        assertTrue(flushedSegment.length() > 16_000L)
        flushedSegment.delete()
    }

    @Test
    fun testAudioProcessor_oddBytePcmAlignmentGuard() {
        val processor = WhisperAudioProcessor(tempDir = testTempDir)

        // Odd number of bytes: 3199 bytes
        val oddPcm = ByteArray(3199) { 2 }
        val rms = processor.calculateRms(oddPcm)
        assertTrue(rms >= 0.0)

        // Writing odd-length PCM must align to 16-bit even boundary (3198 + 44 = 3242)
        val wav = processor.writeWavFile(oddPcm)
        assertTrue(wav.exists())
        assertEquals(3198L + 44L, wav.length())
        assertTrue(WhisperAudioProcessor.isValidWavFile(wav))
        wav.delete()
    }

    @Test
    fun testAudioProcessor_resetAndInvalidWavValidation() {
        val processor = WhisperAudioProcessor(
            tempDir = testTempDir,
            vadThresholdRms = 100.0,
            minTurnBytes = 6_400,
            silenceHangoverFrames = 2
        )

        val voiceChunk = ByteBuffer.allocate(3200).order(ByteOrder.LITTLE_ENDIAN).apply {
            for (i in 0 until 1600) putShort(if (i % 2 == 0) 600.toShort() else (-600).toShort())
        }.array()
        processor.processPcmChunk(voiceChunk)
        processor.reset()
        org.junit.Assert.assertNull("Flush after reset must return null", processor.flush())

        val badHeaderFile = File(testTempDir, "bad.wav").apply {
            writeBytes(ByteArray(64) { 0x55 })
        }
        assertFalse(WhisperAudioProcessor.isValidWavFile(badHeaderFile))
        badHeaderFile.delete()

        val headerOnlyFile = File(testTempDir, "empty_payload.wav").apply {
            writeBytes("RIFF\u0024\u0000\u0000\u0000WAVEfmt \u0010\u0000\u0000\u0000\u0001\u0000\u0001\u0000\u0080\u003E\u0000\u0000\u0000\u007D\u0000\u0000\u0002\u0000\u0010\u0000data\u0000\u0000\u0000\u0000".toByteArray(Charsets.US_ASCII))
        }
        assertFalse(WhisperAudioProcessor.isValidWavFile(headerOnlyFile))
        headerOnlyFile.delete()
    }

    @Test
    fun testWhisperDecoder_normalizeLanguageCode() {
        assertEquals("hi", WhisperDecoder.normalizeLanguageCode("hi-IN"))
        assertEquals("en", WhisperDecoder.normalizeLanguageCode("en_US"))
        assertEquals("ta", WhisperDecoder.normalizeLanguageCode("TA"))
        assertEquals("en", WhisperDecoder.normalizeLanguageCode("xx"))
    }
}
