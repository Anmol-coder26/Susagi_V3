package com.susagi.stt.whisper

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.sqrt

/**
 * WhisperAudioProcessor
 *
 * Processes real-time 16kHz 16-bit mono PCM audio for on-device Whisper transcription:
 * - Computes frame RMS energy for Voice Activity Detection (VAD).
 * - Implements a speech turn accumulator with configurable silence hangover (500ms).
 * - Enforces minimum turn length (800ms) to reject impulse noise and maximum segment (5.0s)
 *   to ensure low-latency incremental transcription during active calling.
 * - Wraps raw PCM into standard 44-byte RIFF WAV files for ExecuTorch [AsrModule].
 */
class WhisperAudioProcessor(
    private val tempDir: File,
    private val vadThresholdRms: Double = 120.0,
    private val minTurnBytes: Int = 25_600, // 800ms at 16kHz 16-bit mono (32,000 bytes/sec)
    private val maxSegmentBytes: Int = 160_000, // 5.0s at 16kHz 16-bit mono
    private val silenceHangoverFrames: Int = 5 // ~500ms at 100ms frames
) {

    private val effectiveVadThresholdRms = vadThresholdRms.coerceAtLeast(1.0)
    private val effectiveMinTurnBytes = minTurnBytes.coerceAtLeast(320)
    private val effectiveMaxSegmentBytes = maxSegmentBytes.coerceAtLeast(effectiveMinTurnBytes)
    private val effectiveHangoverFrames = silenceHangoverFrames.coerceAtLeast(1)

    private val speechBuffer = ByteArrayOutputStream(effectiveMaxSegmentBytes)
    private var isSpeechActive = false
    private var silenceFrameCount = 0
    private var fileCounter = 0
    private var lastPartialSnapshotBytes = 0

    init {
        if (!tempDir.exists()) {
            tempDir.mkdirs()
        }
    }

    /**
     * Clears any buffered speech state on session start, cancellation, or reset.
     */
    @Synchronized
    fun reset() {
        speechBuffer.reset()
        isSpeechActive = false
        silenceFrameCount = 0
        lastPartialSnapshotBytes = 0
    }

    /**
     * Feeds a chunk of 16kHz 16-bit mono PCM bytes.
     * Returns a valid WAV [File] if a speech turn segment is ready for Whisper inference,
     * or null if accumulation is ongoing.
     */
    @Synchronized
    fun processPcmChunk(pcmData: ByteArray): File? {
        val alignedLen = (pcmData.size / 2) * 2
        if (alignedLen < 2) return null

        val rms = calculateRms(pcmData)
        val isVoicePresent = rms >= effectiveVadThresholdRms

        if (isVoicePresent) {
            isSpeechActive = true
            silenceFrameCount = 0
            speechBuffer.write(pcmData, 0, alignedLen)
        } else if (isSpeechActive) {
            // During speech hangover
            silenceFrameCount++
            speechBuffer.write(pcmData, 0, alignedLen)

            if (silenceFrameCount >= effectiveHangoverFrames) {
                // Speech pause reached
                return flushIfSufficient()
            }
        }

        // Check if maximum segment length reached during continuous speech
        if (speechBuffer.size() >= effectiveMaxSegmentBytes) {
            return flushIfSufficient()
        }

        return null
    }

    /**
     * Produces a non-destructive rolling WAV snapshot for streaming partial hypotheses while a turn is ongoing.
     */
    @Synchronized
    fun snapshotPartialWavIfReady(minPartialBytes: Int = 51_200, strideBytes: Int = 44_800): File? {
        if (!isSpeechActive) return null
        val cur = speechBuffer.size()
        if (cur < minPartialBytes || (cur - lastPartialSnapshotBytes) < strideBytes) return null
        lastPartialSnapshotBytes = cur
        return writeWavFile(speechBuffer.toByteArray())
    }

    /**
     * Forces flushing any accumulated audio into a WAV file.
     */
    @Synchronized
    fun flush(): File? {
        return flushIfSufficient(ignoreMinLength = true)
    }

    private fun flushIfSufficient(ignoreMinLength: Boolean = false): File? {
        val size = speechBuffer.size()
        if (size == 0) return null

        if (!ignoreMinLength && size < effectiveMinTurnBytes) {
            // Discard too short noise/click
            speechBuffer.reset()
            isSpeechActive = false
            silenceFrameCount = 0
            return null
        }

        val rawPcm = speechBuffer.toByteArray()
        speechBuffer.reset()
        isSpeechActive = false
        silenceFrameCount = 0

        return writeWavFile(rawPcm)
    }

    companion object {
        /**
         * Validates that a WAV file exists, has a 44-byte RIFF/WAVE/data header, and non-zero PCM payload.
         */
        fun isValidWavFile(wavFile: File): Boolean {
            if (!wavFile.exists() || !wavFile.isFile || wavFile.length() <= 44L) return false
            return try {
                val headLen = minOf(wavFile.length().toInt(), 4096)
                val bytes = ByteArray(headLen)
                val read = wavFile.inputStream().use { it.read(bytes) }
                if (read < 44) return false
                val riff = String(bytes, 0, 4, Charsets.US_ASCII)
                val wave = String(bytes, 8, 4, Charsets.US_ASCII)
                if (riff != "RIFF" || wave != "WAVE") return false
                var hasFmt = false
                var hasData = false
                var pos = 12
                while (pos + 8 <= read) {
                    val id = String(bytes, pos, 4, Charsets.US_ASCII)
                    val sz = (bytes[pos + 4].toInt() and 0xFF) or
                        ((bytes[pos + 5].toInt() and 0xFF) shl 8) or
                        ((bytes[pos + 6].toInt() and 0xFF) shl 16) or
                        ((bytes[pos + 7].toInt() and 0xFF) shl 24)
                    if (id == "fmt ") hasFmt = true
                    if (id == "data" && sz > 0) {
                        hasData = true
                        break
                    }
                    if (sz < 0) break
                    pos += 8 + sz + (sz and 1)
                }
                hasFmt && hasData
            } catch (_: Throwable) {
                false
            }
        }
    }

    /**
     * Writes raw 16kHz 16-bit mono PCM bytes into a 44-byte RIFF WAV file.
     * Enforces positive sample rate and channels to prevent arithmetic divide-by-zero or header corruption.
     */
    fun writeWavFile(pcmBytes: ByteArray, sampleRate: Int = 16000, channels: Int = 1): File {
        fileCounter++
        val safeSampleRate = if (sampleRate > 0) sampleRate else 16000
        val safeChannels = if (channels > 0) channels else 1
        val wavFile = File(tempDir, "whisper_${System.currentTimeMillis()}_${fileCounter}.wav")
        // Truncate odd trailing byte to ensure 16-bit alignment
        val alignedLength = (pcmBytes.size / 2) * 2
        val totalAudioLen = alignedLength.toLong()
        val totalDataLen = totalAudioLen + 36
        val byteRate = (safeSampleRate * safeChannels * 2).toLong()

        FileOutputStream(wavFile).use { out ->
            val header = ByteBuffer.allocate(44).order(ByteOrder.LITTLE_ENDIAN)

            // RIFF chunk descriptor
            header.put("RIFF".toByteArray())
            header.putInt(totalDataLen.toInt())
            header.put("WAVE".toByteArray())

            // "fmt " sub-chunk
            header.put("fmt ".toByteArray())
            header.putInt(16) // Subchunk1Size for PCM
            header.putShort(1.toShort()) // AudioFormat 1 = PCM
            header.putShort(safeChannels.toShort()) // NumChannels
            header.putInt(safeSampleRate) // SampleRate
            header.putInt(byteRate.toInt()) // ByteRate
            header.putShort((safeChannels * 2).toShort()) // BlockAlign
            header.putShort(16.toShort()) // BitsPerSample

            // "data" sub-chunk
            header.put("data".toByteArray())
            header.putInt(totalAudioLen.toInt())

            out.write(header.array())
            out.write(pcmBytes, 0, alignedLength)
            out.flush()
        }

        return wavFile
    }

    /**
     * Calculates Root Mean Square (RMS) energy for 16-bit PCM bytes.
     * Guards against odd byte counts to prevent BufferUnderflowException.
     */
    fun calculateRms(pcmBytes: ByteArray): Double {
        if (pcmBytes.isEmpty()) return 0.0
        val alignedBytes = (pcmBytes.size / 2) * 2
        if (alignedBytes < 2) return 0.0
        var sumSquares = 0.0
        val sampleCount = alignedBytes / 2
        val bb = ByteBuffer.wrap(pcmBytes, 0, alignedBytes).order(ByteOrder.LITTLE_ENDIAN)
        for (i in 0 until sampleCount) {
            val sample = bb.short.toDouble()
            sumSquares += sample * sample
        }
        return sqrt(sumSquares / sampleCount)
    }

    /**
     * Cleans up temporary audio files in the tempDir.
     */
    fun cleanupTempFiles() {
        try {
            tempDir.listFiles { _, name -> name.startsWith("whisper_") && name.endsWith(".wav") }
                ?.forEach { it.delete() }
        } catch (_: Exception) {}
    }
}
