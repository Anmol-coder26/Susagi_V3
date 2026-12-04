package com.susagi.audio

import android.util.Log
import com.guardian.app.voip.CallDiagnostics
import com.guardian.app.voip.LogLevel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.sqrt

/**
 * AudioFramePipeline
 *
 * Non-blocking audio ingestion + background resampling, downmixing, and 100ms chunking
 * (3,200 bytes @ 16kHz mono PCM16). Preserves session, participant, timestamp, and discontinuity
 * metadata end-to-end without performing resampling or accumulation on the RTC callback thread.
 */
class AudioFramePipeline(
    val label: String,                               // "local" or "remote"
    private val chunkBytes: Int = 3200,              // 100ms @ 16kHz / 16-bit / mono
    queueCapacityChunks: Int = 30,                   // ~3 seconds max queue depth
    private val onChunkReady: suspend (ByteArray) -> Unit
) {
    var onNormalizedChunkReady: (suspend (NormalizedAudioChunk) -> Unit)? = null

    private val sourceTag: AudioSource =
        if (label.contains("remote", ignoreCase = true)) AudioSource.REMOTE else AudioSource.LOCAL

    private val resampler = PcmResampler(targetSampleRate = 16000)
    private val ingestionQueue = ArrayBlockingQueue<AudioFramePacket>(maxOf(queueCapacityChunks * 4, 64))
    private val outputQueue = ArrayBlockingQueue<NormalizedAudioChunk>(queueCapacityChunks)
    private val accumulator = ByteArrayOutputStream(chunkBytes * 2)
    private val running = AtomicBoolean(false)
    private val sessionInvalidated = AtomicBoolean(false)
    private var workerJob: Job? = null
    private var senderJob: Job? = null
    private var statsJob: Job? = null
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @Volatile var droppedChunks: Long = 0; private set
    @Volatile var sentChunks: Long = 0; private set
    @Volatile var receivedFramesCount: Long = 0; private set
    @Volatile var validFramesCount: Long = 0; private set
    @Volatile var invalidFramesCount: Long = 0; private set
    @Volatile var staleSessionFramesCount: Long = 0; private set
    @Volatile var audioDurationReceivedMs: Long = 0; private set
    @Volatile var lastFrameTimestampMs: Long = 0; private set
    @Volatile var lastSendError: String? = null; private set
    @Volatile var latestRms: Double = 0.0; private set
    @Volatile private var activeSessionId: Long = 0L

    private val workerLock = Any()
    private val sessionEpoch = AtomicLong(0L)
    private val fallbackSequence = AtomicLong(0L)
    private var firstFrameLogged = false
    private var zeroRmsConsecutiveSeconds = 0

    // Current segment metadata tracked on the background worker thread
    private var currentSegSessionId: Long = 0L
    private var currentSegUid: Int? = null
    private var currentSegMixedFallback: Boolean = false
    private var currentSegStartTsMs: Long = 0L
    private var currentSegEndTsMs: Long = 0L
    private var currentSegSeqStart: Long = 0L
    private var currentSegSeqEnd: Long = 0L
    private var pendingDiscontinuity: Boolean = false

    fun setSessionId(sessionId: Long) {
        synchronized(workerLock) {
            sessionEpoch.incrementAndGet()
            sessionInvalidated.set(false)
            activeSessionId = sessionId
            ingestionQueue.clear()
            outputQueue.clear()
            accumulator.reset()
            resetSegmentMetadata()
            resampler.reset()
        }
    }

    fun invalidateSession() {
        synchronized(workerLock) {
            sessionEpoch.incrementAndGet()
            sessionInvalidated.set(true)
            activeSessionId = -1L
            ingestionQueue.clear()
            outputQueue.clear()
            accumulator.reset()
            resetSegmentMetadata()
            resampler.reset()
        }
    }

    private fun resetSegmentMetadata() {
        currentSegSessionId = 0L
        currentSegUid = null
        currentSegMixedFallback = false
        currentSegStartTsMs = 0L
        currentSegEndTsMs = 0L
        currentSegSeqStart = 0L
        currentSegSeqEnd = 0L
        pendingDiscontinuity = false
    }

    fun metricsSnapshot(): AudioPipelineMetrics = AudioPipelineMetrics(
        sessionId = activeSessionId,
        framesReceived = receivedFramesCount,
        validFrames = validFramesCount,
        invalidFrames = invalidFramesCount,
        staleSessionFrames = staleSessionFramesCount,
        queueDepth = outputQueue.size + ingestionQueue.size,
        droppedChunks = droppedChunks,
        sentChunks = sentChunks,
        audioDurationReceivedMs = audioDurationReceivedMs,
        lastFrameTimestampMs = lastFrameTimestampMs,
        latestRms = latestRms,
        isDegraded = droppedChunks > 0L || lastSendError != null
    )

    fun recordInvalidFrame() {
        receivedFramesCount++
        invalidFramesCount++
    }

    fun start() {
        if (running.getAndSet(true)) return
        sessionInvalidated.set(false)
        firstFrameLogged = false
        receivedFramesCount = 0
        validFramesCount = 0
        sentChunks = 0
        droppedChunks = 0
        invalidFramesCount = 0
        staleSessionFramesCount = 0
        audioDurationReceivedMs = 0
        lastFrameTimestampMs = 0
        zeroRmsConsecutiveSeconds = 0
        resampler.reset()
        synchronized(accumulator) {
            accumulator.reset()
            resetSegmentMetadata()
        }
        ingestionQueue.clear()
        outputQueue.clear()

        workerJob = scope.launch {
            while (isActive && running.get()) {
                val packet = ingestionQueue.poll(100, TimeUnit.MILLISECONDS) ?: continue
                val capturedEpoch = sessionEpoch.get()
                if (sessionInvalidated.get()) continue
                if (activeSessionId > 0L && packet.sessionId > 0L && packet.sessionId != activeSessionId) {
                    staleSessionFramesCount++
                    continue
                }
                processPacketOnWorker(packet, capturedEpoch)
            }
        }

        senderJob = scope.launch {
            while (isActive && running.get()) {
                val chunk = outputQueue.poll(100, TimeUnit.MILLISECONDS) ?: continue
                val capturedEpoch = sessionEpoch.get()
                if (sessionInvalidated.get()) continue
                if (activeSessionId > 0L && chunk.sessionId > 0L && chunk.sessionId != activeSessionId) {
                    continue
                }
                try {
                    val rms = calculateRms(chunk.pcmBytes)
                    latestRms = rms
                    if (sessionInvalidated.get() || sessionEpoch.get() != capturedEpoch) continue
                    onNormalizedChunkReady?.invoke(chunk)
                    if (sessionInvalidated.get() || sessionEpoch.get() != capturedEpoch) continue
                    onChunkReady(chunk.pcmBytes)
                    sentChunks++
                    lastSendError = null
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    lastSendError = e.message
                    Log.w("AudioFramePipeline[$label]", "Audio chunk delivery error: ${e.message}", e)
                }
            }
        }

        statsJob = scope.launch {
            var lastCount = 0L
            while (isActive && running.get()) {
                delay(5000)
                val currentCount = receivedFramesCount
                val diff = currentCount - lastCount
                lastCount = currentCount
                CallDiagnostics.log(
                    "PCM",
                    "[$label] 5s rolling count: $diff frames (Total: $currentCount, Sent Chunks: $sentChunks, Dropped: $droppedChunks, RMS: ${String.format("%.1f", latestRms)})"
                )

                if (latestRms < 1.0) {
                    zeroRmsConsecutiveSeconds += 5
                    if (zeroRmsConsecutiveSeconds >= 15) {
                        CallDiagnostics.log("PCM", "[$label] Persistent silent PCM detected (RMS ~0 for ${zeroRmsConsecutiveSeconds}s)", LogLevel.WARN)
                    }
                } else {
                    zeroRmsConsecutiveSeconds = 0
                }
            }
        }
    }

    fun stop() {
        running.set(false)
        workerJob?.cancel()
        senderJob?.cancel()
        statsJob?.cancel()
        ingestionQueue.clear()
        outputQueue.clear()
        synchronized(accumulator) {
            accumulator.reset()
            resetSegmentMetadata()
        }
        resampler.reset()
    }

    /**
     * Non-blocking RTC callback entry point: validates metadata and enqueues owned [AudioFramePacket].
     */
    fun onAudioFrame(packet: AudioFramePacket) {
        if (!running.get() || sessionInvalidated.get()) return
        if (activeSessionId > 0L && packet.sessionId > 0L && packet.sessionId != activeSessionId) {
            staleSessionFramesCount++
            return
        }
        receivedFramesCount++
        val frameAlign = packet.channels * 2
        if (packet.sampleRate !in 8000..48000 ||
            packet.channels !in 1..2 ||
            packet.pcmBytes.isEmpty() ||
            (packet.pcmBytes.size % frameAlign) != 0
        ) {
            invalidFramesCount++
            return
        }
        validFramesCount++
        lastFrameTimestampMs = packet.monotonicTimestampMs
        audioDurationReceivedMs += (packet.pcmBytes.size.toLong() * 1000L) /
            (packet.sampleRate.toLong() * packet.channels.toLong() * 2L)

        if (!firstFrameLogged) {
            firstFrameLogged = true
            CallDiagnostics.log(
                "PCM",
                "[$label] First frame received: length=${packet.pcmBytes.size} bytes, rate=${packet.sampleRate} Hz, ch=${packet.channels}"
            )
        }

        if (!ingestionQueue.offer(packet)) {
            ingestionQueue.poll()
            ingestionQueue.offer(packet)
            droppedChunks++
        }
    }

    /**
     * Backward-compatible raw PCM ingestion: copies slice and delegates to [onAudioFrame].
     */
    fun onRawPcm(
        data: ByteArray,
        offset: Int = 0,
        length: Int = data.size,
        sampleRate: Int = 16000,
        channels: Int = 1
    ) {
        if (!running.get() || sessionInvalidated.get()) return
        if (offset < 0 || length <= 0 || offset + length > data.size || sampleRate !in 8000..48000 || channels !in 1..2) {
            receivedFramesCount++
            invalidFramesCount++
            return
        }
        val frameAlign = channels * 2
        if (length % frameAlign != 0) {
            receivedFramesCount++
            invalidFramesCount++
            return
        }
        val ownedCopy = data.copyOfRange(offset, offset + length)
        val packet = AudioFramePacket(
            sessionId = if (activeSessionId > 0L) activeSessionId else 0L,
            source = sourceTag,
            participantUid = null,
            monotonicTimestampMs = System.nanoTime() / 1_000_000L,
            sequenceNumber = fallbackSequence.incrementAndGet(),
            sampleRate = sampleRate,
            channels = channels,
            pcmBytes = ownedCopy
        )
        onAudioFrame(packet)
    }

    private fun processPacketOnWorker(packet: AudioFramePacket, capturedEpoch: Long) {
        synchronized(workerLock) {
            if (sessionInvalidated.get() || sessionEpoch.get() != capturedEpoch) return
            if (activeSessionId > 0L && packet.sessionId > 0L && packet.sessionId != activeSessionId) {
                staleSessionFramesCount++
                return
            }

            // Do not concatenate audio across different sessions, participants, fallback switches, or discontinuities
            val boundaryChanged = accumulator.size() > 0 && (
                currentSegSessionId != packet.sessionId ||
                    currentSegUid != packet.participantUid ||
                    currentSegMixedFallback != packet.isMixedFallback ||
                    packet.discontinuity
                )
            if (boundaryChanged) {
                accumulator.reset()
                resampler.reset()
                pendingDiscontinuity = true
                currentSegStartTsMs = 0L
            }

            val normalizedBytes = resampler.resample(packet.pcmBytes, 0, packet.pcmBytes.size, packet.sampleRate, packet.channels)
            if (normalizedBytes.isEmpty()) return

            if (accumulator.size() == 0) {
                currentSegSessionId = packet.sessionId
                currentSegUid = packet.participantUid
                currentSegMixedFallback = packet.isMixedFallback
                currentSegStartTsMs = packet.monotonicTimestampMs
                currentSegSeqStart = packet.sequenceNumber
                if (packet.discontinuity) pendingDiscontinuity = true
            }
            currentSegEndTsMs = packet.monotonicTimestampMs
            currentSegSeqEnd = packet.sequenceNumber

            accumulator.write(normalizedBytes)
            val buf = accumulator.toByteArray()
            var start = 0
            val chunkDurationMs = (chunkBytes.toLong() * 1000L) / 32000L
            while (buf.size - start >= chunkBytes) {
                if (sessionInvalidated.get() || sessionEpoch.get() != capturedEpoch) {
                    accumulator.reset()
                    return
                }
                val pcmChunk = buf.copyOfRange(start, start + chunkBytes)
                start += chunkBytes

                val normalizedChunk = NormalizedAudioChunk(
                    sessionId = currentSegSessionId,
                    source = packet.source,
                    participantUid = currentSegUid,
                    startTimestampMs = currentSegStartTsMs,
                    endTimestampMs = maxOf(currentSegEndTsMs, currentSegStartTsMs + chunkDurationMs),
                    durationMs = chunkDurationMs,
                    sequenceStart = currentSegSeqStart,
                    sequenceEnd = currentSegSeqEnd,
                    discontinuity = pendingDiscontinuity,
                    isMixedFallback = currentSegMixedFallback,
                    pcmBytes = pcmChunk
                )
                pendingDiscontinuity = false
                currentSegStartTsMs = normalizedChunk.endTimestampMs
                currentSegSeqStart = currentSegSeqEnd

                if (!outputQueue.offer(normalizedChunk)) {
                    outputQueue.poll()
                    outputQueue.offer(normalizedChunk)
                    droppedChunks++
                    pendingDiscontinuity = true
                }
            }
            val remainder = buf.copyOfRange(start, buf.size)
            accumulator.reset()
            if (remainder.isNotEmpty()) {
                accumulator.write(remainder)
            }
        }
    }

    /**
     * Convenience method for ShortArray input.
     */
    fun onRawPcmShorts(shorts: ShortArray, sampleRate: Int = 16000, channels: Int = 1) {
        val bytes = resampler.monoShortsToBytes(shorts)
        onRawPcm(bytes, 0, bytes.size, sampleRate, channels)
    }

    private fun calculateRms(pcmBytes: ByteArray): Double {
        val shortBuffer = ByteBuffer.wrap(pcmBytes).order(ByteOrder.LITTLE_ENDIAN).asShortBuffer()
        var sumSquares = 0.0
        val count = shortBuffer.remaining()
        if (count == 0) return 0.0
        while (shortBuffer.hasRemaining()) {
            val sample = shortBuffer.get().toDouble()
            sumSquares += sample * sample
        }
        return sqrt(sumSquares / count)
    }
}
