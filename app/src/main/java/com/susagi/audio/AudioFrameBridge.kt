package com.susagi.audio

import com.guardian.app.voip.CallDiagnostics
import com.guardian.app.voip.LogLevel
import io.agora.rtc2.Constants
import io.agora.rtc2.IAudioFrameObserver
import io.agora.rtc2.audio.AudioParams
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * AudioFrameBridge
 *
 * Implements Agora's native [IAudioFrameObserver] interface.
 * Safely extracts owned PCM audio buffers on Agora's real-time audio threads and delegates
 * [AudioFramePacket] instances to independent local and remote processing pipelines without blocking.
 */
class AudioFrameBridge(
    private val localPipeline: AudioFramePipeline,
    private val remotePipeline: AudioFramePipeline,
    private val onRemoteUidDetected: ((Int) -> Unit)? = null
) : IAudioFrameObserver {

    internal var monotonicClockMs: () -> Long = { System.nanoTime() / 1_000_000L }

    private val hasReceivedBeforeMixing = AtomicBoolean(false)
    private val lastBeforeMixingTimestampMs = AtomicLong(0L)
    private val sessionId = AtomicLong(1L)
    private val localSequence = AtomicLong(0L)
    private val remoteSequence = AtomicLong(0L)
    @Volatile private var lastRemoteUid: Int = 0
    @Volatile private var lastRemoteWasFallback: Boolean = false

    companion object {
        const val BEFORE_MIXING_GRACE_MS = 2000L

        /**
         * Safely extracts an independent, deep-copied PCM byte array from Agora's native ByteBuffer.
         * Decouples caller buffer memory from downstream queues, ensuring subsequent native mutations
         * cannot corrupt speech recognition or VAD processing.
         */
        fun extractOwnedPcm(
            buffer: ByteBuffer?,
            samplesPerChannel: Int,
            channels: Int,
            bytesPerSample: Int
        ): ByteArray? {
            if (buffer == null || samplesPerChannel <= 0 || channels !in 1..2 || bytesPerSample != 2) {
                return null
            }
            val expectedBytes = samplesPerChannel * channels * bytesPerSample
            return try {
                val dup = buffer.duplicate()
                dup.position(0)
                val available = dup.remaining()
                val readLength = minOf(expectedBytes, available)
                if (readLength <= 0) return null

                val ownedBytes = ByteArray(readLength)
                dup.get(ownedBytes, 0, readLength)
                ownedBytes
            } catch (e: Exception) {
                null
            }
        }
    }

    /**
     * Resets per-call session state to prevent stale audio or permanent fallback suppression across calls.
     */
    fun resetSession(newSessionId: Long = sessionId.incrementAndGet()): Long {
        sessionId.set(newSessionId)
        hasReceivedBeforeMixing.set(false)
        lastBeforeMixingTimestampMs.set(0L)
        localSequence.set(0L)
        remoteSequence.set(0L)
        lastRemoteUid = 0
        lastRemoteWasFallback = false
        localPipeline.setSessionId(newSessionId)
        remotePipeline.setSessionId(newSessionId)
        return newSessionId
    }

    fun currentSessionId(): Long = sessionId.get()

    override fun onRecordAudioFrame(
        channelId: String?,
        type: Int,
        samplesPerChannel: Int,
        bytesPerSample: Int,
        channels: Int,
        samplesPerSec: Int,
        buffer: ByteBuffer?,
        renderTimeMs: Long,
        avSyncType: Int
    ): Boolean {
        if (samplesPerSec !in 8000..48000 || channels !in 1..2 || bytesPerSample != 2 || buffer == null) {
            localPipeline.recordInvalidFrame()
            return true
        }

        try {
            val ownedBytes = extractOwnedPcm(buffer, samplesPerChannel, channels, bytesPerSample)
            if (ownedBytes != null && ownedBytes.isNotEmpty()) {
                val packet = AudioFramePacket(
                    sessionId = sessionId.get(),
                    source = AudioSource.LOCAL,
                    participantUid = null,
                    monotonicTimestampMs = monotonicClockMs(),
                    sequenceNumber = localSequence.incrementAndGet(),
                    sampleRate = samplesPerSec,
                    channels = channels,
                    pcmBytes = ownedBytes,
                    isMixedFallback = false,
                    discontinuity = false
                )
                localPipeline.onAudioFrame(packet)
            } else {
                localPipeline.recordInvalidFrame()
            }
        } catch (e: Exception) {
            CallDiagnostics.log("PCM", "onRecordAudioFrame copy error: ${e.message}", LogLevel.WARN)
        }
        return true
    }

    override fun onPlaybackAudioFrameBeforeMixing(
        channelId: String?,
        uid: Int,
        type: Int,
        samplesPerChannel: Int,
        bytesPerSample: Int,
        channels: Int,
        samplesPerSec: Int,
        buffer: ByteBuffer?,
        renderTimeMs: Long,
        avSyncType: Int,
        is_mute: Int
    ): Boolean {
        val nowMs = monotonicClockMs()
        hasReceivedBeforeMixing.set(true)
        lastBeforeMixingTimestampMs.set(nowMs)
        val uidChanged = uid != lastRemoteUid && uid != 0
        if (uidChanged) {
            lastRemoteUid = uid
            onRemoteUidDetected?.invoke(uid)
        }
        val discontinuity = lastRemoteWasFallback || uidChanged
        lastRemoteWasFallback = false

        if (samplesPerSec !in 8000..48000 || channels !in 1..2 || bytesPerSample != 2 || buffer == null) {
            remotePipeline.recordInvalidFrame()
            return true
        }

        try {
            val ownedBytes = extractOwnedPcm(buffer, samplesPerChannel, channels, bytesPerSample)
            if (ownedBytes != null && ownedBytes.isNotEmpty()) {
                val packet = AudioFramePacket(
                    sessionId = sessionId.get(),
                    source = AudioSource.REMOTE,
                    participantUid = if (uid != 0) uid else null,
                    monotonicTimestampMs = nowMs,
                    sequenceNumber = remoteSequence.incrementAndGet(),
                    sampleRate = samplesPerSec,
                    channels = channels,
                    pcmBytes = ownedBytes,
                    isMixedFallback = false,
                    discontinuity = discontinuity
                )
                remotePipeline.onAudioFrame(packet)
            } else {
                remotePipeline.recordInvalidFrame()
            }
        } catch (e: Exception) {
            CallDiagnostics.log("PCM", "onPlaybackAudioFrameBeforeMixing copy error: ${e.message}", LogLevel.WARN)
        }
        return true
    }

    override fun onPlaybackAudioFrame(
        channelId: String?,
        type: Int,
        samplesPerChannel: Int,
        bytesPerSample: Int,
        channels: Int,
        samplesPerSec: Int,
        buffer: ByteBuffer?,
        renderTimeMs: Long,
        avSyncType: Int
    ): Boolean {
        val nowMs = monotonicClockMs()
        val lastBeforeMixing = lastBeforeMixingTimestampMs.get()
        // Suppress mixed playback while before-mixing is actively delivering frames;
        // allow controlled fallback if before-mixing has been silent past BEFORE_MIXING_GRACE_MS.
        if (hasReceivedBeforeMixing.get() && (nowMs - lastBeforeMixing) < BEFORE_MIXING_GRACE_MS) {
            return true
        }

        if (samplesPerSec !in 8000..48000 || channels !in 1..2 || bytesPerSample != 2 || buffer == null) {
            remotePipeline.recordInvalidFrame()
            return true
        }

        val switchedToFallback = !lastRemoteWasFallback && hasReceivedBeforeMixing.get()
        lastRemoteWasFallback = true

        try {
            val ownedBytes = extractOwnedPcm(buffer, samplesPerChannel, channels, bytesPerSample)
            if (ownedBytes != null && ownedBytes.isNotEmpty()) {
                val packet = AudioFramePacket(
                    sessionId = sessionId.get(),
                    source = AudioSource.REMOTE,
                    participantUid = null,
                    monotonicTimestampMs = nowMs,
                    sequenceNumber = remoteSequence.incrementAndGet(),
                    sampleRate = samplesPerSec,
                    channels = channels,
                    pcmBytes = ownedBytes,
                    isMixedFallback = true,
                    discontinuity = switchedToFallback
                )
                remotePipeline.onAudioFrame(packet)
            } else {
                remotePipeline.recordInvalidFrame()
            }
        } catch (e: Exception) {
            CallDiagnostics.log("PCM", "onPlaybackAudioFrame fallback error: ${e.message}", LogLevel.WARN)
        }
        return true
    }

    override fun onMixedAudioFrame(
        channelId: String?,
        type: Int,
        samplesPerChannel: Int,
        bytesPerSample: Int,
        channels: Int,
        samplesPerSec: Int,
        buffer: ByteBuffer?,
        renderTimeMs: Long,
        avSyncType: Int
    ): Boolean = true

    override fun onEarMonitoringAudioFrame(
        type: Int,
        samplesPerChannel: Int,
        bytesPerSample: Int,
        channels: Int,
        samplesPerSec: Int,
        buffer: ByteBuffer?,
        renderTimeMs: Long,
        avSyncType: Int
    ): Boolean = true

    override fun getObservedAudioFramePosition(): Int =
        Constants.POSITION_RECORD or Constants.POSITION_PLAYBACK or Constants.POSITION_BEFORE_MIXING

    override fun getRecordAudioParams(): AudioParams =
        AudioParams(16000, 1, Constants.RAW_AUDIO_FRAME_OP_MODE_READ_ONLY, 1600)

    override fun getPlaybackAudioParams(): AudioParams =
        AudioParams(16000, 1, Constants.RAW_AUDIO_FRAME_OP_MODE_READ_ONLY, 1600)

    override fun getMixedAudioParams(): AudioParams? = null
    override fun getEarMonitoringAudioParams(): AudioParams? = null
}
