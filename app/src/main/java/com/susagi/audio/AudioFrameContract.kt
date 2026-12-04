package com.susagi.audio

enum class PcmEncoding {
    PCM_16BIT_SIGNED
}

/**
 * Shared immutable audio frame contract passed from RTC callbacks to downstream audio pipelines.
 * Implementations MUST deep-copy native buffers before constructing [AudioFramePacket].
 */
data class AudioFramePacket(
    val sessionId: Long,
    val source: AudioSource,
    val participantUid: Int? = null,
    val monotonicTimestampMs: Long,
    val sequenceNumber: Long,
    val sampleRate: Int,
    val channels: Int,
    val encoding: PcmEncoding = PcmEncoding.PCM_16BIT_SIGNED,
    val pcmBytes: ByteArray,
    val isMixedFallback: Boolean = false,
    val discontinuity: Boolean = false
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is AudioFramePacket) return false
        return sessionId == other.sessionId &&
            source == other.source &&
            participantUid == other.participantUid &&
            monotonicTimestampMs == other.monotonicTimestampMs &&
            sequenceNumber == other.sequenceNumber &&
            sampleRate == other.sampleRate &&
            channels == other.channels &&
            encoding == other.encoding &&
            isMixedFallback == other.isMixedFallback &&
            discontinuity == other.discontinuity &&
            pcmBytes.contentEquals(other.pcmBytes)
    }

    override fun hashCode(): Int {
        var result = sessionId.hashCode()
        result = 31 * result + source.hashCode()
        result = 31 * result + (participantUid ?: 0)
        result = 31 * result + monotonicTimestampMs.hashCode()
        result = 31 * result + sequenceNumber.hashCode()
        result = 31 * result + sampleRate
        result = 31 * result + channels
        result = 31 * result + encoding.hashCode()
        result = 31 * result + pcmBytes.contentHashCode()
        result = 31 * result + isMixedFallback.hashCode()
        result = 31 * result + discontinuity.hashCode()
        return result
    }
}

/**
 * Session-aware normalized 16kHz mono PCM16 audio chunk emitted by [AudioFramePipeline]
 * after off-thread resampling, accumulation, and participant/session boundary enforcement.
 */
data class NormalizedAudioChunk(
    val sessionId: Long,
    val source: AudioSource,
    val participantUid: Int? = null,
    val startTimestampMs: Long,
    val endTimestampMs: Long,
    val durationMs: Long,
    val sequenceStart: Long,
    val sequenceEnd: Long,
    val discontinuity: Boolean = false,
    val isMixedFallback: Boolean = false,
    val pcmBytes: ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is NormalizedAudioChunk) return false
        return sessionId == other.sessionId &&
            source == other.source &&
            participantUid == other.participantUid &&
            startTimestampMs == other.startTimestampMs &&
            endTimestampMs == other.endTimestampMs &&
            durationMs == other.durationMs &&
            sequenceStart == other.sequenceStart &&
            sequenceEnd == other.sequenceEnd &&
            discontinuity == other.discontinuity &&
            isMixedFallback == other.isMixedFallback &&
            pcmBytes.contentEquals(other.pcmBytes)
    }

    override fun hashCode(): Int {
        var result = sessionId.hashCode()
        result = 31 * result + source.hashCode()
        result = 31 * result + (participantUid ?: 0)
        result = 31 * result + startTimestampMs.hashCode()
        result = 31 * result + endTimestampMs.hashCode()
        result = 31 * result + durationMs.hashCode()
        result = 31 * result + sequenceStart.hashCode()
        result = 31 * result + sequenceEnd.hashCode()
        result = 31 * result + discontinuity.hashCode()
        result = 31 * result + isMixedFallback.hashCode()
        result = 31 * result + pcmBytes.contentHashCode()
        return result
    }
}

data class AudioPipelineMetrics(
    val sessionId: Long,
    val framesReceived: Long,
    val validFrames: Long,
    val invalidFrames: Long,
    val staleSessionFrames: Long,
    val queueDepth: Int,
    val droppedChunks: Long,
    val sentChunks: Long,
    val audioDurationReceivedMs: Long,
    val lastFrameTimestampMs: Long,
    val latestRms: Double,
    val isDegraded: Boolean
)
