package com.susagi.audio

import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.util.concurrent.CopyOnWriteArrayList

class AudioFrameBridgeTest {

    @Test
    fun testBufferMutationIsolation_queuedBytesRemainUnchanged() = runBlocking {
        val capturedChunks = CopyOnWriteArrayList<ByteArray>()
        val localPipeline = AudioFramePipeline(
            label = "test-local",
            chunkBytes = 3200,
            queueCapacityChunks = 10
        ) { chunk ->
            capturedChunks.add(chunk)
        }
        val remotePipeline = AudioFramePipeline(
            label = "test-remote",
            chunkBytes = 3200,
            queueCapacityChunks = 10
        ) {}

        localPipeline.start()
        val bridge = AudioFrameBridge(localPipeline, remotePipeline)

        // 1. Create a direct ByteBuffer matching Agora 16kHz mono 20ms frame: 320 samples * 1 ch * 2 bytes = 640 bytes
        val frameBytes = 640
        val directBuffer = ByteBuffer.allocateDirect(frameBytes)
        val originalPattern = ByteArray(frameBytes) { i -> ((i * 7 + 3) % 127).toByte() }
        directBuffer.put(originalPattern)
        directBuffer.flip()

        // 2. Exercise production extraction method directly
        val extractedOwned = AudioFrameBridge.extractOwnedPcm(
            buffer = directBuffer,
            samplesPerChannel = 320,
            channels = 1,
            bytesPerSample = 2
        )
        assertNotNull("Extracted PCM must not be null", extractedOwned)
        assertArrayEquals("Extracted PCM must match original bytes", originalPattern, extractedOwned)

        // 3. Deliver 5 frames (total 3200 bytes = 1 complete 100ms chunk) via production onRecordAudioFrame
        repeat(5) {
            directBuffer.clear()
            directBuffer.put(originalPattern)
            directBuffer.flip()

            bridge.onRecordAudioFrame(
                channelId = "test_channel",
                type = 0,
                samplesPerChannel = 320,
                bytesPerSample = 2,
                channels = 1,
                samplesPerSec = 16000,
                buffer = directBuffer,
                renderTimeMs = System.currentTimeMillis(),
                avSyncType = 0
            )

            // CRITICAL TEST: Aggressively mutate the original Agora ByteBuffer immediately after callback
            directBuffer.position(0)
            for (i in 0 until frameBytes) {
                directBuffer.put(0xCC.toByte()) // Corrupt native memory
            }
        }

        // Allow pipeline coroutine to process
        delay(150)

        // 4. Verify that pipeline assembled the chunk without ANY corruption from buffer mutation
        assertEquals("Expected exactly 1 assembled chunk", 1, capturedChunks.size)
        val chunk = capturedChunks[0]
        assertEquals(3200, chunk.size)

        // Check that none of the bytes in the chunk became 0xCC
        var corruptedCount = 0
        for (b in chunk) {
            if (b == 0xCC.toByte()) corruptedCount++
        }
        assertEquals("Queued PCM bytes must be completely immune to post-callback buffer mutations", 0, corruptedCount)

        localPipeline.stop()
    }

    @Test
    fun testPreMixingAntiDuplicationGuard() = runBlocking {
        var remoteFramesReceived = 0
        val localPipeline = AudioFramePipeline("local") {}
        val remotePipeline = AudioFramePipeline("remote") {
            remoteFramesReceived++
        }

        remotePipeline.start()
        val bridge = AudioFrameBridge(localPipeline, remotePipeline)

        val frame = ByteBuffer.allocateDirect(320)
        frame.put(ByteArray(320) { 1 })
        frame.flip()

        // 1. Deliver pre-mixing frame
        val preMixingSuccess = bridge.onPlaybackAudioFrameBeforeMixing(
            channelId = "c",
            uid = 12345,
            type = 0,
            samplesPerChannel = 160,
            bytesPerSample = 2,
            channels = 1,
            samplesPerSec = 16000,
            buffer = frame,
            renderTimeMs = 0L,
            avSyncType = 0,
            is_mute = 0
        )
        assertTrue(preMixingSuccess)

        val countAfterPreMixing = remotePipeline.receivedFramesCount
        assertEquals("Pre-mixing callback must deliver frame", 1, countAfterPreMixing)

        // 2. Deliver playback frame (which would duplicate audio if not guarded)
        frame.position(0)
        bridge.onPlaybackAudioFrame(
            channelId = "c",
            type = 0,
            samplesPerChannel = 160,
            bytesPerSample = 2,
            channels = 1,
            samplesPerSec = 16000,
            buffer = frame,
            renderTimeMs = 0L,
            avSyncType = 0
        )

        // Verify that onPlaybackAudioFrame was IGNORED
        assertEquals("Mixed playback must be suppressed when pre-mixing is active to prevent duplicate transcription",
            countAfterPreMixing,
            remotePipeline.receivedFramesCount
        )

        remotePipeline.stop()
    }

    @Test
    fun testFallbackPlayback_whenNoPreMixing() = runBlocking {
        val localPipeline = AudioFramePipeline("local") {}
        val remotePipeline = AudioFramePipeline("remote") {}
        remotePipeline.start()

        val bridge = AudioFrameBridge(localPipeline, remotePipeline)

        val frame = ByteBuffer.allocateDirect(320)
        frame.put(ByteArray(320) { 1 })
        frame.flip()

        // Without any pre-mixing callback, onPlaybackAudioFrame serves as fallback
        bridge.onPlaybackAudioFrame(
            channelId = "c",
            type = 0,
            samplesPerChannel = 160,
            bytesPerSample = 2,
            channels = 1,
            samplesPerSec = 16000,
            buffer = frame,
            renderTimeMs = 0L,
            avSyncType = 0
        )

        assertEquals("Mixed playback must be accepted when pre-mixing has not occurred", 1, remotePipeline.receivedFramesCount)
        remotePipeline.stop()
    }

    @Test
    fun testControlledFallbackAndSessionReset_recoversAfterBeforeMixingStops() = runBlocking {
        var clockNow = 1000L
        val localPipeline = AudioFramePipeline("local") {}
        val remotePipeline = AudioFramePipeline("remote") {}
        localPipeline.start()
        remotePipeline.start()

        val bridge = AudioFrameBridge(
            localPipeline = localPipeline,
            remotePipeline = remotePipeline
        ).apply {
            monotonicClockMs = { clockNow }
        }
        bridge.resetSession(1L)

        val frame = ByteBuffer.allocateDirect(320)
        frame.put(ByteArray(320) { 1 })
        frame.flip()

        // 1. Pre-mixing arrives at t=1000ms
        bridge.onPlaybackAudioFrameBeforeMixing("c", 77, 0, 160, 2, 1, 16000, frame, 0L, 0, 0)
        assertEquals(1L, remotePipeline.receivedFramesCount)

        // 2. Mixed playback at t=1500ms (< 2000ms grace) is suppressed
        clockNow = 1500L
        frame.position(0)
        bridge.onPlaybackAudioFrame("c", 0, 160, 2, 1, 16000, frame, 0L, 0)
        assertEquals(1L, remotePipeline.receivedFramesCount)

        // 3. Mixed playback at t=3500ms (>= 2000ms grace) resumes as controlled fallback
        clockNow = 3500L
        frame.position(0)
        bridge.onPlaybackAudioFrame("c", 0, 160, 2, 1, 16000, frame, 0L, 0)
        assertEquals(2L, remotePipeline.receivedFramesCount)

        // 4. Stale session frame rejected by pipeline
        remotePipeline.onAudioFrame(
            AudioFramePacket(
                sessionId = 999L,
                source = AudioSource.REMOTE,
                monotonicTimestampMs = clockNow,
                sequenceNumber = 1L,
                sampleRate = 16000,
                channels = 1,
                pcmBytes = ByteArray(320) { 1 }
            )
        )
        assertEquals(1L, remotePipeline.metricsSnapshot().staleSessionFrames)

        // 5. Session reset increments session ID and resets suppression state
        val newSession = bridge.resetSession()
        assertTrue(newSession > 1L)
        assertEquals(newSession, remotePipeline.metricsSnapshot().sessionId)

        localPipeline.stop()
        remotePipeline.stop()
    }

    @Test
    fun testInvalidateSession_rejectsLateCallbacksAndMalformedBeforeMixingDoesNotSuppressFallback() = runBlocking {
        var clockNow = 1000L
        val localPipeline = AudioFramePipeline("local") {}
        val remotePipeline = AudioFramePipeline("remote") {}
        localPipeline.start()
        remotePipeline.start()

        val bridge = AudioFrameBridge(localPipeline, remotePipeline).apply {
            monotonicClockMs = { clockNow }
        }
        bridge.resetSession(10L)

        // 1. Malformed before-mixing frame (invalid sample rate 0) must NOT suppress valid fallback
        val frame = ByteBuffer.allocateDirect(320)
        frame.put(ByteArray(320) { 1 })
        frame.flip()
        bridge.onPlaybackAudioFrameBeforeMixing("c", 77, 0, 160, 2, 1, 0, frame, 0L, 0, 0)
        assertEquals(1L, remotePipeline.invalidFramesCount)

        frame.position(0)
        bridge.onPlaybackAudioFrame("c", 0, 160, 2, 1, 16000, frame, 0L, 0)
        assertEquals(1L, remotePipeline.validFramesCount)

        // 2. Invalidate session on hang-up -> late callbacks must be rejected
        bridge.invalidateSession()
        frame.position(0)
        bridge.onRecordAudioFrame("c", 0, 160, 2, 1, 16000, frame, 0L, 0)
        frame.position(0)
        bridge.onPlaybackAudioFrameBeforeMixing("c", 77, 0, 160, 2, 1, 16000, frame, 0L, 0, 0)

        assertEquals(0L, localPipeline.validFramesCount)
        assertEquals(1L, remotePipeline.validFramesCount)

        // 3. Rapid restart with new session ID accepts new frames cleanly
        val session2 = bridge.resetSession(11L)
        assertEquals(11L, session2)
        frame.position(0)
        bridge.onRecordAudioFrame("c", 0, 160, 2, 1, 16000, frame, 0L, 0)
        assertEquals(1L, localPipeline.validFramesCount)

        localPipeline.stop()
        remotePipeline.stop()
    }

    @Test
    fun testExtractOwnedPcm_rejectsIncompleteOverflowAndMisalignedBuffers() {
        // 1. Insufficient available bytes (expects 640 bytes, buffer only has 320)
        val truncated = ByteBuffer.allocateDirect(320).apply {
            put(ByteArray(320) { 1 })
            flip()
        }
        org.junit.Assert.assertNull(
            "Truncated buffer must be rejected instead of partially copied",
            AudioFrameBridge.extractOwnedPcm(truncated, samplesPerChannel = 320, channels = 1, bytesPerSample = 2)
        )

        // 2. Integer overflow guard (samplesPerChannel = Int.MAX_VALUE)
        val smallBuf = ByteBuffer.allocateDirect(16)
        org.junit.Assert.assertNull(
            "Overflowing byte count must be rejected safely",
            AudioFrameBridge.extractOwnedPcm(smallBuf, samplesPerChannel = Int.MAX_VALUE, channels = 2, bytesPerSample = 2)
        )

        // 3. Misaligned odd-byte buffer (321 bytes for 160 samples * 1ch * 2B = 320 expected; wait: 161 samples = 322 > 321)
        val misaligned = ByteBuffer.allocateDirect(321).apply {
            put(ByteArray(321) { 1 })
            flip()
        }
        org.junit.Assert.assertNull(
            "Insufficient/misaligned buffer must be rejected",
            AudioFrameBridge.extractOwnedPcm(misaligned, samplesPerChannel = 161, channels = 1, bytesPerSample = 2)
        )
    }
}
