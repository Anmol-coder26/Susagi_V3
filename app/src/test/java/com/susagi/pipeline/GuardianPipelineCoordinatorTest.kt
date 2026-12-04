package com.susagi.pipeline

import com.susagi.audio.AudioSource
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class GuardianPipelineCoordinatorTest {

    @Test
    fun `observer registration failure aborts RUNNING state and leaves audio protection inactive`() {
        val coordinator = GuardianPipelineCoordinator(
            geminiApiKey = "",
            bhashiniEndpoint = "",
            context = null
        )

        val ok = coordinator.attachWithCustomRegistrar { _ -> -7 }
        assertFalse(ok)
        assertEquals(PipelineState.ERROR_OBSERVER_FAILED, coordinator.pipelineState.value)
        assertFalse(coordinator.isObserverRegistered.value)
        assertFalse(coordinator.isProtectionActivelyReceivingAudio.value)
    }

    @Test
    fun `observer success awaits real PCM frame arrival before reporting active audio protection`() {
        val coordinator = GuardianPipelineCoordinator(
            geminiApiKey = "",
            bhashiniEndpoint = "",
            context = null
        )

        var capturedBridge: com.susagi.audio.AudioFrameBridge? = null
        val ok = coordinator.attachWithCustomRegistrar { bridge ->
            capturedBridge = bridge
            0
        }

        assertTrue(ok)
        assertEquals(PipelineState.RUNNING, coordinator.pipelineState.value)
        assertTrue(coordinator.isObserverRegistered.value)
        assertFalse("Must NOT claim active audio protection before first PCM frame arrives", coordinator.isProtectionActivelyReceivingAudio.value)

        // Deliver a valid 100ms 16kHz mono PCM frame (3200 bytes)
        val buffer = java.nio.ByteBuffer.allocateDirect(3200)
        capturedBridge!!.onRecordAudioFrame("ch_test", 0, 1600, 2, 1, 16000, buffer, 0L, 0)
        Thread.sleep(250)

        assertTrue(coordinator.hasLocalFrameArrived.value)
        assertTrue(coordinator.isProtectionActivelyReceivingAudio.value)

        val genDuringCall = coordinator.dualStt.currentSessionGeneration()
        coordinator.stop()

        assertEquals(PipelineState.IDLE, coordinator.pipelineState.value)
        assertFalse(coordinator.isObserverRegistered.value)
        assertFalse(coordinator.isProtectionActivelyReceivingAudio.value)

        // Late callback from old session must be rejected after stop()
        val emitted = coordinator.dualStt.emitTranscriptIfActive(
            sessionGen = genDuringCall,
            source = AudioSource.REMOTE,
            text = "stale transcript from terminated call",
            isFinal = true
        )
        assertFalse("Stale transcript after stop() must be dropped", emitted)
        assertTrue(coordinator.merger.transcriptHistory.value.isEmpty())
    }
}
