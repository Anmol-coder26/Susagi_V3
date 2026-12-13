package com.susagi.stt.whisper

import android.content.Context
import android.util.Log
import com.guardian.app.voip.CallDiagnostics
import com.guardian.app.voip.LogLevel
import com.susagi.stt.SttTransport
import com.susagi.stt.SttTransportListener
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * WhisperSttTransport
 *
 * Implements [SttTransport] for 100% on-device speech recognition via ExecuTorch Whisper.
 * Audio chunks from Agora VoIP (local mic or remote caller) are queued on a bounded non-blocking
 * queue without stalling real-time audio threads, segmented by VAD, and transcribed by [WhisperSttEngine].
 */
class WhisperSttTransport(
    private val context: Context,
    val label: String = "local",
    private val engine: WhisperSttEngine = WhisperSttEngine.getInstance(context)
) : SttTransport {

    companion object {
        private const val TAG = "WhisperSttTransport"
        const val MAX_QUEUED_CHUNKS = 48
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val audioChannel = Channel<ByteArray>(capacity = MAX_QUEUED_CHUNKS)
    private val isRunning = AtomicBoolean(false)
    private val sessionGeneration = AtomicLong(0L)
    private val currentQueueDepth = AtomicInteger(0)
    private val droppedChunksCount = AtomicLong(0L)
    private val droppedAudioDurationMs = AtomicLong(0L)

    private var listener: SttTransportListener? = null
    private var activeLanguage: String = "hi"
    private var workerJob: Job? = null

    private val audioProcessor = WhisperAudioProcessor(
        tempDir = File(context.cacheDir, "whisper_temp_$label"),
        vadThresholdRms = 120.0,
        minTurnBytes = 25_600, // 800ms min
        maxSegmentBytes = 160_000, // 5.0s max
        silenceHangoverFrames = 5 // ~500ms
    )

    override val isConnected: Boolean
        get() = isRunning.get() && engine.isReady

    val queueDepth: Int get() = currentQueueDepth.get()
    val droppedChunks: Long get() = droppedChunksCount.get()
    val droppedAudioMs: Long get() = droppedAudioDurationMs.get()

    override fun connect(url: String, authToken: String?, language: String, listener: SttTransportListener) {
        val activeSession = sessionGeneration.incrementAndGet()
        this.listener = listener
        this.activeLanguage = WhisperDecoder.normalizeLanguageCode(language)
        audioProcessor.reset()
        currentQueueDepth.set(0)
        droppedChunksCount.set(0L)
        droppedAudioDurationMs.set(0L)
        isRunning.set(true)

        CallDiagnostics.log("STT-WHISPER", "[$label] Connecting Whisper STT transport (lang=$activeLanguage)")

        scope.launch {
            try {
                if (!engine.isReady) {
                    CallDiagnostics.log("STT-WHISPER", "[$label] Preloading ExecuTorch Whisper engine...")
                    val loaded = engine.load()
                    if (!loaded) {
                        CallDiagnostics.log("STT-WHISPER", "[$label] Whisper model not ready: ${engine.engineState}", LogLevel.WARN)
                    }
                }
                if (isRunning.get() && sessionGeneration.get() == activeSession) {
                    listener.onOpen()
                }
            } catch (t: Throwable) {
                CallDiagnostics.log("STT-WHISPER", "[$label] Connection error: ${t.message}", LogLevel.ERROR)
                if (sessionGeneration.get() == activeSession) {
                    listener.onError(t)
                }
            }
        }

        startProcessingWorker(activeSession)
    }

    override fun sendStart(language: String) {
        this.activeLanguage = WhisperDecoder.normalizeLanguageCode(language)
        CallDiagnostics.log("STT-WHISPER", "[$label] Updated language to $activeLanguage")
    }

    override fun sendAudio(data: ByteArray): Boolean {
        if (!isRunning.get() || data.isEmpty()) return false
        val result = audioChannel.trySend(data)
        if (result.isSuccess) {
            currentQueueDepth.incrementAndGet()
            return true
        }
        val drops = droppedChunksCount.incrementAndGet()
        val chunkMs = (data.size.toLong() * 1000L) / 32000L
        droppedAudioDurationMs.addAndGet(chunkMs)
        if (drops == 1L || drops % 25L == 0L) {
            CallDiagnostics.log(
                "STT-WHISPER",
                "[$label] Degraded: Whisper queue full ($MAX_QUEUED_CHUNKS), dropped $drops chunks (${droppedAudioDurationMs.get()}ms)",
                LogLevel.WARN
            )
        }
        return false
    }

    private fun startProcessingWorker(activeSession: Long) {
        workerJob?.cancel()
        workerJob = scope.launch {
            CallDiagnostics.log("STT-WHISPER", "[$label] Audio processing worker started")
            for (chunk in audioChannel) {
                currentQueueDepth.updateAndGet { if (it > 0) it - 1 else 0 }
                if (!isRunning.get() || sessionGeneration.get() != activeSession) break
                try {
                    val wavFile = audioProcessor.processPcmChunk(chunk)
                    if (wavFile != null) {
                        transcribeWavSegment(wavFile, activeSession, isFinal = true)
                    } else if (engine.isReady) {
                        val partialWav = audioProcessor.snapshotPartialWavIfReady()
                        if (partialWav != null) {
                            transcribeWavSegment(partialWav, activeSession, isFinal = false)
                        }
                    }
                } catch (t: Throwable) {
                    Log.e(TAG, "[$label] Audio processing error (recovering cleanly): ${t.message}", t)
                    audioProcessor.reset()
                }
            }
        }
    }

    private suspend fun transcribeWavSegment(wavFile: File, activeSession: Long, isFinal: Boolean = true) {
        try {
            if (!isRunning.get() || sessionGeneration.get() != activeSession) return
            CallDiagnostics.log("STT-WHISPER", "[$label] Transcribing ${if (isFinal) "final" else "partial"} segment (${wavFile.length()} bytes)...")
            val result = engine.transcribeWav(wavFile, language = activeLanguage)
            if (!isRunning.get() || sessionGeneration.get() != activeSession) return
            if (result.isSuccess && result.text.isNotBlank()) {
                CallDiagnostics.log("STT-WHISPER", "[$label] Whisper recognized ${if (isFinal) "FINAL" else "PARTIAL"} (${result.latencyMs}ms, RTF ${"%.2f".format(result.realTimeFactor)}x)")
                listener?.onTranscript(result.text, isFinal = isFinal)
            } else if (!result.isSuccess) {
                CallDiagnostics.log("STT-WHISPER", "[$label] Whisper transcription error: ${result.errorMessage}", LogLevel.WARN)
                if (isFinal) audioProcessor.reset()
            }
        } catch (t: Throwable) {
            CallDiagnostics.log("STT-WHISPER", "[$label] Whisper execution error: ${t.message}", LogLevel.ERROR)
        } finally {
            try { wavFile.delete() } catch (_: Exception) {}
        }
    }

    override fun close() {
        if (!isRunning.getAndSet(false)) return
        sessionGeneration.incrementAndGet()
        engine.cancelActiveSession()
        CallDiagnostics.log("STT-WHISPER", "[$label] Closing Whisper transport")

        workerJob?.cancel()
        audioChannel.close()
        audioProcessor.reset()
        audioProcessor.cleanupTempFiles()
        listener?.onClose(1000, "Whisper transport closed")
        listener = null
        scope.cancel()
    }
}
