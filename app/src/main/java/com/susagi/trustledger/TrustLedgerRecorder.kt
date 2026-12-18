package com.susagi.trustledger

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicInteger

/**
 * Non-blocking, feature-flagged TrustLedger event recorder (Directive 017).
 *
 * When [TrustLedgerConfig.isEnabled] is false, [recordAsync] returns immediately
 * with zero allocations, zero threads, and zero database I/O.
 * When enabled, events are queued into a bounded 128-slot channel and persisted
 * asynchronously on Dispatchers.IO so live call audio, Whisper STT, AI inference,
 * and protective controls are never blocked.
 */
object TrustLedgerRecorder {

    private data class QueuedEvent(
        val context: Context,
        val incidentId: String,
        val sessionId: String,
        val eventType: TrustLedgerEventType,
        val actor: String,
        val modelIdentity: String,
        val riskBand: String,
        val summary: String,
        val evidenceRefs: List<String>,
        val timestampMs: Long
    )

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val queue = Channel<QueuedEvent>(
        capacity = TrustLedgerConfig.MAX_BOUNDED_QUEUE_SIZE,
        onBufferOverflow = BufferOverflow.DROP_OLDEST
    )
    private val missedCounter = AtomicInteger(0)
    private val _missedEventsCount = MutableStateFlow(0)
    val missedEventsCount: StateFlow<Int> = _missedEventsCount.asStateFlow()

    private val _lastRecordedAtMs = MutableStateFlow(0L)
    val lastRecordedAtMs: StateFlow<Long> = _lastRecordedAtMs.asStateFlow()

    @Volatile
    private var workerStarted = false

    private fun ensureWorkerStarted() {
        if (workerStarted) return
        synchronized(this) {
            if (workerStarted) return
            workerStarted = true
            scope.launch {
                for (item in queue) {
                    runCatching {
                        TrustLedgerRepository.getInstance(item.context).appendEvent(
                            incidentId = item.incidentId,
                            sessionId = item.sessionId,
                            eventType = item.eventType,
                            actor = item.actor,
                            modelIdentity = item.modelIdentity,
                            riskBand = item.riskBand,
                            summary = item.summary,
                            evidenceRefs = item.evidenceRefs,
                            timestampMs = item.timestampMs
                        )
                        _lastRecordedAtMs.value = System.currentTimeMillis()
                    }
                }
            }
        }
    }

    fun recordAsync(
        context: Context?,
        incidentId: String,
        sessionId: String,
        eventType: TrustLedgerEventType,
        actor: String,
        modelIdentity: String = "",
        riskBand: String = "UNKNOWN",
        summary: String,
        evidenceRefs: List<String> = emptyList(),
        timestampMs: Long = System.currentTimeMillis()
    ): Boolean {
        if (context == null || !TrustLedgerConfig.isEnabled(context)) return false
        ensureWorkerStarted()
        val ok = queue.trySend(
            QueuedEvent(
                context = context.applicationContext,
                incidentId = incidentId.ifBlank { sessionId.ifBlank { "default-incident" } },
                sessionId = sessionId.ifBlank { "default-session" },
                eventType = eventType,
                actor = actor,
                modelIdentity = modelIdentity,
                riskBand = riskBand,
                summary = summary,
                evidenceRefs = evidenceRefs,
                timestampMs = timestampMs
            )
        ).isSuccess
        if (!ok) {
            _missedEventsCount.value = missedCounter.incrementAndGet()
        }
        return ok
    }

    /**
     * Flushes any queued events synchronously (for tests and app-exit checkpoints).
     */
    suspend fun drainPendingWrites(context: Context, timeoutMs: Long = 3_000L) {
        if (!TrustLedgerConfig.isEnabled(context)) return
        val start = System.currentTimeMillis()
        while (!queue.isEmpty && System.currentTimeMillis() - start < timeoutMs) {
            kotlinx.coroutines.delay(25L)
        }
        kotlinx.coroutines.delay(40L)
    }
}
