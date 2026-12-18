package com.susagi.trustledger

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicInteger

/**
 * Non-blocking, feature-flagged TrustLedger event recorder (Directive 017 / 018).
 *
 * - Disabled by default -> returns immediately with zero work.
 * - Uses [BufferOverflow.SUSPEND] with non-blocking `trySend`: NEVER silently discards older events.
 *   Any queue overflow or SQLite write failure is explicitly counted and persisted per-incident in
 *   [TrustLedgerRepository.recordIncidentLoss] so incomplete audit histories are always surfaced.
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
        onBufferOverflow = BufferOverflow.SUSPEND
    )
    private val missedCounter = AtomicInteger(0)
    private val failedWriteCounter = AtomicInteger(0)
    private val inFlightCounter = AtomicInteger(0)

    private val _missedEventsCount = MutableStateFlow(0)
    val missedEventsCount: StateFlow<Int> = _missedEventsCount.asStateFlow()

    private val _failedWritesCount = MutableStateFlow(0)
    val failedWritesCount: StateFlow<Int> = _failedWritesCount.asStateFlow()

    private val _lastWriteError = MutableStateFlow<String?>(null)
    val lastWriteError: StateFlow<String?> = _lastWriteError.asStateFlow()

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
                    inFlightCounter.incrementAndGet()
                    try {
                        val repo = TrustLedgerRepository.getInstance(item.context)
                        val res = repo.appendEvent(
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
                        if (res.isSuccess) {
                            _lastRecordedAtMs.value = System.currentTimeMillis()
                        } else {
                            val err = res.exceptionOrNull()?.message ?: "SQLITE_APPEND_FAILED"
                            _failedWritesCount.value = failedWriteCounter.incrementAndGet()
                            _lastWriteError.value = err
                        }
                    } catch (t: Throwable) {
                        val err = t.message ?: t.javaClass.simpleName
                        _failedWritesCount.value = failedWriteCounter.incrementAndGet()
                        _lastWriteError.value = err
                        runCatching {
                            TrustLedgerRepository.getInstance(item.context)
                                .recordIncidentLoss(item.incidentId, isWriteFailure = true, reason = err)
                        }
                    } finally {
                        inFlightCounter.decrementAndGet()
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
        val appCtx = context.applicationContext
        val normInc = incidentId.ifBlank { sessionId.ifBlank { "default-incident" } }
        val normSess = sessionId.ifBlank { "default-session" }
        val ok = queue.trySend(
            QueuedEvent(
                context = appCtx,
                incidentId = normInc,
                sessionId = normSess,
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
            _lastWriteError.value = "BOUNDED_QUEUE_OVERFLOW"
            scope.launch {
                runCatching {
                    TrustLedgerRepository.getInstance(appCtx)
                        .recordIncidentLoss(normInc, isWriteFailure = false, reason = "BOUNDED_QUEUE_OVERFLOW")
                }
            }
        }
        return ok
    }

    fun resetCountersForTests() {
        missedCounter.set(0)
        failedWriteCounter.set(0)
        _missedEventsCount.value = 0
        _failedWritesCount.value = 0
        _lastWriteError.value = null
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    suspend fun drainPendingWrites(context: Context, timeoutMs: Long = 3_000L) {
        if (!TrustLedgerConfig.isEnabled(context)) return
        val start = System.currentTimeMillis()
        while ((!queue.isEmpty || inFlightCounter.get() > 0) && System.currentTimeMillis() - start < timeoutMs) {
            kotlinx.coroutines.delay(20L)
        }
        kotlinx.coroutines.delay(30L)
    }
}
