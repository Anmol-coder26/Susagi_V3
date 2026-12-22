package com.susagi.trustledger

import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlin.coroutines.coroutineContext

data class MutablePlainLogRow(
    val eventId: String,
    val sequenceNumber: Long,
    val summary: String,
    val riskBand: String,
    val timestampMs: Long
)

data class InteractiveBenchmarkResult(
    val eventCount: Int,
    val trialsPerAttack: Int,
    val verifyDurationMs: Double,
    val totalBenchmarkDurationMs: Double,
    // Baseline A: ordinary mutable event log (no hashes, no sequence/checkpoint enforcement)
    val baselineModifiedDetected: Int,
    val baselineMissingDetected: Int,
    val baselineReorderDetected: Int,
    val baselineReplayDetected: Int,
    val baselineTailTruncDetected: Int,
    val baselineFalseAlarms: Int,
    // Baseline B: ordinary log with simple sequence continuity check only (no hashes/checkpoint)
    val seqOnlyModifiedDetected: Int,
    val seqOnlyMissingDetected: Int,
    val seqOnlyReorderDetected: Int,
    val seqOnlyReplayDetected: Int,
    val seqOnlyTailTruncDetected: Int,
    val seqOnlyFalseAlarms: Int,
    // System C: TrustLedger hash-chain + anchored checkpoint
    val protectedModifiedDetected: Int,
    val protectedMissingDetected: Int,
    val protectedReorderDetected: Int,
    val protectedReplayDetected: Int,
    val protectedTailTruncDetected: Int,
    val protectedFalseAlarms: Int,
    val baselineBytesPerEvent: Double,
    val protectedBytesPerEvent: Double,
    val storageOverheadPct: Double,
    val executionEnvironment: String,
    val measuredAtMs: Long
)

/**
 * Directive 024 Phase 5: Runs genuine dynamic comparisons on isolated synthetic events across:
 *   A. Ordinary mutable event log (accepts any structurally valid row list; no crypto/seq/anchor)
 *   B. Sequence-validated ordinary log (checks strictly monotonic 1..k sequence numbers; no crypto/anchor)
 *   C. TrustLedger (SHA-256 canonical hash-chain + anchored checkpoint verification)
 *
 * ZERO hardcoded detection counts: every baseline, attack, and clean control count is executed live.
 */
object TrustLedgerBenchmarkRunner {

    /**
     * Baseline A: represents a standard writable app log table with no cryptographic hash chain,
     * no sequence-continuity gate, and no external checkpoint anchor.
     */
    internal fun verifyOrdinaryMutableLog(rows: List<MutablePlainLogRow>): Boolean {
        if (rows.isEmpty()) return false
        for (r in rows) {
            if (r.eventId.isBlank() || r.summary.isBlank() || r.timestampMs <= 0L) {
                return false
            }
        }
        return true
    }

    /**
     * Baseline B: represents an unhashed app log that checks strictly monotonic sequence numbers
     * starting at 1 (no payload hash, no prevHash, no trusted tail/checkpoint count).
     */
    internal fun verifySequenceOnlyLog(rows: List<MutablePlainLogRow>): Boolean {
        if (rows.isEmpty()) return false
        for (i in rows.indices) {
            val r = rows[i]
            if (r.eventId.isBlank() || r.summary.isBlank() || r.timestampMs <= 0L) return false
            if (r.sequenceNumber != (i + 1).toLong()) return false
        }
        return true
    }

    suspend fun run(eventCount: Int, trialsPerAttack: Int = 5): InteractiveBenchmarkResult =
        withContext(Dispatchers.Default) {
            val totalT0 = System.nanoTime()
            val n = eventCount.coerceIn(10, 10_000)
            val trials = trialsPerAttack.coerceIn(1, 20)
            val incId = "bench-iso-$n"
            val baseTs = 1_760_000_000_000L

            val clean = ArrayList<TrustLedgerEvent>(n)
            val cleanPlain = ArrayList<MutablePlainLogRow>(n)
            var prevHash = TrustLedgerCanonicalizer.GENESIS_HASH
            var plainBytes = 0L
            var protectedBytes = 0L

            for (i in 1..n) {
                if (i % 256 == 0) coroutineContext.ensureActive()
                val seq = i.toLong()
                val ts = baseTs + seq * 10L
                val risk = if (i % 3 == 0) "HIGH" else "LOW"
                val summary = "Synthetic benchmark observation seq=$seq category=phishing"
                val evHash = TrustLedgerCanonicalizer.computeEventHash(
                    incidentId = incId,
                    sessionId = "bsess-$n",
                    sequenceNumber = seq,
                    eventType = TrustLedgerEventType.AI_ASSESSMENT,
                    timestampMs = ts,
                    actor = "BenchAgent",
                    modelIdentity = "BENCH_SYNTHETIC",
                    riskBand = risk,
                    summary = summary,
                    evidenceRefs = listOf("ev-bench-$i"),
                    prevHash = prevHash
                )
                val ev = TrustLedgerEvent(
                    eventId = "bev-$i",
                    incidentId = incId,
                    sessionId = "bsess-$n",
                    sequenceNumber = seq,
                    eventType = TrustLedgerEventType.AI_ASSESSMENT,
                    timestampMs = ts,
                    actor = "BenchAgent",
                    modelIdentity = "BENCH_SYNTHETIC",
                    riskBand = risk,
                    summary = summary,
                    evidenceRefs = listOf("ev-bench-$i"),
                    prevHash = prevHash,
                    eventHash = evHash,
                    syncState = TrustLedgerSyncState.SYNCED,
                    verificationStatus = TrustLedgerVerificationStatus.PENDING_VERIFICATION,
                    isDemoRecord = true
                )
                prevHash = evHash
                clean.add(ev)
                cleanPlain.add(MutablePlainLogRow(ev.eventId, seq, summary, risk, ts))
                plainBytes += (ev.eventId.length + ev.summary.length + 48)
                protectedBytes += (ev.eventId.length + ev.summary.length + ev.eventHash.length + ev.prevHash.length + 64)
            }

            val ckpt = TrustLedgerCheckpoint(
                checkpointId = "bench-ckpt-$n",
                incidentId = incId,
                lastSequenceNumber = n.toLong(),
                rootHash = prevHash,
                verifiedAtMs = System.currentTimeMillis(),
                providerLabel = "ISOLATED_ON_DEVICE_BENCHMARK",
                isProductionBackend = false
            )

            // Isolated clean-chain verification timing (separate from attack-trial loop)
            val tVerify0 = System.nanoTime()
            val cleanReport = TrustLedgerVerifier.verifyIncidentChain(clean, ckpt)
            val verifyMs = (System.nanoTime() - tVerify0) / 1_000_000.0
            check(cleanReport.violationCount == 0) {
                "Clean benchmark chain unexpectedly failed verification: ${cleanReport.summary}"
            }

            var baseMod = 0; var baseMiss = 0; var baseReord = 0; var baseReplay = 0; var baseTrunc = 0; var baseFp = 0
            var seqMod = 0; var seqMiss = 0; var seqReord = 0; var seqReplay = 0; var seqTrunc = 0; var seqFp = 0
            var protMod = 0; var protMiss = 0; var protReord = 0; var protReplay = 0; var protTrunc = 0; var protFp = 0

            for (t in 0 until trials) {
                coroutineContext.ensureActive()
                val idx = ((t + 1) * n / (trials + 2)).coerceIn(1, n - 2)

                // 0. Clean control (false-alarm measurement)
                if (!verifyOrdinaryMutableLog(cleanPlain)) baseFp++
                if (!verifySequenceOnlyLog(cleanPlain)) seqFp++
                if (TrustLedgerVerifier.verifyIncidentChain(clean, ckpt).violationCount > 0) protFp++

                // 1. Modify payload
                val modPlain = cleanPlain.toMutableList()
                modPlain[idx] = modPlain[idx].copy(summary = "TAMPERED_PAYLOAD_TRIAL_$t")
                if (!verifyOrdinaryMutableLog(modPlain)) baseMod++
                if (!verifySequenceOnlyLog(modPlain)) seqMod++
                val modProt = clean.toMutableList()
                modProt[idx] = modProt[idx].copy(summary = "TAMPERED_PAYLOAD_TRIAL_$t")
                if (TrustLedgerVerifier.verifyIncidentChain(modProt, ckpt).violationCount > 0) protMod++

                // 2. Delete interior middle event
                val missPlain = cleanPlain.toMutableList()
                missPlain.removeAt(idx)
                if (!verifyOrdinaryMutableLog(missPlain)) baseMiss++
                if (!verifySequenceOnlyLog(missPlain)) seqMiss++
                val missProt = clean.toMutableList()
                missProt.removeAt(idx)
                if (TrustLedgerVerifier.verifyIncidentChain(missProt, ckpt).violationCount > 0) protMiss++

                // 3. Reorder adjacent interior events
                val reordPlain = cleanPlain.toMutableList()
                val tmpP = reordPlain[idx]
                reordPlain[idx] = reordPlain[idx + 1]
                reordPlain[idx + 1] = tmpP
                if (!verifyOrdinaryMutableLog(reordPlain)) baseReord++
                if (!verifySequenceOnlyLog(reordPlain)) seqReord++
                val reordProt = clean.toMutableList()
                val tmpC = reordProt[idx]
                reordProt[idx] = reordProt[idx + 1]
                reordProt[idx + 1] = tmpC
                if (TrustLedgerVerifier.verifyIncidentChain(reordProt, ckpt).violationCount > 0) protReord++

                // 4. Replay earlier event appended to tail with next sequential number
                val replayPlain = cleanPlain.toMutableList()
                replayPlain.add(cleanPlain[idx].copy(eventId = "replay-$t", sequenceNumber = (n + 1).toLong()))
                if (!verifyOrdinaryMutableLog(replayPlain)) baseReplay++
                if (!verifySequenceOnlyLog(replayPlain)) seqReplay++
                val replayProt = clean.toMutableList()
                replayProt.add(clean[idx].copy(eventId = "replay-$t", sequenceNumber = (n + 1).toLong()))
                if (TrustLedgerVerifier.verifyIncidentChain(replayProt, ckpt).violationCount > 0) protReplay++

                // 5. Tail truncation (anchored checkpoint test)
                val truncPlain = cleanPlain.dropLast(1)
                if (!verifyOrdinaryMutableLog(truncPlain)) baseTrunc++
                if (!verifySequenceOnlyLog(truncPlain)) seqTrunc++
                val truncProt = clean.dropLast(1)
                if (TrustLedgerVerifier.verifyIncidentChain(truncProt, ckpt).violationCount > 0) protTrunc++
            }

            val totalMs = (System.nanoTime() - totalT0) / 1_000_000.0
            val baseB = plainBytes.toDouble() / n
            val protB = protectedBytes.toDouble() / n
            val overhead = ((protB - baseB) / baseB.coerceAtLeast(1.0)) * 100.0
            val env = "${Build.MANUFACTURER} ${Build.MODEL} (Android ${Build.VERSION.RELEASE}, ${Build.SUPPORTED_ABIS.firstOrNull() ?: "jvm"})"

            InteractiveBenchmarkResult(
                eventCount = n,
                trialsPerAttack = trials,
                verifyDurationMs = Math.round(verifyMs * 100.0) / 100.0,
                totalBenchmarkDurationMs = Math.round(totalMs * 100.0) / 100.0,
                baselineModifiedDetected = baseMod,
                baselineMissingDetected = baseMiss,
                baselineReorderDetected = baseReord,
                baselineReplayDetected = baseReplay,
                baselineTailTruncDetected = baseTrunc,
                baselineFalseAlarms = baseFp,
                seqOnlyModifiedDetected = seqMod,
                seqOnlyMissingDetected = seqMiss,
                seqOnlyReorderDetected = seqReord,
                seqOnlyReplayDetected = seqReplay,
                seqOnlyTailTruncDetected = seqTrunc,
                seqOnlyFalseAlarms = seqFp,
                protectedModifiedDetected = protMod,
                protectedMissingDetected = protMiss,
                protectedReorderDetected = protReord,
                protectedReplayDetected = protReplay,
                protectedTailTruncDetected = protTrunc,
                protectedFalseAlarms = protFp,
                baselineBytesPerEvent = Math.round(baseB * 10.0) / 10.0,
                protectedBytesPerEvent = Math.round(protB * 10.0) / 10.0,
                storageOverheadPct = Math.round(overhead * 10.0) / 10.0,
                executionEnvironment = env,
                measuredAtMs = System.currentTimeMillis()
            )
        }
}
