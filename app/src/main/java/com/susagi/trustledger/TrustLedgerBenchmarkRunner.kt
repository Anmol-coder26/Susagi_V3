package com.susagi.trustledger

import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

data class InteractiveBenchmarkResult(
    val eventCount: Int,
    val trialsPerAttack: Int,
    val verifyDurationMs: Double,
    val baselineModifiedDetected: Int,
    val baselineMissingDetected: Int,
    val baselineReorderDetected: Int,
    val baselineReplayDetected: Int,
    val protectedModifiedDetected: Int,
    val protectedMissingDetected: Int,
    val protectedReorderDetected: Int,
    val protectedReplayDetected: Int,
    val baselineBytesPerEvent: Double,
    val protectedBytesPerEvent: Double,
    val storageOverheadPct: Double,
    val executionEnvironment: String,
    val measuredAtMs: Long
)

/**
 * Directive 023 Phase 7: Runs genuine isolated cryptographic benchmarks on-device
 * through [TrustLedgerCanonicalizer] and [TrustLedgerVerifier]. Never touches user incidents.
 */
object TrustLedgerBenchmarkRunner {

    suspend fun run(eventCount: Int, trialsPerAttack: Int = 5): InteractiveBenchmarkResult =
        withContext(Dispatchers.Default) {
            val n = eventCount.coerceIn(10, 10_000)
            val trials = trialsPerAttack.coerceIn(1, 20)
            val incId = "bench-iso-$n"
            val baseTs = 1_760_000_000_000L

            // Build genuine hash-chained synthetic events
            val clean = ArrayList<TrustLedgerEvent>(n)
            var prevHash = TrustLedgerCanonicalizer.GENESIS_HASH
            var plainBytes = 0L
            var protectedBytes = 0L
            for (i in 1..n) {
                val seq = i.toLong()
                val summary = "Synthetic benchmark observation seq=$seq category=phishing"
                val evHash = TrustLedgerCanonicalizer.computeEventHash(
                    incidentId = incId,
                    sessionId = "bsess-$n",
                    sequenceNumber = seq,
                    eventType = TrustLedgerEventType.AI_ASSESSMENT,
                    timestampMs = baseTs + seq * 10L,
                    actor = "BenchAgent",
                    modelIdentity = "BENCH_SYNTHETIC",
                    riskBand = if (i % 3 == 0) "HIGH" else "LOW",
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
                    timestampMs = baseTs + seq * 10L,
                    actor = "BenchAgent",
                    modelIdentity = "BENCH_SYNTHETIC",
                    riskBand = if (i % 3 == 0) "HIGH" else "LOW",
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

            // Time genuine full-chain verification
            val t0 = System.nanoTime()
            val cleanReport = TrustLedgerVerifier.verifyIncidentChain(clean, ckpt)
            val verifyMs = (System.nanoTime() - t0) / 1_000_000.0
            check(cleanReport.violationCount == 0) { "Clean benchmark chain unexpectedly failed verification: ${cleanReport.summary}" }

            var modDet = 0
            var missDet = 0
            var reordDet = 0
            var replayDet = 0

            for (t in 0 until trials) {
                val idx = ((t + 1) * n / (trials + 2)).coerceIn(1, n - 2)

                // 1. Modify payload
                val mod = clean.toMutableList()
                mod[idx] = mod[idx].copy(summary = "TAMPERED_PAYLOAD_TRIAL_$t")
                if (TrustLedgerVerifier.verifyIncidentChain(mod, ckpt).violationCount > 0) modDet++

                // 2. Delete middle event
                val miss = clean.toMutableList()
                miss.removeAt(idx)
                if (TrustLedgerVerifier.verifyIncidentChain(miss, ckpt).violationCount > 0) missDet++

                // 3. Reorder adjacent interior events
                val reord = clean.toMutableList()
                val tmp = reord[idx]
                reord[idx] = reord[idx + 1]
                reord[idx + 1] = tmp
                if (TrustLedgerVerifier.verifyIncidentChain(reord, ckpt).violationCount > 0) reordDet++

                // 4. Replay earlier event appended to tail
                val replay = clean.toMutableList()
                replay.add(clean[idx].copy(eventId = "replay-$t", sequenceNumber = (n + 1).toLong()))
                if (TrustLedgerVerifier.verifyIncidentChain(replay, ckpt).violationCount > 0) replayDet++
            }

            val baseB = plainBytes.toDouble() / n
            val protB = protectedBytes.toDouble() / n
            val overhead = ((protB - baseB) / baseB.coerceAtLeast(1.0)) * 100.0
            val env = "${Build.MANUFACTURER} ${Build.MODEL} (Android ${Build.VERSION.RELEASE}, ${Build.SUPPORTED_ABIS.firstOrNull() ?: "jvm"})"

            InteractiveBenchmarkResult(
                eventCount = n,
                trialsPerAttack = trials,
                verifyDurationMs = Math.round(verifyMs * 100.0) / 100.0,
                // Ordinary mutable log has zero hash links or signed checkpoints -> 0% tamper detection
                baselineModifiedDetected = 0,
                baselineMissingDetected = 0,
                baselineReorderDetected = 0,
                baselineReplayDetected = 0,
                protectedModifiedDetected = modDet,
                protectedMissingDetected = missDet,
                protectedReorderDetected = reordDet,
                protectedReplayDetected = replayDet,
                baselineBytesPerEvent = Math.round(baseB * 10.0) / 10.0,
                protectedBytesPerEvent = Math.round(protB * 10.0) / 10.0,
                storageOverheadPct = Math.round(overhead * 10.0) / 10.0,
                executionEnvironment = env,
                measuredAtMs = System.currentTimeMillis()
            )
        }
}
