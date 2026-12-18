package com.susagi.trustledger

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TrustLedgerCoreTest {

    private fun buildCleanChain(count: Int = 4, synced: Boolean = true): List<TrustLedgerEvent> {
        val list = mutableListOf<TrustLedgerEvent>()
        var prevHash = TrustLedgerCanonicalizer.GENESIS_HASH
        for (i in 1..count) {
            val type = when (i) {
                1 -> TrustLedgerEventType.CALL_STARTED
                2 -> TrustLedgerEventType.TRANSCRIPT_CAPTURED
                3 -> TrustLedgerEventType.TOOL_EXECUTED
                else -> TrustLedgerEventType.AI_ASSESSMENT
            }
            val summary = "Step $i event"
            val ts = 1_700_000_000_000L + i * 1000L
            val hash = TrustLedgerCanonicalizer.computeEventHash(
                incidentId = "inc-1",
                sessionId = "sess-1",
                sequenceNumber = i.toLong(),
                eventType = type,
                timestampMs = ts,
                actor = "Guardian",
                modelIdentity = "Qwen/Qwen2.5-1.5B-Instruct",
                riskBand = if (i == count) "HIGH" else "LOW",
                summary = summary,
                evidenceRefs = listOf("ev-$i"),
                prevHash = prevHash
            )
            list.add(
                TrustLedgerEvent(
                    eventId = "e-$i",
                    incidentId = "inc-1",
                    sessionId = "sess-1",
                    sequenceNumber = i.toLong(),
                    eventType = type,
                    timestampMs = ts,
                    actor = "Guardian",
                    modelIdentity = "Qwen/Qwen2.5-1.5B-Instruct",
                    riskBand = if (i == count) "HIGH" else "LOW",
                    summary = summary,
                    evidenceRefs = listOf("ev-$i"),
                    prevHash = prevHash,
                    eventHash = hash,
                    syncState = if (synced) TrustLedgerSyncState.SYNCED else TrustLedgerSyncState.PENDING_SYNC,
                    verificationStatus = if (synced) TrustLedgerVerificationStatus.VERIFIED else TrustLedgerVerificationStatus.PENDING_SYNC
                )
            )
            prevHash = hash
        }
        return list
    }

    @Test
    fun `disabled feature flag makes recorder a zero-overhead no-op`() {
        TrustLedgerConfig.resetForTests(enabled = false)
        assertFalse(TrustLedgerConfig.DEFAULT_ENABLED)
        assertFalse(
            TrustLedgerRecorder.recordAsync(
                context = null,
                incidentId = "inc-noop",
                sessionId = "sess-noop",
                eventType = TrustLedgerEventType.CALL_STARTED,
                actor = "test",
                summary = "should not record"
            )
        )
    }

    @Test
    fun `clean synced chain verifies as VERIFIED and unsynced as PENDING_SYNC`() {
        val syncedReport = TrustLedgerVerifier.verifyIncidentChain(buildCleanChain(4, synced = true))
        assertEquals(TrustLedgerVerificationStatus.VERIFIED, syncedReport.status)
        assertEquals(0, syncedReport.violationCount)

        val unsyncedReport = TrustLedgerVerifier.verifyIncidentChain(buildCleanChain(4, synced = false))
        assertEquals(TrustLedgerVerificationStatus.PENDING_SYNC, unsyncedReport.status)
        assertEquals(0, unsyncedReport.violationCount)

        val emptyReport = TrustLedgerVerifier.verifyIncidentChain(emptyList())
        assertEquals(TrustLedgerVerificationStatus.UNAVAILABLE, emptyReport.status)
    }

    @Test
    fun `verifier detects modified, deleted, reordered, and replayed events`() {
        val clean = buildCleanChain(4, synced = true)

        // 1. Modified event payload
        val modified = clean.toMutableList()
        modified[1] = modified[1].copy(summary = "TAMPERED_BENIGN_TEXT")
        val modReport = TrustLedgerVerifier.verifyIncidentChain(modified)
        assertEquals(TrustLedgerVerificationStatus.INTEGRITY_VIOLATION, modReport.status)
        assertTrue(modReport.violations.any { it.reason.contains("Payload hash mismatch") })

        // 2. Deleted middle event
        val deleted = clean.filter { it.sequenceNumber != 2L }
        val delReport = TrustLedgerVerifier.verifyIncidentChain(deleted)
        assertEquals(TrustLedgerVerificationStatus.INTEGRITY_VIOLATION, delReport.status)
        assertTrue(delReport.violations.any { it.reason.contains("Sequence gap") })

        // 3. Reordered events (swapped sequence numbers)
        val reordered = clean.toMutableList()
        reordered[1] = clean[2].copy(sequenceNumber = 2L)
        reordered[2] = clean[1].copy(sequenceNumber = 3L)
        val reoReport = TrustLedgerVerifier.verifyIncidentChain(reordered)
        assertEquals(TrustLedgerVerificationStatus.INTEGRITY_VIOLATION, reoReport.status)

        // 4. Replayed first event at tail
        val replayed = clean + clean[0].copy(eventId = "replay-1", sequenceNumber = 5L)
        val repReport = TrustLedgerVerifier.verifyIncidentChain(replayed)
        assertEquals(TrustLedgerVerificationStatus.INTEGRITY_VIOLATION, repReport.status)
    }

    @Test
    fun `privacy sanitizer redacts long digit runs and dev adapter honors offline delay`() = runBlocking {
        val redacted = TrustLedgerCanonicalizer.sanitizeSummary("Share OTP 482910 and PIN 1234 immediately")
        assertFalse(redacted.contains("482910"))
        assertTrue(redacted.contains("[REDACTED_DIGITS]"))

        val offlineAdapter = DevTrustLedgerSyncAdapter { false }
        val clean = buildCleanChain(2, synced = false)
        val offlineRes = offlineAdapter.uploadBatch(clean)
        assertEquals("OFFLINE_OR_SYNC_DELAYED", offlineRes.error)
        assertTrue(offlineRes.acceptedIds.isEmpty())

        val onlineAdapter = DevTrustLedgerSyncAdapter { true }
        val onlineRes = onlineAdapter.uploadBatch(clean)
        assertEquals(2, onlineRes.acceptedIds.size)
        assertFalse(onlineRes.isProductionBackend)
        assertEquals("DEV_LOCAL_ADAPTER_NOT_HARSH_PRODUCTION_LEDGER", onlineRes.providerLabel)
    }
}
