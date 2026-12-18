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
                    verificationStatus = if (synced) TrustLedgerVerificationStatus.PENDING_VERIFICATION else TrustLedgerVerificationStatus.PENDING_SYNC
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
    fun `harsh v1 reference vectors match kotlin canonicalizer hashes byte-for-byte`() {
        val h1 = TrustLedgerCanonicalizer.computeEventHash(
            incidentId = "inc-tl-vector-001",
            sessionId = "sess-tl-vector-001",
            sequenceNumber = 1L,
            eventType = TrustLedgerEventType.CALL_STARTED,
            timestampMs = 1735689600000L,
            actor = "GuardianOrchestrator",
            modelIdentity = "qwen2.5-1.5b-qlora-v34-r2-dir014",
            riskBand = "UNKNOWN",
            summary = "Incoming call monitoring session initialized.",
            evidenceRefs = listOf("call:sess-tl-vector-001"),
            prevHash = TrustLedgerCanonicalizer.GENESIS_HASH
        )
        assertEquals("71387e5d45e83b39c37b0eabff2ba8e39b2f07135007beb204b26c9f9f92dac9", h1)

        val h2 = TrustLedgerCanonicalizer.computeEventHash(
            incidentId = "inc-tl-vector-001",
            sessionId = "sess-tl-vector-001",
            sequenceNumber = 2L,
            eventType = TrustLedgerEventType.TRANSCRIPT_CAPTURED,
            timestampMs = 1735689605000L,
            actor = "WhisperSTT",
            modelIdentity = "qwen2.5-1.5b-qlora-v34-r2-dir014",
            riskBand = "UNKNOWN",
            summary = TrustLedgerCanonicalizer.sanitizeSummary("Caller claims KYC expired and requests OTP 918273 verification."),
            evidenceRefs = listOf("turn:2", "asr:whisper-base"),
            prevHash = h1
        )
        assertEquals("f8ee26724b08a859a72e59b11ea6251c2069594001f5ec1da8c06d17b247188d", h2)

        val h3 = TrustLedgerCanonicalizer.computeEventHash(
            incidentId = "inc-tl-vector-001",
            sessionId = "sess-tl-vector-001",
            sequenceNumber = 3L,
            eventType = TrustLedgerEventType.TOOL_EXECUTED,
            timestampMs = 1735689609000L,
            actor = "InspectUrlTool",
            modelIdentity = "qwen2.5-1.5b-qlora-v34-r2-dir014",
            riskBand = "HIGH",
            summary = "inspect_url flagged typo-squatted KYC domain with credential harvest form.",
            evidenceRefs = listOf("ev-url-1", "ev-domain-age"),
            prevHash = h2
        )
        assertEquals("40176484ee430eb08856e9e1fc41bdba646171bfb992ade6860ffd54c9f16881", h3)

        val h4 = TrustLedgerCanonicalizer.computeEventHash(
            incidentId = "inc-tl-vector-001",
            sessionId = "sess-tl-vector-001",
            sequenceNumber = 4L,
            eventType = TrustLedgerEventType.AI_ASSESSMENT,
            timestampMs = 1735689612000L,
            actor = "QwenGuardianAgent",
            modelIdentity = "qwen2.5-1.5b-qlora-v34-r2-dir014",
            riskBand = "HIGH",
            summary = "High-confidence phishing/KYC scam confirmed from URL tool receipt.",
            evidenceRefs = listOf("ev-url-1", "turn:2", "ev-domain-age"),
            prevHash = h3
        )
        assertEquals("8fc49ef7242ba13efdc0acf28cf7423c5c9d9577ce5818b7ad0bceda62356a89", h4)
    }

    @Test
    fun `verifier distinguishes local chain vs pending vs incomplete vs authenticated backend`() {
        val cleanSynced = buildCleanChain(4, synced = true)

        // Without checkpoint or with dev-adapter checkpoint -> LOCALLY_VERIFIED_HASH_CHAIN, NOT VERIFIED
        val localOnly = TrustLedgerVerifier.verifyIncidentChain(cleanSynced, checkpoint = null)
        assertEquals(TrustLedgerIntegrityLevel.LOCALLY_VERIFIED_HASH_CHAIN, localOnly.integrityLevel)
        assertEquals(TrustLedgerVerificationStatus.PENDING_VERIFICATION, localOnly.status)

        val devCkpt = TrustLedgerCheckpoint(
            checkpointId = "dev-1",
            incidentId = "inc-1",
            lastSequenceNumber = 4L,
            rootHash = cleanSynced.last().eventHash,
            verifiedAtMs = 1_700_000_005_000L,
            providerLabel = "DEV_LOCAL_ADAPTER_NOT_HARSH_PRODUCTION_LEDGER",
            isProductionBackend = false
        )
        val devVerified = TrustLedgerVerifier.verifyIncidentChain(cleanSynced, checkpoint = devCkpt)
        assertEquals(TrustLedgerIntegrityLevel.LOCALLY_VERIFIED_HASH_CHAIN, devVerified.integrityLevel)
        assertEquals(TrustLedgerVerificationStatus.PENDING_VERIFICATION, devVerified.status)

        // Only signed production checkpoint yields AUTHENTICATED_BACKEND_VERIFIED + VERIFIED
        val prodCkpt = devCkpt.copy(
            checkpointId = "harsh-ckpt-1",
            providerLabel = "SUSAGI_HARSH_TRUSTLEDGER_ENGINE_V1",
            isProductionBackend = true,
            checkpointSignature = "a".repeat(64),
            checkpointKeyMode = "CONFIGURED_HMAC_SECRET"
        )
        val prodVerified = TrustLedgerVerifier.verifyIncidentChain(cleanSynced, checkpoint = prodCkpt)
        assertEquals(TrustLedgerIntegrityLevel.AUTHENTICATED_BACKEND_VERIFIED, prodVerified.integrityLevel)
        assertEquals(TrustLedgerVerificationStatus.VERIFIED, prodVerified.status)

        // Trailing event after checkpoint -> NOT full AUTHENTICATED_BACKEND_VERIFIED
        val partialProdCkpt = prodCkpt.copy(lastSequenceNumber = 3L, rootHash = cleanSynced[2].eventHash)
        val trailingReport = TrustLedgerVerifier.verifyIncidentChain(cleanSynced, checkpoint = partialProdCkpt)
        assertEquals(TrustLedgerIntegrityLevel.LOCALLY_VERIFIED_HASH_CHAIN, trailingReport.integrityLevel)
        assertEquals(1, trailingReport.unanchoredTrailingCount)
        assertTrue(trailingReport.summary.contains("not yet anchored"))

        // Event loss -> INCOMPLETE_AUDIT_HISTORY
        val incomplete = TrustLedgerVerifier.verifyIncidentChain(
            cleanSynced,
            checkpoint = prodCkpt,
            health = TrustLedgerIncidentHealth("inc-1", missedCount = 1, failedWriteCount = 0, lastErrorReason = "BOUNDED_QUEUE_OVERFLOW")
        )
        assertEquals(TrustLedgerIntegrityLevel.INCOMPLETE_AUDIT_HISTORY, incomplete.integrityLevel)
        assertEquals(TrustLedgerVerificationStatus.PENDING_VERIFICATION, incomplete.status)
    }

    @Test
    fun `verifier detects non-sorted storage reorder, missing middle, replay, modify, and tail truncation`() {
        val clean = buildCleanChain(4, synced = true)

        // 1. Storage-order swap WITHOUT modifying hashes or seq numbers (must NOT sort before check!)
        val swappedRows = listOf(clean[0], clean[2], clean[1], clean[3])
        val orderReport = TrustLedgerVerifier.verifyIncidentChain(swappedRows)
        assertEquals(TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION, orderReport.integrityLevel)
        assertTrue(orderReport.violations.any { it.code.contains("SEQUENCE") })

        // 2. Modified payload
        val modified = clean.toMutableList().apply { set(1, get(1).copy(summary = "TAMPERED")) }
        assertEquals(TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION, TrustLedgerVerifier.verifyIncidentChain(modified).integrityLevel)

        // 3. Deleted middle event
        val deletedMid = clean.filter { it.sequenceNumber != 2L }
        assertEquals(TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION, TrustLedgerVerifier.verifyIncidentChain(deletedMid).integrityLevel)

        // 4. Tail truncation vs anchored checkpoint
        val prodCkpt = TrustLedgerCheckpoint(
            checkpointId = "harsh-ckpt-4",
            incidentId = "inc-1",
            lastSequenceNumber = 4L,
            rootHash = clean.last().eventHash,
            verifiedAtMs = 1_700_000_005_000L,
            providerLabel = "SUSAGI_HARSH_TRUSTLEDGER_ENGINE_V1",
            isProductionBackend = true,
            checkpointSignature = "b".repeat(64)
        )
        val truncated = clean.dropLast(1)
        val truncReport = TrustLedgerVerifier.verifyIncidentChain(truncated, checkpoint = prodCkpt)
        assertEquals(TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION, truncReport.integrityLevel)
        assertTrue(truncReport.violations.any { it.code == "ANCHORED_TAIL_TRUNCATED" })

        // 5. Replayed first event at tail
        val replayed = clean + clean[0].copy(eventId = "replay-1", sequenceNumber = 5L)
        assertEquals(TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION, TrustLedgerVerifier.verifyIncidentChain(replayed).integrityLevel)
    }

    @Test
    fun `extended privacy redactor strips URLs, UPI handles, phones, credentials, and normalizes riskBand`() = runBlocking {
        val raw = "Send OTP 482910 via https://evil-kyc.example/pay to fraud@okaxis or +91 9876543210 | pipe"
        val clean = TrustLedgerCanonicalizer.redactSensitiveText(raw)
        assertFalse(clean.contains("482910"))
        assertFalse(clean.contains("https://"))
        assertFalse(clean.contains("fraud@okaxis"))
        assertFalse(clean.contains("9876543210"))
        assertFalse(clean.contains("|"))

        assertEquals("MEDIUM", TrustLedgerCanonicalizer.normalizeRiskBand("REVIEW"))
        assertEquals("HIGH", TrustLedgerCanonicalizer.normalizeRiskBand("HIGH"))

        val dev = DevTrustLedgerSyncAdapter { true }
        val batch = buildCleanChain(2, synced = false)
        val first = dev.uploadBatch(batch)
        assertEquals(2, first.acceptedIds.size)
        assertFalse(first.isProductionBackend)
        assertTrue(first.checkpoint?.checkpointSignature == null)

        // Duplicate retry with identical content is idempotently accepted & reported in duplicateIds
        val retry = dev.uploadBatch(batch)
        assertEquals(2, retry.acceptedIds.size)
        assertEquals(2, retry.duplicateIds.size)

        // Conflicting eventId with altered hash is rejected
        val conflict = dev.uploadBatch(listOf(batch[0].copy(eventHash = "f".repeat(64))))
        assertEquals(1, conflict.rejectedIds.size)
        assertEquals("CONFLICTING_EVENT_ID_REPLAY", conflict.rejectedReasons[batch[0].eventId])
    }
}
