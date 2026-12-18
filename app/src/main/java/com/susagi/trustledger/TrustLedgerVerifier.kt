package com.susagi.trustledger

data class TrustLedgerViolation(
    val sequenceNumber: Long,
    val eventId: String,
    val reason: String,
    val expectedHash: String,
    val actualHash: String
)

data class TrustLedgerVerificationReport(
    val incidentId: String,
    val status: TrustLedgerVerificationStatus,
    val checkedEvents: Int,
    val violationCount: Int,
    val violations: List<TrustLedgerViolation>,
    val rootHash: String,
    val summary: String
)

/**
 * Independent cryptographic hash-chain & sequence verifier for TrustLedger.
 * Detects modified payloads, deleted middle events (sequence gaps), reordered events,
 * and replayed events. Never reports VERIFIED when chain integrity or sync is incomplete.
 */
object TrustLedgerVerifier {

    fun verifyIncidentChain(events: List<TrustLedgerEvent>): TrustLedgerVerificationReport {
        if (events.isEmpty()) {
            return TrustLedgerVerificationReport(
                incidentId = "",
                status = TrustLedgerVerificationStatus.UNAVAILABLE,
                checkedEvents = 0,
                violationCount = 0,
                violations = emptyList(),
                rootHash = TrustLedgerCanonicalizer.GENESIS_HASH,
                summary = "No ledger events recorded for verification."
            )
        }

        val ordered = events.sortedBy { it.sequenceNumber }
        val violations = mutableListOf<TrustLedgerViolation>()
        var expectedSeq = 1L
        var expectedPrevHash = TrustLedgerCanonicalizer.GENESIS_HASH

        for (ev in ordered) {
            if (ev.sequenceNumber != expectedSeq) {
                violations.add(
                    TrustLedgerViolation(
                        sequenceNumber = ev.sequenceNumber,
                        eventId = ev.eventId,
                        reason = "Sequence gap or reorder detected (expected seq=$expectedSeq, got=${ev.sequenceNumber})",
                        expectedHash = expectedPrevHash,
                        actualHash = ev.prevHash
                    )
                )
            }
            if (ev.prevHash != expectedPrevHash) {
                violations.add(
                    TrustLedgerViolation(
                        sequenceNumber = ev.sequenceNumber,
                        eventId = ev.eventId,
                        reason = "Broken prevHash chain link at seq=${ev.sequenceNumber}",
                        expectedHash = expectedPrevHash,
                        actualHash = ev.prevHash
                    )
                )
            }
            val recomputed = TrustLedgerCanonicalizer.computeEventHash(ev)
            if (ev.eventHash != recomputed) {
                violations.add(
                    TrustLedgerViolation(
                        sequenceNumber = ev.sequenceNumber,
                        eventId = ev.eventId,
                        reason = "Payload hash mismatch at seq=${ev.sequenceNumber} (modified or corrupted event)",
                        expectedHash = recomputed,
                        actualHash = ev.eventHash
                    )
                )
            }
            expectedSeq = ev.sequenceNumber + 1L
            expectedPrevHash = ev.eventHash
        }

        val incidentId = ordered.first().incidentId
        val hasUnsynced = ordered.any {
            it.syncState == TrustLedgerSyncState.PENDING_SYNC ||
                it.syncState == TrustLedgerSyncState.FAILED ||
                it.syncState == TrustLedgerSyncState.LOCAL_ONLY
        }
        val status = when {
            violations.isNotEmpty() -> TrustLedgerVerificationStatus.INTEGRITY_VIOLATION
            hasUnsynced -> TrustLedgerVerificationStatus.PENDING_SYNC
            else -> TrustLedgerVerificationStatus.VERIFIED
        }
        val summary = when (status) {
            TrustLedgerVerificationStatus.VERIFIED ->
                "All ${ordered.size} hash-chained events verified cleanly."
            TrustLedgerVerificationStatus.PENDING_SYNC ->
                "Local hash chain valid (${ordered.size} events); awaiting synchronization."
            TrustLedgerVerificationStatus.INTEGRITY_VIOLATION ->
                "${violations.size} cryptographic integrity violation(s) detected."
            else -> "Verification unavailable."
        }
        return TrustLedgerVerificationReport(
            incidentId = incidentId,
            status = status,
            checkedEvents = ordered.size,
            violationCount = violations.size,
            violations = violations,
            rootHash = ordered.last().eventHash,
            summary = summary
        )
    }
}
