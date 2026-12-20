package com.susagi.trustledger

data class TrustLedgerViolation(
    val sequenceNumber: Long,
    val eventId: String,
    val code: String,
    val reason: String,
    val expectedHash: String,
    val actualHash: String
)

data class TrustLedgerVerificationReport(
    val incidentId: String,
    val status: TrustLedgerVerificationStatus,
    val integrityLevel: TrustLedgerIntegrityLevel,
    val checkedEvents: Int,
    val violationCount: Int,
    val violations: List<TrustLedgerViolation>,
    val rootHash: String,
    val anchoredSequence: Long = 0L,
    val unanchoredTrailingCount: Int = 0,
    val missedOrFailedCount: Int = 0,
    val summary: String,
    val verificationDurationUs: Long = 0L
)

/**
 * Independent cryptographic hash-chain & checkpoint verifier for TrustLedger (Directive 018).
 *
 * Security invariants:
 * - Evaluates events strictly in their committed/stored order (never sorts to hide reordering).
 * - Detects modified payloads, missing intermediate events (sequence gaps), reordered events,
 *   duplicate eventIds, replayed eventHashes, and deletion of anchored tail events.
 * - Never reports AUTHENTICATED_BACKEND_VERIFIED without an authoritative production checkpoint
 *   and zero unanchored/incomplete records.
 */
object TrustLedgerVerifier {

    fun verifyIncidentChain(
        events: List<TrustLedgerEvent>,
        checkpoint: TrustLedgerCheckpoint? = null,
        health: TrustLedgerIncidentHealth? = null
    ): TrustLedgerVerificationReport {
        val verifyStartNs = System.nanoTime()
        val lossCount = health?.totalLossCount ?: 0
        if (events.isEmpty()) {
            if (checkpoint != null && checkpoint.lastSequenceNumber > 0L) {
                return TrustLedgerVerificationReport(
                    incidentId = checkpoint.incidentId,
                    status = TrustLedgerVerificationStatus.INTEGRITY_VIOLATION,
                    integrityLevel = TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION,
                    checkedEvents = 0,
                    violationCount = 1,
                    violations = listOf(
                        TrustLedgerViolation(
                            sequenceNumber = checkpoint.lastSequenceNumber,
                            eventId = checkpoint.checkpointId,
                            code = "ANCHORED_CHAIN_MISSING",
                            reason = "All events deleted relative to checkpoint seq=${checkpoint.lastSequenceNumber}",
                            expectedHash = checkpoint.rootHash,
                            actualHash = "EMPTY"
                        )
                    ),
                    rootHash = TrustLedgerCanonicalizer.GENESIS_HASH,
                    anchoredSequence = checkpoint.lastSequenceNumber,
                    missedOrFailedCount = lossCount,
                    summary = "Integrity violation: checkpoint expects ${checkpoint.lastSequenceNumber} events, found 0."
                )
            }
            if (lossCount > 0 && health != null) {
                return TrustLedgerVerificationReport(
                    incidentId = health.incidentId,
                    status = TrustLedgerVerificationStatus.PENDING_VERIFICATION,
                    integrityLevel = TrustLedgerIntegrityLevel.INCOMPLETE_AUDIT_HISTORY,
                    checkedEvents = 0,
                    violationCount = 0,
                    violations = emptyList(),
                    rootHash = TrustLedgerCanonicalizer.GENESIS_HASH,
                    missedOrFailedCount = lossCount,
                    summary = "Incomplete audit history: $lossCount event(s) lost (${health.lastErrorReason ?: "queue/write error"})."
                )
            }
            return TrustLedgerVerificationReport(
                incidentId = "",
                status = TrustLedgerVerificationStatus.UNAVAILABLE,
                integrityLevel = TrustLedgerIntegrityLevel.VERIFICATION_UNAVAILABLE,
                checkedEvents = 0,
                violationCount = 0,
                violations = emptyList(),
                rootHash = TrustLedgerCanonicalizer.GENESIS_HASH,
                summary = "No ledger events recorded for verification."
            )
        }

        // Preserve committed storage order — never sort before verification!
        val incidentId = events.first().incidentId
        val violations = mutableListOf<TrustLedgerViolation>()
        val seenIds = HashSet<String>()
        val seenHashes = HashSet<String>()

        var expectedSeq = 1L
        var expectedPrevHash = TrustLedgerCanonicalizer.GENESIS_HASH

        for (ev in events) {
            if (ev.incidentId != incidentId) {
                violations.add(
                    TrustLedgerViolation(
                        sequenceNumber = ev.sequenceNumber,
                        eventId = ev.eventId,
                        code = "CROSS_INCIDENT_SUBSTITUTION",
                        reason = "Event '${ev.eventId}' belongs to '${ev.incidentId}', not '$incidentId'",
                        expectedHash = incidentId,
                        actualHash = ev.incidentId
                    )
                )
            }
            if (!seenIds.add(ev.eventId)) {
                violations.add(
                    TrustLedgerViolation(
                        sequenceNumber = ev.sequenceNumber,
                        eventId = ev.eventId,
                        code = "DUPLICATE_EVENT_ID",
                        reason = "Duplicate eventId '${ev.eventId}' at stored seq=${ev.sequenceNumber}",
                        expectedHash = ev.eventHash,
                        actualHash = ev.eventHash
                    )
                )
            }
            if (ev.sequenceNumber != expectedSeq) {
                val code = if (ev.sequenceNumber > expectedSeq) "SEQUENCE_GAP_OR_REORDER" else "OUT_OF_ORDER_SEQUENCE"
                violations.add(
                    TrustLedgerViolation(
                        sequenceNumber = ev.sequenceNumber,
                        eventId = ev.eventId,
                        code = code,
                        reason = "Sequence order mismatch: expected seq=$expectedSeq, got seq=${ev.sequenceNumber}",
                        expectedHash = expectedPrevHash,
                        actualHash = ev.prevHash
                    )
                )
            }
            if (!seenHashes.add(ev.eventHash)) {
                violations.add(
                    TrustLedgerViolation(
                        sequenceNumber = ev.sequenceNumber,
                        eventId = ev.eventId,
                        code = "REPLAYED_EVENT_HASH",
                        reason = "Replayed eventHash '${ev.eventHash.take(12)}' detected at seq=${ev.sequenceNumber}",
                        expectedHash = expectedPrevHash,
                        actualHash = ev.eventHash
                    )
                )
            }
            if (ev.prevHash != expectedPrevHash) {
                violations.add(
                    TrustLedgerViolation(
                        sequenceNumber = ev.sequenceNumber,
                        eventId = ev.eventId,
                        code = "BROKEN_PREV_HASH",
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
                        code = "PAYLOAD_HASH_MISMATCH",
                        reason = "Payload hash mismatch at seq=${ev.sequenceNumber} (modified or corrupted event)",
                        expectedHash = recomputed,
                        actualHash = ev.eventHash
                    )
                )
            }
            expectedSeq += 1L
            expectedPrevHash = ev.eventHash
        }

        // Verify against checkpoint if present
        var anchoredSeq = 0L
        var trailingUnanchored = events.size
        if (checkpoint != null) {
            anchoredSeq = checkpoint.lastSequenceNumber
            if (checkpoint.incidentId != incidentId) {
                violations.add(
                    TrustLedgerViolation(
                        sequenceNumber = events.last().sequenceNumber,
                        eventId = checkpoint.checkpointId,
                        code = "CHECKPOINT_INCIDENT_MISMATCH",
                        reason = "Checkpoint belongs to '${checkpoint.incidentId}', not '$incidentId'",
                        expectedHash = checkpoint.incidentId,
                        actualHash = incidentId
                    )
                )
            } else {
                val anchoredEvent = events.firstOrNull { it.sequenceNumber == checkpoint.lastSequenceNumber }
                if (anchoredEvent == null || events.last().sequenceNumber < checkpoint.lastSequenceNumber) {
                    violations.add(
                        TrustLedgerViolation(
                            sequenceNumber = checkpoint.lastSequenceNumber,
                            eventId = checkpoint.checkpointId,
                            code = "ANCHORED_TAIL_TRUNCATED",
                            reason = "Anchored tail event seq=${checkpoint.lastSequenceNumber} missing/truncated from local chain",
                            expectedHash = checkpoint.rootHash,
                            actualHash = events.last().eventHash
                        )
                    )
                } else if (anchoredEvent.eventHash != checkpoint.rootHash) {
                    violations.add(
                        TrustLedgerViolation(
                            sequenceNumber = checkpoint.lastSequenceNumber,
                            eventId = anchoredEvent.eventId,
                            code = "CHECKPOINT_ROOT_HASH_MISMATCH",
                            reason = "Root hash at seq=${checkpoint.lastSequenceNumber} does not match checkpoint rootHash",
                            expectedHash = checkpoint.rootHash,
                            actualHash = anchoredEvent.eventHash
                        )
                    )
                } else {
                    trailingUnanchored = events.count { it.sequenceNumber > checkpoint.lastSequenceNumber }
                }
            }
        }

        val hasAuthoritativeCheckpoint = checkpoint != null &&
            checkpoint.isProductionBackend &&
            !checkpoint.checkpointSignature.isNullOrBlank() &&
            checkpoint.checkpointSignature.length >= 64 &&
            trailingUnanchored == 0

        val hasUnsynced = events.any {
            it.syncState == TrustLedgerSyncState.PENDING_SYNC ||
                it.syncState == TrustLedgerSyncState.FAILED ||
                it.syncState == TrustLedgerSyncState.LOCAL_ONLY
        }
        val hasConflict = events.any { it.syncState == TrustLedgerSyncState.CONFLICT }

        val integrityLevel = when {
            violations.isNotEmpty() || hasConflict -> TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION
            lossCount > 0 -> TrustLedgerIntegrityLevel.INCOMPLETE_AUDIT_HISTORY
            hasAuthoritativeCheckpoint && !hasUnsynced -> TrustLedgerIntegrityLevel.AUTHENTICATED_BACKEND_VERIFIED
            hasUnsynced -> TrustLedgerIntegrityLevel.PENDING_BACKEND_VERIFICATION
            else -> TrustLedgerIntegrityLevel.LOCALLY_VERIFIED_HASH_CHAIN
        }

        // Strict PS-27 honesty: wire VERIFIED only when authenticated production backend verified the complete chain!
        val status = when (integrityLevel) {
            TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION -> TrustLedgerVerificationStatus.INTEGRITY_VIOLATION
            TrustLedgerIntegrityLevel.AUTHENTICATED_BACKEND_VERIFIED -> TrustLedgerVerificationStatus.VERIFIED
            TrustLedgerIntegrityLevel.LOCALLY_VERIFIED_HASH_CHAIN -> TrustLedgerVerificationStatus.PENDING_VERIFICATION
            TrustLedgerIntegrityLevel.PENDING_BACKEND_VERIFICATION ->
                if (hasUnsynced) TrustLedgerVerificationStatus.PENDING_SYNC else TrustLedgerVerificationStatus.PENDING_VERIFICATION
            TrustLedgerIntegrityLevel.INCOMPLETE_AUDIT_HISTORY -> TrustLedgerVerificationStatus.PENDING_VERIFICATION
            TrustLedgerIntegrityLevel.VERIFICATION_UNAVAILABLE -> TrustLedgerVerificationStatus.UNAVAILABLE
        }

        val summary = buildString {
            when (integrityLevel) {
                TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION ->
                    append("${violations.size} integrity violation(s) detected: ${violations.firstOrNull()?.code ?: "CONFLICT"}.")
                TrustLedgerIntegrityLevel.INCOMPLETE_AUDIT_HISTORY ->
                    append("Local chain has ${events.size} event(s), but $lossCount event(s) were missed or failed DB write (${health?.lastErrorReason ?: "loss"}). Incomplete audit history.")
                TrustLedgerIntegrityLevel.AUTHENTICATED_BACKEND_VERIFIED ->
                    append("Authenticated backend verified all ${events.size} hash-chained events (${checkpoint?.providerLabel}; mode=${checkpoint?.checkpointKeyMode}).")
                TrustLedgerIntegrityLevel.LOCALLY_VERIFIED_HASH_CHAIN -> {
                    append("Locally verified hash chain (${events.size} events); NOT authoritatively backend-verified")
                    if (checkpoint != null && !checkpoint.isProductionBackend) {
                        append(" (dev adapter checkpoint seq=${checkpoint.lastSequenceNumber}).")
                    } else if (checkpoint != null && trailingUnanchored > 0) {
                        append(" ($trailingUnanchored trailing event(s) not yet anchored to backend checkpoint seq=${checkpoint.lastSequenceNumber}).")
                    } else {
                        append(".")
                    }
                }
                TrustLedgerIntegrityLevel.PENDING_BACKEND_VERIFICATION ->
                    append("Local hash chain valid (${events.size} events); awaiting sync / backend verification.")
                TrustLedgerIntegrityLevel.VERIFICATION_UNAVAILABLE ->
                    append("Verification unavailable.")
            }
        }

        val durationUs = ((System.nanoTime() - verifyStartNs) / 1_000L).coerceAtLeast(0L)
        return TrustLedgerVerificationReport(
            incidentId = incidentId,
            status = status,
            integrityLevel = integrityLevel,
            checkedEvents = events.size,
            violationCount = violations.size,
            violations = violations,
            rootHash = events.last().eventHash,
            anchoredSequence = anchoredSeq,
            unanchoredTrailingCount = trailingUnanchored,
            missedOrFailedCount = lossCount,
            summary = summary,
            verificationDurationUs = durationUs
        )
    }
}
