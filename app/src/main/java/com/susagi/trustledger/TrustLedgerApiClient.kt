package com.susagi.trustledger

import java.util.UUID

data class TrustLedgerBatchSyncResult(
    val acceptedIds: List<String>,
    val rejectedIds: List<String>,
    val checkpoint: TrustLedgerCheckpoint?,
    val providerLabel: String,
    val isProductionBackend: Boolean,
    val error: String? = null
)

interface TrustLedgerApiClient {
    val providerLabel: String
    val isProductionBackend: Boolean

    suspend fun uploadBatch(events: List<TrustLedgerEvent>): TrustLedgerBatchSyncResult
    suspend fun fetchLatestCheckpoint(incidentId: String): TrustLedgerCheckpoint?
}

/**
 * Development-only local TrustLedger sync adapter implementing the shared contract
 * until Harsh's cryptographic backend ledger endpoints are merged.
 * Never claims production backend verification.
 */
class DevTrustLedgerSyncAdapter(
    private val isOnlineProvider: () -> Boolean = { true }
) : TrustLedgerApiClient {
    override val providerLabel: String = "DEV_LOCAL_ADAPTER_NOT_HARSH_PRODUCTION_LEDGER"
    override val isProductionBackend: Boolean = false

    override suspend fun uploadBatch(events: List<TrustLedgerEvent>): TrustLedgerBatchSyncResult {
        if (!isOnlineProvider()) {
            return TrustLedgerBatchSyncResult(
                acceptedIds = emptyList(),
                rejectedIds = emptyList(),
                checkpoint = null,
                providerLabel = providerLabel,
                isProductionBackend = false,
                error = "OFFLINE_OR_SYNC_DELAYED"
            )
        }
        if (events.isEmpty()) {
            return TrustLedgerBatchSyncResult(
                acceptedIds = emptyList(),
                rejectedIds = emptyList(),
                checkpoint = null,
                providerLabel = providerLabel,
                isProductionBackend = false
            )
        }
        val accepted = mutableListOf<String>()
        val rejected = mutableListOf<String>()
        var latestCheckpoint: TrustLedgerCheckpoint? = null

        for ((incId, group) in events.groupBy { it.incidentId }) {
            val ordered = group.sortedBy { it.sequenceNumber }
            // Verify each event payload hash before accepting
            val bad = ordered.filter { it.eventHash != TrustLedgerCanonicalizer.computeEventHash(it) }
            if (bad.isNotEmpty()) {
                rejected.addAll(ordered.map { it.eventId })
                continue
            }
            accepted.addAll(ordered.map { it.eventId })
            val tail = ordered.last()
            latestCheckpoint = TrustLedgerCheckpoint(
                checkpointId = "dev-ckpt-" + UUID.randomUUID().toString().replace("-", "").take(10),
                incidentId = incId,
                lastSequenceNumber = tail.sequenceNumber,
                rootHash = tail.eventHash,
                verifiedAtMs = System.currentTimeMillis(),
                providerLabel = providerLabel,
                isProductionBackend = false
            )
        }
        return TrustLedgerBatchSyncResult(
            acceptedIds = accepted,
            rejectedIds = rejected,
            checkpoint = latestCheckpoint,
            providerLabel = providerLabel,
            isProductionBackend = false,
            error = if (rejected.isNotEmpty()) "HASH_MISMATCH_REJECTED" else null
        )
    }

    override suspend fun fetchLatestCheckpoint(incidentId: String): TrustLedgerCheckpoint? = null
}
