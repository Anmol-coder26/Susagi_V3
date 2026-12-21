package com.susagi.trustledger

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext

data class TrustLedgerSyncSnapshot(
    val isSyncing: Boolean = false,
    val pendingSyncCount: Int = 0,
    val lastSyncProvider: String = "UNSYNCED",
    val isProductionBackend: Boolean = false,
    val lastSyncError: String? = null,
    val lastCheckpoint: TrustLedgerCheckpoint? = null,
    val lastDuplicateCount: Int = 0,
    val lastRejectedCount: Int = 0
)

class TrustLedgerSyncManager(
    private val context: Context,
    private val apiClient: TrustLedgerApiClient? = null,
    private val backendBaseUrlProvider: () -> String? = { null },
    private val bearerTokenProvider: suspend () -> String? = { null }
) {
    private val repo = TrustLedgerRepository.getInstance(context)
    private val devAdapter by lazy {
        DevTrustLedgerSyncAdapter { !TrustLedgerConfig.isDemoSyncDelayed(context) }
    }
    private val _snapshot = MutableStateFlow(TrustLedgerSyncSnapshot())
    val snapshot: StateFlow<TrustLedgerSyncSnapshot> = _snapshot.asStateFlow()

    private suspend fun resolveClient(): TrustLedgerApiClient {
        apiClient?.let { return it }
        if (TrustLedgerConfig.isDemoSyncDelayed(context)) return devAdapter
        val base = backendBaseUrlProvider()?.trim().orEmpty()
        if (base.isNotEmpty()) {
            // Directive 022 Phase 6: NEVER silently fall back to DevTrustLedgerSyncAdapter
            // when a real backend URL is configured. If the backend is unreachable,
            // HttpTrustLedgerApiClient fails closed so events stay FAILED/PENDING_SYNC
            // (zero fake dev-ckpt-* checkpoints) and retry cleanly once reconnected.
            return HttpTrustLedgerApiClient(base, bearerTokenProvider)
        }
        return devAdapter
    }

    suspend fun syncPendingEvents(): TrustLedgerBatchSyncResult = withContext(Dispatchers.IO) {
        val client = resolveClient()
        val pending = repo.getPendingSyncEvents(limit = 100)
        _snapshot.value = _snapshot.value.copy(isSyncing = true, pendingSyncCount = pending.size)
        if (pending.isEmpty()) {
            val ckpt = repo.getLatestCheckpoint()
            _snapshot.value = TrustLedgerSyncSnapshot(
                isSyncing = false,
                pendingSyncCount = 0,
                lastSyncProvider = client.providerLabel,
                isProductionBackend = client.isProductionBackend,
                lastSyncError = null,
                lastCheckpoint = ckpt
            )
            return@withContext TrustLedgerBatchSyncResult(
                acceptedIds = emptyList(),
                rejectedIds = emptyList(),
                checkpoint = ckpt,
                providerLabel = client.providerLabel,
                isProductionBackend = client.isProductionBackend
            )
        }

        val res = client.uploadBatch(pending)
        val hasAuthoritativeVerification = res.isProductionBackend &&
            res.checkpoint?.isProductionBackend == true &&
            !res.checkpoint.checkpointSignature.isNullOrBlank()

        if (res.acceptedIds.isNotEmpty()) {
            val verifiedStatus = if (hasAuthoritativeVerification) {
                TrustLedgerVerificationStatus.VERIFIED
            } else {
                // Dev adapter or unauthenticated checkpoint NEVER grants authoritative VERIFIED
                TrustLedgerVerificationStatus.PENDING_VERIFICATION
            }
            repo.markEventsSyncResult(
                eventIds = res.acceptedIds,
                syncState = TrustLedgerSyncState.SYNCED,
                verificationStatus = verifiedStatus
            )
        }
        if (res.rejectedIds.isNotEmpty()) {
            repo.markEventsSyncResult(
                eventIds = res.rejectedIds,
                syncState = TrustLedgerSyncState.CONFLICT,
                verificationStatus = TrustLedgerVerificationStatus.INTEGRITY_VIOLATION
            )
        }
        if (res.error != null && res.acceptedIds.isEmpty() && res.rejectedIds.isEmpty()) {
            repo.markEventsSyncResult(
                eventIds = pending.map { it.eventId },
                syncState = TrustLedgerSyncState.FAILED,
                verificationStatus = TrustLedgerVerificationStatus.PENDING_SYNC
            )
        }
        res.checkpoint?.let { repo.saveCheckpoint(it) }
        val acceptedSet = res.acceptedIds.toHashSet()
        val syncedIncidentIds = pending.filter { it.eventId in acceptedSet }.map { it.incidentId }.distinct()
        for (incId in syncedIncidentIds) {
            if (incId != res.checkpoint?.incidentId) {
                client.fetchLatestCheckpoint(incId)?.let { repo.saveCheckpoint(it) }
            }
        }

        val remaining = repo.getPendingSyncEvents(limit = 100).size
        _snapshot.value = TrustLedgerSyncSnapshot(
            isSyncing = false,
            pendingSyncCount = remaining,
            lastSyncProvider = res.providerLabel,
            isProductionBackend = res.isProductionBackend,
            lastSyncError = res.error,
            lastCheckpoint = res.checkpoint ?: repo.getLatestCheckpoint(),
            lastDuplicateCount = res.duplicateIds.size,
            lastRejectedCount = res.rejectedIds.size
        )
        res
    }
}
