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
    val lastCheckpoint: TrustLedgerCheckpoint? = null
)

class TrustLedgerSyncManager(
    private val context: Context,
    private val apiClient: TrustLedgerApiClient = DevTrustLedgerSyncAdapter {
        !TrustLedgerConfig.isDemoSyncDelayed(context)
    }
) {
    private val repo = TrustLedgerRepository.getInstance(context)
    private val _snapshot = MutableStateFlow(TrustLedgerSyncSnapshot())
    val snapshot: StateFlow<TrustLedgerSyncSnapshot> = _snapshot.asStateFlow()

    suspend fun syncPendingEvents(): TrustLedgerBatchSyncResult = withContext(Dispatchers.IO) {
        val pending = repo.getPendingSyncEvents(limit = 100)
        _snapshot.value = _snapshot.value.copy(isSyncing = true, pendingSyncCount = pending.size)
        if (pending.isEmpty()) {
            val ckpt = repo.getLatestCheckpoint()
            _snapshot.value = TrustLedgerSyncSnapshot(
                isSyncing = false,
                pendingSyncCount = 0,
                lastSyncProvider = apiClient.providerLabel,
                isProductionBackend = apiClient.isProductionBackend,
                lastSyncError = null,
                lastCheckpoint = ckpt
            )
            return@withContext TrustLedgerBatchSyncResult(
                acceptedIds = emptyList(),
                rejectedIds = emptyList(),
                checkpoint = ckpt,
                providerLabel = apiClient.providerLabel,
                isProductionBackend = apiClient.isProductionBackend
            )
        }

        val res = apiClient.uploadBatch(pending)
        if (res.acceptedIds.isNotEmpty()) {
            repo.markEventsSyncResult(
                eventIds = res.acceptedIds,
                syncState = TrustLedgerSyncState.SYNCED,
                verificationStatus = TrustLedgerVerificationStatus.VERIFIED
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

        val remaining = repo.getPendingSyncEvents(limit = 100).size
        _snapshot.value = TrustLedgerSyncSnapshot(
            isSyncing = false,
            pendingSyncCount = remaining,
            lastSyncProvider = res.providerLabel,
            isProductionBackend = res.isProductionBackend,
            lastSyncError = res.error,
            lastCheckpoint = res.checkpoint ?: repo.getLatestCheckpoint()
        )
        res
    }
}
