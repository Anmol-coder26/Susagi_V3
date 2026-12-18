package com.susagi.trustledger

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID
import java.util.concurrent.TimeUnit

data class TrustLedgerBatchSyncResult(
    val acceptedIds: List<String>,
    val rejectedIds: List<String>,
    val duplicateIds: List<String> = emptyList(),
    val rejectedReasons: Map<String, String> = emptyMap(),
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
 * Authenticated HTTP client targeting Harsh's Cryptographic TrustLedger backend API
 * (`server/routes/trustledger.js` + `server/services/trustledger_engine.js`).
 */
class HttpTrustLedgerApiClient(
    private val backendBaseUrl: String,
    private val bearerTokenProvider: suspend () -> String?,
    private val client: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(6, TimeUnit.SECONDS)
        .readTimeout(12, TimeUnit.SECONDS)
        .writeTimeout(12, TimeUnit.SECONDS)
        .build()
) : TrustLedgerApiClient {
    override val providerLabel: String = "SUSAGI_HARSH_TRUSTLEDGER_ENGINE_V1"
    override val isProductionBackend: Boolean = true

    fun checkSpecAvailable(): Boolean {
        return try {
            val req = Request.Builder()
                .url("${backendBaseUrl.trimEnd('/')}/api/trustledger/spec")
                .get()
                .build()
            client.newCall(req).execute().use { resp ->
                resp.isSuccessful
            }
        } catch (_: Throwable) {
            false
        }
    }

    override suspend fun uploadBatch(events: List<TrustLedgerEvent>): TrustLedgerBatchSyncResult {
        if (events.isEmpty()) {
            return TrustLedgerBatchSyncResult(
                acceptedIds = emptyList(),
                rejectedIds = emptyList(),
                checkpoint = null,
                providerLabel = providerLabel,
                isProductionBackend = true
            )
        }
        val token = bearerTokenProvider()?.trim().orEmpty()
        if (token.isBlank()) {
            return TrustLedgerBatchSyncResult(
                acceptedIds = emptyList(),
                rejectedIds = emptyList(),
                checkpoint = null,
                providerLabel = providerLabel,
                isProductionBackend = true,
                error = "MISSING_BEARER_AUTH_TOKEN"
            )
        }
        return try {
            val arr = JSONArray()
            events.forEach { arr.put(it.toJson()) }
            val bodyJson = JSONObject().put("events", arr).toString()
            val req = Request.Builder()
                .url("${backendBaseUrl.trimEnd('/')}/api/trustledger/events/batch")
                .header("Authorization", "Bearer $token")
                .post(bodyJson.toRequestBody("application/json".toMediaType()))
                .build()
            client.newCall(req).execute().use { resp ->
                val raw = resp.body?.string().orEmpty()
                val json = runCatching { JSONObject(raw) }.getOrNull()
                if (json == null) {
                    return TrustLedgerBatchSyncResult(
                        acceptedIds = emptyList(),
                        rejectedIds = emptyList(),
                        checkpoint = null,
                        providerLabel = providerLabel,
                        isProductionBackend = true,
                        error = "HTTP_${resp.code}_UNPARSEABLE_BODY"
                    )
                }
                val accepted = jsonArrayToList(json.optJSONArray("acceptedIds"))
                val rejected = jsonArrayToList(json.optJSONArray("rejectedIds"))
                val duplicates = jsonArrayToList(json.optJSONArray("duplicateIds"))
                val reasons = mutableMapOf<String, String>()
                json.optJSONObject("rejectedReasons")?.let { rObj ->
                    val it = rObj.keys()
                    while (it.hasNext()) {
                        val keyStr = it.next().toString()
                        reasons[keyStr] = rObj.optString(keyStr)
                    }
                }
                val ckpt = parseCheckpoint(json.optJSONObject("checkpoint"))
                TrustLedgerBatchSyncResult(
                    acceptedIds = accepted,
                    rejectedIds = rejected,
                    duplicateIds = duplicates,
                    rejectedReasons = reasons,
                    checkpoint = ckpt,
                    providerLabel = json.optString("providerLabel", providerLabel),
                    isProductionBackend = json.optBoolean("isProductionBackend", true),
                    error = json.optString("error", "").takeIf { it.isNotBlank() && it != "null" }
                        ?: if (!resp.isSuccessful && resp.code != 207 && accepted.isEmpty()) "HTTP_${resp.code}" else null
                )
            }
        } catch (t: Throwable) {
            TrustLedgerBatchSyncResult(
                acceptedIds = emptyList(),
                rejectedIds = emptyList(),
                checkpoint = null,
                providerLabel = providerLabel,
                isProductionBackend = true,
                error = "NETWORK_ERROR:${t.message ?: t.javaClass.simpleName}"
            )
        }
    }

    override suspend fun fetchLatestCheckpoint(incidentId: String): TrustLedgerCheckpoint? {
        val token = bearerTokenProvider()?.trim().orEmpty()
        if (token.isBlank()) return null
        return try {
            val req = Request.Builder()
                .url("${backendBaseUrl.trimEnd('/')}/api/trustledger/incidents/$incidentId/checkpoint")
                .header("Authorization", "Bearer $token")
                .get()
                .build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return null
                val raw = resp.body?.string().orEmpty()
                parseCheckpoint(runCatching { JSONObject(raw) }.getOrNull())
            }
        } catch (_: Throwable) {
            null
        }
    }

    suspend fun fetchIncidentLedger(incidentId: String): JSONObject? {
        val token = bearerTokenProvider()?.trim().orEmpty()
        if (token.isBlank()) return null
        return try {
            val req = Request.Builder()
                .url("${backendBaseUrl.trimEnd('/')}/api/trustledger/incidents/$incidentId")
                .header("Authorization", "Bearer $token")
                .get()
                .build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return null
                runCatching { JSONObject(resp.body?.string().orEmpty()) }.getOrNull()
            }
        } catch (_: Throwable) {
            null
        }
    }

    suspend fun verifySubmittedOnBackend(
        incidentId: String,
        events: List<TrustLedgerEvent>,
        checkpoint: JSONObject? = null
    ): JSONObject? {
        val token = bearerTokenProvider()?.trim().orEmpty()
        if (token.isBlank()) return null
        return try {
            val arr = JSONArray()
            events.forEach { arr.put(it.toJson()) }
            val body = JSONObject().apply {
                put("incidentId", incidentId)
                put("events", arr)
                if (checkpoint != null) put("checkpoint", checkpoint)
            }.toString()
            val req = Request.Builder()
                .url("${backendBaseUrl.trimEnd('/')}/api/trustledger/verify")
                .header("Authorization", "Bearer $token")
                .post(body.toRequestBody("application/json".toMediaType()))
                .build()
            client.newCall(req).execute().use { resp ->
                runCatching { JSONObject(resp.body?.string().orEmpty()) }.getOrNull()
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun jsonArrayToList(arr: JSONArray?): List<String> {
        if (arr == null) return emptyList()
        return buildList {
            for (i in 0 until arr.length()) add(arr.optString(i))
        }
    }

    private fun parseCheckpoint(obj: JSONObject?): TrustLedgerCheckpoint? {
        if (obj == null) return null
        val id = obj.optString("checkpointId", "")
        val incId = obj.optString("incidentId", "")
        val root = obj.optString("rootHash", "")
        if (id.isBlank() || incId.isBlank() || root.isBlank()) return null
        return TrustLedgerCheckpoint(
            checkpointId = id,
            incidentId = incId,
            lastSequenceNumber = obj.optLong("lastSequenceNumber", 0L),
            rootHash = root,
            verifiedAtMs = obj.optLong("verifiedAtMs", System.currentTimeMillis()),
            providerLabel = obj.optString("providerLabel", providerLabel),
            isProductionBackend = obj.optBoolean("isProductionBackend", false),
            checkpointSignature = obj.optString("checkpointSignature", "").takeIf { it.isNotBlank() },
            checkpointKeyMode = obj.optString("checkpointKeyMode", ""),
            schemaVersion = obj.optString("schemaVersion", TrustLedgerCanonicalizer.SCHEMA_VERSION)
        )
    }
}

/**
 * Development-only local TrustLedger sync adapter implementing the shared contract
 * when Harsh's backend TrustLedger endpoints are unavailable or unreachable.
 *
 * Strictly labeled `isProductionBackend = false` and never produces an authoritative
 * backend signature or `VERIFIED` status.
 */
class DevTrustLedgerSyncAdapter(
    private val isOnlineProvider: () -> Boolean = { true }
) : TrustLedgerApiClient {
    override val providerLabel: String = "DEV_LOCAL_ADAPTER_NOT_HARSH_PRODUCTION_LEDGER"
    override val isProductionBackend: Boolean = false

    private val seenEventPayloads = HashMap<String, String>()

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
        val duplicates = mutableListOf<String>()
        val reasons = mutableMapOf<String, String>()
        var latestCheckpoint: TrustLedgerCheckpoint? = null

        for ((incId, group) in events.groupBy { it.incidentId }) {
            val freshEvents = mutableListOf<TrustLedgerEvent>()
            for (ev in group) {
                val prevHashSeen = seenEventPayloads[ev.eventId]
                if (prevHashSeen != null) {
                    if (prevHashSeen == ev.eventHash && ev.eventHash == TrustLedgerCanonicalizer.computeEventHash(ev)) {
                        accepted.add(ev.eventId)
                        duplicates.add(ev.eventId)
                    } else {
                        rejected.add(ev.eventId)
                        reasons[ev.eventId] = "CONFLICTING_EVENT_ID_REPLAY"
                    }
                } else {
                    freshEvents.add(ev)
                }
            }
            if (freshEvents.isEmpty()) continue
            val report = TrustLedgerVerifier.verifyIncidentChain(freshEvents)
            if (report.violationCount > 0) {
                freshEvents.forEach {
                    rejected.add(it.eventId)
                    reasons[it.eventId] = report.violations.firstOrNull()?.code ?: "CHAIN_VIOLATION"
                }
                continue
            }
            freshEvents.forEach { ev ->
                seenEventPayloads[ev.eventId] = ev.eventHash
                accepted.add(ev.eventId)
            }
            val tail = freshEvents.last()
            latestCheckpoint = TrustLedgerCheckpoint(
                checkpointId = "dev-ckpt-" + UUID.randomUUID().toString().replace("-", "").take(10),
                incidentId = incId,
                lastSequenceNumber = tail.sequenceNumber,
                rootHash = tail.eventHash,
                verifiedAtMs = System.currentTimeMillis(),
                providerLabel = providerLabel,
                isProductionBackend = false,
                checkpointSignature = null,
                checkpointKeyMode = "DEV_UNAUTHENTICATED_NO_HMAC"
            )
        }
        return TrustLedgerBatchSyncResult(
            acceptedIds = accepted,
            rejectedIds = rejected,
            duplicateIds = duplicates,
            rejectedReasons = reasons,
            checkpoint = latestCheckpoint,
            providerLabel = providerLabel,
            isProductionBackend = false,
            error = if (rejected.isNotEmpty()) "HASH_MISMATCH_OR_CONFLICT_REJECTED" else null
        )
    }

    override suspend fun fetchLatestCheckpoint(incidentId: String): TrustLedgerCheckpoint? = null
}
