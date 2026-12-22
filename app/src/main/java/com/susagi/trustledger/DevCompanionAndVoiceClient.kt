package com.susagi.trustledger

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.TimeUnit

data class CompanionEnrollmentInfo(
    val status: String,
    val contactId: String = "",
    val contactLabel: String = "",
    val pairingCode: String? = null,
    val pairingExpiresAtMs: Long = 0L,
    val paired: Boolean = false,
    val pairedClientId: String? = null,
    val error: String? = null
)

data class CompanionAlertInfo(
    val alertId: String,
    val incidentId: String,
    val riskBand: String,
    val threatCategory: String,
    val status: String,
    val provider: String = "LOCAL_COMPANION_ALERT_NOT_CARRIER_SMS",
    val recommendedAction: String = "",
    val receivedAtMs: Long? = null,
    val acknowledgedAtMs: Long? = null,
    val recipientClientId: String? = null,
    val timeline: List<String> = emptyList(),
    val deduplicated: Boolean = false,
    val error: String? = null
)

data class WhisperTranscribeResult(
    val ok: Boolean,
    val transcript: String = "",
    val language: String = "",
    val audioSeconds: Double = 0.0,
    val inferenceMs: Double = 0.0,
    val modelId: String = "",
    val error: String? = null
)

/**
 * Directive 023 Phases 2 & 4:
 * - Scoped Android sender client for the local development trusted-contact companion
 *   (`LOCAL_COMPANION_ALERT_NOT_CARRIER_SMS`) with persistence across force-stop.
 * - Authenticated HTTP client for the CPU INT8 `faster-whisper` transcription server (`POST /v1/transcribe`).
 */
object DevCompanionAndVoiceClient {
    private const val PREFS = "susagi_companion_sender_prefs"
    private const val KEY_ACTIVE_ALERT_ID = "active_alert_id"
    private const val KEY_ACTIVE_INCIDENT_ID = "active_incident_id"
    private const val KEY_ACTIVE_STATUS = "active_status"
    private const val KEY_PAIRING_CODE = "last_pairing_code"
    private const val KEY_WHISPER_URL = "whisper_base_url"
    private const val KEY_WHISPER_TOKEN = "whisper_bearer_token"

    private val http = OkHttpClient.Builder()
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(45, TimeUnit.SECONDS)
        .writeTimeout(15, TimeUnit.SECONDS)
        .build()

    fun saveLastAlert(context: Context, alert: CompanionAlertInfo) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(KEY_ACTIVE_ALERT_ID, alert.alertId)
            .putString(KEY_ACTIVE_INCIDENT_ID, alert.incidentId)
            .putString(KEY_ACTIVE_STATUS, alert.status)
            .apply()
    }

    fun loadLastAlertSnapshot(context: Context): Triple<String, String, String>? {
        val sp = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val aId = sp.getString(KEY_ACTIVE_ALERT_ID, null).orEmpty()
        if (aId.isBlank()) return null
        return Triple(
            aId,
            sp.getString(KEY_ACTIVE_INCIDENT_ID, "").orEmpty(),
            sp.getString(KEY_ACTIVE_STATUS, "BACKEND_ACCEPTED").orEmpty()
        )
    }

    fun saveWhisperConfig(context: Context, baseUrl: String, bearerToken: String) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(KEY_WHISPER_URL, baseUrl.trim().trimEnd('/'))
            .putString(KEY_WHISPER_TOKEN, bearerToken.trim())
            .apply()
    }

    fun loadWhisperConfig(context: Context): Pair<String, String>? {
        // Also check runtime staged file pushed by launcher (zero secrets in APK!)
        runCatching {
            val f = File(context.filesDir, "local_whisper_config.json")
            if (f.isFile) {
                val j = JSONObject(f.readText(Charsets.UTF_8))
                val u = j.optString("baseUrl", "").trim().trimEnd('/')
                val t = j.optString("bearerToken", "").trim()
                if (u.isNotBlank() && t.isNotBlank()) return u to t
            }
        }
        val sp = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val u = sp.getString(KEY_WHISPER_URL, null)?.trim()?.trimEnd('/').orEmpty()
        val t = sp.getString(KEY_WHISPER_TOKEN, null)?.trim().orEmpty()
        return if (u.isNotBlank() && t.isNotBlank()) u to t else null
    }

    suspend fun enrollSyntheticContact(
        context: Context,
        backendUrl: String,
        bearerToken: String,
        contactLabel: String
    ): CompanionEnrollmentInfo = withContext(Dispatchers.IO) {
        runCatching {
            val body = JSONObject()
                .put("contactLabel", contactLabel)
                .put("synthetic", true)
                .put("explicitConsent", true)
            val req = Request.Builder()
                .url("${backendUrl.trimEnd('/')}/api/dev/companion/enroll")
                .header("Authorization", "Bearer $bearerToken")
                .post(body.toString().toRequestBody("application/json".toMediaType()))
                .build()
            http.newCall(req).execute().use { resp ->
                val j = JSONObject(resp.body?.string().orEmpty().ifBlank { "{}" })
                if (!resp.isSuccessful) {
                    return@use CompanionEnrollmentInfo("ERROR", error = j.optString("error", "HTTP_${resp.code}"))
                }
                val code = j.optString("pairingCode").takeIf { it.isNotBlank() && it != "null" }
                if (code != null) {
                    context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                        .putString(KEY_PAIRING_CODE, code).apply()
                }
                CompanionEnrollmentInfo(
                    status = j.optString("status", "ENROLLED_ACTIVE"),
                    contactId = j.optString("contactId"),
                    contactLabel = j.optString("contactLabel"),
                    pairingCode = code,
                    pairingExpiresAtMs = j.optLong("pairingExpiresAtMs", 0L),
                    paired = j.optBoolean("paired", false),
                    pairedClientId = j.optString("pairedClientId").takeIf { it.isNotBlank() && it != "null" }
                )
            }
        }.getOrElse { CompanionEnrollmentInfo("ERROR", error = it.message ?: "NETWORK_ERROR") }
    }

    suspend fun fetchEnrollmentStatus(
        backendUrl: String,
        bearerToken: String
    ): CompanionEnrollmentInfo = withContext(Dispatchers.IO) {
        runCatching {
            val req = Request.Builder()
                .url("${backendUrl.trimEnd('/')}/api/dev/companion/enrollment")
                .header("Authorization", "Bearer $bearerToken")
                .get()
                .build()
            http.newCall(req).execute().use { resp ->
                val j = JSONObject(resp.body?.string().orEmpty().ifBlank { "{}" })
                if (!resp.isSuccessful) {
                    return@use CompanionEnrollmentInfo("ERROR", error = j.optString("error", "HTTP_${resp.code}"))
                }
                CompanionEnrollmentInfo(
                    status = j.optString("status", "NOT_ENROLLED"),
                    contactId = j.optString("contactId"),
                    contactLabel = j.optString("contactLabel"),
                    pairingCode = j.optString("pairingCode").takeIf { it.isNotBlank() && it != "null" },
                    pairingExpiresAtMs = j.optLong("pairingExpiresAtMs", 0L),
                    paired = j.optBoolean("paired", false),
                    pairedClientId = j.optString("pairedClientId").takeIf { it.isNotBlank() && it != "null" }
                )
            }
        }.getOrElse { CompanionEnrollmentInfo("ERROR", error = it.message ?: "NETWORK_ERROR") }
    }

    suspend fun dispatchAuthorizedAlert(
        context: Context,
        backendUrl: String,
        bearerToken: String,
        incidentId: String,
        riskBand: String,
        threatCategory: String,
        recommendedAction: String = "",
        idempotencyKey: String? = null
    ): CompanionAlertInfo = withContext(Dispatchers.IO) {
        val now = System.currentTimeMillis()
        // Record genuine AUTHORIZED & QUEUED events into TrustLedger BEFORE network send
        TrustLedgerRecorder.recordAsync(
            context = context.applicationContext,
            incidentId = incidentId,
            sessionId = incidentId,
            eventType = TrustLedgerEventType.NOTIFICATION_DISPATCHED,
            actor = "TrustedContactCompanion",
            riskBand = riskBand,
            summary = "state=AUTHORIZED channel=LOCAL_COMPANION_ALERT_NOT_CARRIER_SMS explicitUserConsent=true"
        )
        runCatching {
            val body = JSONObject()
                .put("incidentId", incidentId)
                .put("riskBand", riskBand)
                .put("threatCategory", threatCategory)
                .put("recommendedAction", recommendedAction)
                .put("explicitUserAuthorization", true)
                .put("authorizationExpiresAtMs", now + 5 * 60_000L)
                .put("createdAtMs", now)
                .put("idempotencyKey", idempotencyKey ?: "android:$incidentId:companion")
            val req = Request.Builder()
                .url("${backendUrl.trimEnd('/')}/api/dev/companion/alert")
                .header("Authorization", "Bearer $bearerToken")
                .post(body.toString().toRequestBody("application/json".toMediaType()))
                .build()
            http.newCall(req).execute().use { resp ->
                val j = JSONObject(resp.body?.string().orEmpty().ifBlank { "{}" })
                if (!resp.isSuccessful) {
                    val err = j.optString("error", "HTTP_${resp.code}")
                    TrustLedgerRecorder.recordAsync(
                        context = context.applicationContext,
                        incidentId = incidentId,
                        sessionId = incidentId,
                        eventType = TrustLedgerEventType.NOTIFICATION_DISPATCHED,
                        actor = "TrustedContactCompanion",
                        riskBand = riskBand,
                        summary = "state=DELIVERY_FAILED reason=$err"
                    )
                    return@use CompanionAlertInfo("", incidentId, riskBand, threatCategory, "DELIVERY_FAILED", error = err)
                }
                val info = parseAlert(j)
                saveLastAlert(context, info)
                TrustLedgerRecorder.recordAsync(
                    context = context.applicationContext,
                    incidentId = incidentId,
                    sessionId = incidentId,
                    eventType = TrustLedgerEventType.NOTIFICATION_DISPATCHED,
                    actor = "TrustedContactCompanion",
                    riskBand = riskBand,
                    summary = "state=BACKEND_ACCEPTED alertId=${info.alertId} dedup=${info.deduplicated} provider=LOCAL_COMPANION_ALERT_NOT_CARRIER_SMS",
                    evidenceRefs = listOf(info.alertId)
                )
                info
            }
        }.getOrElse { ex ->
            TrustLedgerRecorder.recordAsync(
                context = context.applicationContext,
                incidentId = incidentId,
                sessionId = incidentId,
                eventType = TrustLedgerEventType.NOTIFICATION_DISPATCHED,
                actor = "TrustedContactCompanion",
                riskBand = riskBand,
                summary = "state=DELIVERY_PENDING reason=NETWORK_UNAVAILABLE"
            )
            CompanionAlertInfo("", incidentId, riskBand, threatCategory, "DELIVERY_PENDING", error = ex.message ?: "NETWORK_ERROR")
        }
    }

    suspend fun pollAlertStatus(
        context: Context,
        backendUrl: String,
        bearerToken: String,
        alertId: String,
        previousStatus: String
    ): CompanionAlertInfo? = withContext(Dispatchers.IO) {
        runCatching {
            val req = Request.Builder()
                .url("${backendUrl.trimEnd('/')}/api/dev/companion/alerts/$alertId")
                .header("Authorization", "Bearer $bearerToken")
                .get()
                .build()
            http.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use null
                val info = parseAlert(JSONObject(resp.body?.string().orEmpty()))
                saveLastAlert(context, info)
                if (info.status != previousStatus && info.status in setOf("RECIPIENT_RECEIVED", "RECIPIENT_ACKNOWLEDGED")) {
                    TrustLedgerRecorder.recordAsync(
                        context = context.applicationContext,
                        incidentId = info.incidentId,
                        sessionId = info.incidentId,
                        eventType = TrustLedgerEventType.NOTIFICATION_DISPATCHED,
                        actor = "TrustedContactCompanion",
                        riskBand = info.riskBand,
                        summary = "state=${info.status} alertId=${info.alertId} client=${info.recipientClientId ?: "companion"}",
                        evidenceRefs = listOf(info.alertId)
                    )
                }
                info
            }
        }.getOrNull()
    }

    suspend fun checkWhisperHealth(baseUrl: String, bearerToken: String): String? = withContext(Dispatchers.IO) {
        runCatching {
            val req = Request.Builder()
                .url("${baseUrl.trimEnd('/')}/v1/health")
                .header("Authorization", "Bearer $bearerToken")
                .get()
                .build()
            http.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use null
                val j = JSONObject(resp.body?.string().orEmpty())
                j.optString("model_id", "faster-whisper")
            }
        }.getOrNull()
    }

    suspend fun transcribeWavBytes(
        baseUrl: String,
        bearerToken: String,
        wavBytes: ByteArray,
        language: String = "auto"
    ): WhisperTranscribeResult = withContext(Dispatchers.IO) {
        runCatching {
            val req = Request.Builder()
                .url("${baseUrl.trimEnd('/')}/v1/transcribe?language=$language")
                .header("Authorization", "Bearer $bearerToken")
                .post(wavBytes.toRequestBody("audio/wav".toMediaType()))
                .build()
            http.newCall(req).execute().use { resp ->
                val raw = resp.body?.string().orEmpty()
                val j = runCatching { JSONObject(raw) }.getOrNull() ?: JSONObject()
                if (!resp.isSuccessful) {
                    return@use WhisperTranscribeResult(false, error = j.optString("error", "HTTP_${resp.code}"))
                }
                WhisperTranscribeResult(
                    ok = true,
                    transcript = j.optString("transcript", ""),
                    language = j.optString("language", ""),
                    audioSeconds = j.optDouble("audioSeconds", 0.0),
                    inferenceMs = j.optDouble("inferenceMs", 0.0),
                    modelId = j.optString("model", "faster-whisper")
                )
            }
        }.getOrElse { WhisperTranscribeResult(false, error = it.message ?: "WHISPER_UNREACHABLE") }
    }

    private fun parseAlert(j: JSONObject): CompanionAlertInfo {
        val arr = j.optJSONArray("timeline") ?: JSONArray()
        val states = buildList {
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                add(o.optString("state"))
            }
        }
        return CompanionAlertInfo(
            alertId = j.optString("alertId"),
            incidentId = j.optString("incidentId"),
            riskBand = j.optString("riskBand", "HIGH"),
            threatCategory = j.optString("threatCategory", "Suspicious activity"),
            status = j.optString("status", "BACKEND_ACCEPTED"),
            provider = j.optString("provider", "LOCAL_COMPANION_ALERT_NOT_CARRIER_SMS"),
            recommendedAction = j.optString("recommendedAction", ""),
            receivedAtMs = j.optLong("receivedAtMs", 0L).takeIf { it > 0L },
            acknowledgedAtMs = j.optLong("acknowledgedAtMs", 0L).takeIf { it > 0L },
            recipientClientId = j.optString("recipientClientId").takeIf { it.isNotBlank() && it != "null" },
            timeline = states,
            deduplicated = j.optBoolean("deduplicated", false)
        )
    }
}
