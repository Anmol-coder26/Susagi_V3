package com.guardian.app.protect.advanced

import android.content.Context
import android.content.Intent
import android.net.Uri
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

enum class RecipientConsentState {
    UNVERIFIED,
    VERIFIED,
    REVOKED,
}

enum class CallEscalationStatus {
    NOT_CONFIGURED,
    BLOCKED_POLICY,
    CANCELLED,
    PROVIDER_ACCEPTED,
    RINGING,
    ANSWERED,
    COMPLETED,
    NO_ANSWER,
    BUSY,
    FAILED,
    USER_DIALER_REQUIRED,
}

data class ProtectiveCallRequest(
    val incidentId: String,
    val idempotencyKey: String,
    val protectedUserLabel: String,
    val riskBand: String,
    val riskScore: Int,
    val threatSummary: String,
    val expiresAtMs: Long,
    val overrideRecipientPhone: String? = null,
    val backendUrl: String = "",
    val authToken: String? = null,
)

data class ProtectiveCallResult(
    val status: CallEscalationStatus,
    val idempotencyKey: String,
    val incidentId: String,
    val provider: String = "none",
    val providerCallSid: String? = null,
    val requiresUserDialer: Boolean = false,
    val deduplicated: Boolean = false,
    val dialerUri: String? = null,
    val reason: String? = null,
)

data class DialerIntentSpec(
    val action: String,
    val uriString: String,
)

interface KeyValueStore {
    fun getString(key: String): String?
    fun putString(key: String, value: String)
}

class SharedPreferencesKeyValueStore(
    context: Context,
    prefsName: String = "guardian_protective_calling",
) : KeyValueStore {
    private val prefs = context.applicationContext.getSharedPreferences(prefsName, Context.MODE_PRIVATE)

    override fun getString(key: String): String? = prefs.getString(key, null)

    override fun putString(key: String, value: String) {
        prefs.edit().putString(key, value).apply()
    }
}

fun interface ProtectiveCallTransport {
    suspend fun placeCall(payload: JSONObject, backendUrl: String, authToken: String?): TransportCallResponse
}

data class TransportCallResponse(
    val status: CallEscalationStatus,
    val provider: String,
    val providerCallSid: String? = null,
    val requiresUserDialer: Boolean = false,
    val reason: String? = null,
)

class OkHttpProtectiveCallTransport(
    private val client: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(12, TimeUnit.SECONDS)
        .build(),
) : ProtectiveCallTransport {
    override suspend fun placeCall(
        payload: JSONObject,
        backendUrl: String,
        authToken: String?,
    ): TransportCallResponse = withContext(Dispatchers.IO) {
        if (backendUrl.isBlank()) {
            return@withContext TransportCallResponse(
                status = CallEscalationStatus.NOT_CONFIGURED,
                provider = "backend-voice",
                requiresUserDialer = true,
                reason = "Backend URL is blank; manual ACTION_DIAL confirmation required",
            )
        }
        val cleanBase = backendUrl.trimEnd('/')
        val reqBuilder = Request.Builder()
            .url("$cleanBase/alerts/trusted-contact/call")
            .post(payload.toString().toRequestBody("application/json".toMediaType()))
        if (!authToken.isNullOrBlank()) {
            reqBuilder.header("Authorization", "Bearer $authToken")
        }

        try {
            client.newCall(reqBuilder.build()).execute().use { response ->
                val raw = response.body?.string().orEmpty()
                val json = runCatching { JSONObject(raw) }.getOrNull()
                val rawStatus = json?.optString("status", "")?.uppercase().orEmpty()
                val mappedStatus = CallEscalationStatus.entries.firstOrNull { it.name == rawStatus }
                    ?: when {
                        response.code == 503 -> CallEscalationStatus.NOT_CONFIGURED
                        response.code == 403 || response.code == 409 || response.code == 429 -> CallEscalationStatus.BLOCKED_POLICY
                        response.isSuccessful -> CallEscalationStatus.PROVIDER_ACCEPTED
                        else -> CallEscalationStatus.FAILED
                    }
                TransportCallResponse(
                    status = mappedStatus,
                    provider = json?.optString("provider", "twilio-voice") ?: "twilio-voice",
                    providerCallSid = json?.optString("providerCallSid")?.takeIf { it.isNotBlank() },
                    requiresUserDialer = json?.optBoolean("requiresUserDialer", false)
                        ?: (mappedStatus == CallEscalationStatus.NOT_CONFIGURED),
                    reason = json?.optString("reason")?.takeIf { it.isNotBlank() }
                        ?: json?.optString("error")?.takeIf { it.isNotBlank() },
                )
            }
        } catch (e: Exception) {
            TransportCallResponse(
                status = CallEscalationStatus.FAILED,
                provider = "twilio-voice",
                requiresUserDialer = true,
                reason = e.message ?: "Network error invoking protective call endpoint",
            )
        }
    }
}

class ProtectiveCallCoordinator(
    private val store: KeyValueStore,
    private val transport: ProtectiveCallTransport = OkHttpProtectiveCallTransport(),
    private val cooldownMs: Long = DEFAULT_COOLDOWN_MS,
    private val maxCallsPerDay: Int = DEFAULT_MAX_CALLS_PER_DAY,
    private val minRiskScore: Int = DEFAULT_MIN_RISK_SCORE,
) {
    private val mutex = Mutex()
    private val inFlight = ConcurrentHashMap<String, CompletableDeferred<ProtectiveCallResult>>()

    fun isProtectiveCallingOptInEnabled(): Boolean =
        store.getString(KEY_OPT_IN) == "true"

    suspend fun setProtectiveCallingOptIn(enabled: Boolean) {
        mutex.withLock {
            store.putString(KEY_OPT_IN, enabled.toString())
        }
    }

    suspend fun setRecipientConsent(phone: String, consentState: RecipientConsentState, evidence: String = "") {
        val normalized = normalizePhoneNumber(phone) ?: return
        mutex.withLock {
            val map = readJsonObject(KEY_CONSENT_MAP)
            map.put(
                normalized,
                JSONObject().apply {
                    put("state", consentState.name)
                    put("evidence", evidence.take(120))
                    put("updatedAt", System.currentTimeMillis())
                },
            )
            store.putString(KEY_CONSENT_MAP, map.toString())
        }
    }

    suspend fun getRecipientConsent(phone: String): RecipientConsentState {
        val normalized = normalizePhoneNumber(phone) ?: return RecipientConsentState.UNVERIFIED
        return mutex.withLock {
            readConsentUnsafe(normalized)
        }
    }

    suspend fun revokeRecipientConsent(phone: String) {
        setRecipientConsent(phone, RecipientConsentState.REVOKED, "user_or_recipient_revoked")
    }

    suspend fun cancelCall(idempotencyKey: String) {
        mutex.withLock {
            val cancelled = readJsonObject(KEY_CANCELLED_MAP)
            cancelled.put(idempotencyKey, System.currentTimeMillis())
            store.putString(KEY_CANCELLED_MAP, cancelled.toString())

            val records = readJsonObject(KEY_RECORDS_MAP)
            val existing = records.optJSONObject(idempotencyKey)
            if (existing != null) {
                existing.put("status", CallEscalationStatus.CANCELLED.name)
                existing.put("reason", "Cancelled before completion")
                records.put(idempotencyKey, existing)
                store.putString(KEY_RECORDS_MAP, records.toString())
            }
        }
    }

    suspend fun initiateProtectiveCall(
        request: ProtectiveCallRequest,
        trustedContactProvider: () -> TrustedContactManager.TrustedContact? = { null },
        nowMsProvider: () -> Long = { System.currentTimeMillis() },
        beforeTransportHook: (suspend () -> Unit)? = null,
    ): ProtectiveCallResult {
        inFlight[request.idempotencyKey]?.let { active ->
            return active.await().copy(deduplicated = true)
        }

        val deferred = CompletableDeferred<ProtectiveCallResult>()
        val existingDeferred = inFlight.putIfAbsent(request.idempotencyKey, deferred)
        if (existingDeferred != null) {
            return existingDeferred.await().copy(deduplicated = true)
        }

        try {
            val result = executeProtectiveCall(request, trustedContactProvider, nowMsProvider, beforeTransportHook)
            deferred.complete(result)
            return result
        } catch (t: Throwable) {
            val failed = ProtectiveCallResult(
                status = CallEscalationStatus.FAILED,
                idempotencyKey = request.idempotencyKey,
                incidentId = request.incidentId,
                requiresUserDialer = true,
                reason = t.message ?: "Unexpected failure",
            )
            deferred.complete(failed)
            return failed
        } finally {
            inFlight.remove(request.idempotencyKey, deferred)
        }
    }

    private suspend fun executeProtectiveCall(
        request: ProtectiveCallRequest,
        trustedContactProvider: () -> TrustedContactManager.TrustedContact?,
        nowMsProvider: () -> Long,
        beforeTransportHook: (suspend () -> Unit)?,
    ): ProtectiveCallResult {
        val nowMs = nowMsProvider()

        val targetRaw = request.overrideRecipientPhone?.takeIf { it.isNotBlank() }
            ?: trustedContactProvider()?.takeIf { it.enabled }?.phone

        // Phase 1 under lock: enforce idempotency, opt-in, emergency guard, consent, expiry, cancellation, rate limits.
        val gateOutcome: Pair<ProtectiveCallResult?, String?> = mutex.withLock {
            val records = readJsonObject(KEY_RECORDS_MAP)
            records.optJSONObject(request.idempotencyKey)?.let { stored ->
                return@withLock decodeResult(stored).copy(deduplicated = true) to null
            }

            val cancelledMap = readJsonObject(KEY_CANCELLED_MAP)
            if (cancelledMap.has(request.idempotencyKey)) {
                val cancelled = ProtectiveCallResult(
                    status = CallEscalationStatus.CANCELLED,
                    idempotencyKey = request.idempotencyKey,
                    incidentId = request.incidentId,
                    reason = "Protective call was cancelled before placement",
                )
                persistResultUnsafe(cancelled)
                return@withLock cancelled to null
            }

            if (targetRaw.isNullOrBlank()) {
                return@withLock ProtectiveCallResult(
                    status = CallEscalationStatus.BLOCKED_POLICY,
                    idempotencyKey = request.idempotencyKey,
                    incidentId = request.incidentId,
                    reason = "No enabled trusted contact configured",
                ) to null
            }

            if (isEmergencyNumber(targetRaw)) {
                val dialerSpec = buildUserDialerSpec(targetRaw)
                return@withLock ProtectiveCallResult(
                    status = CallEscalationStatus.USER_DIALER_REQUIRED,
                    idempotencyKey = request.idempotencyKey,
                    incidentId = request.incidentId,
                    requiresUserDialer = true,
                    dialerUri = dialerSpec.uriString,
                    reason = "Emergency numbers require explicit user dialer confirmation (ACTION_DIAL)",
                ) to null
            }

            val normalizedPhone = normalizePhoneNumber(targetRaw)
                ?: return@withLock ProtectiveCallResult(
                    status = CallEscalationStatus.BLOCKED_POLICY,
                    idempotencyKey = request.idempotencyKey,
                    incidentId = request.incidentId,
                    reason = "Trusted contact phone number is invalid",
                ) to null

            if (!isProtectiveCallingOptInEnabled()) {
                return@withLock ProtectiveCallResult(
                    status = CallEscalationStatus.BLOCKED_POLICY,
                    idempotencyKey = request.idempotencyKey,
                    incidentId = request.incidentId,
                    requiresUserDialer = true,
                    dialerUri = buildUserDialerSpec(normalizedPhone).uriString,
                    reason = "Separate protective outbound calling opt-in is disabled",
                ) to null
            }

            val consentState = readConsentUnsafe(normalizedPhone)
            if (consentState != RecipientConsentState.VERIFIED) {
                return@withLock ProtectiveCallResult(
                    status = CallEscalationStatus.BLOCKED_POLICY,
                    idempotencyKey = request.idempotencyKey,
                    incidentId = request.incidentId,
                    requiresUserDialer = true,
                    dialerUri = buildUserDialerSpec(normalizedPhone).uriString,
                    reason = if (consentState == RecipientConsentState.REVOKED) {
                        "Trusted contact consent has been revoked"
                    } else {
                        "Trusted contact consent is unverified"
                    },
                ) to null
            }

            val band = request.riskBand.uppercase()
            if (band != "HIGH" && band != "CRITICAL" && request.riskScore < minRiskScore) {
                return@withLock ProtectiveCallResult(
                    status = CallEscalationStatus.BLOCKED_POLICY,
                    idempotencyKey = request.idempotencyKey,
                    incidentId = request.incidentId,
                    reason = "Risk level below automatic protective calling threshold",
                ) to null
            }

            if (request.expiresAtMs > 0 && nowMs > request.expiresAtMs) {
                return@withLock ProtectiveCallResult(
                    status = CallEscalationStatus.BLOCKED_POLICY,
                    idempotencyKey = request.idempotencyKey,
                    incidentId = request.incidentId,
                    reason = "Protective call authorization expired",
                ) to null
            }

            val historyMap = readJsonObject(KEY_HISTORY_MAP)
            val entries = pruneRecentHistory(historyMap.optJSONArray(normalizedPhone), nowMs)
            val latestTs = if (entries.isNotEmpty()) entries.last().second else 0L
            if (latestTs > 0L && nowMs - latestTs < cooldownMs) {
                return@withLock ProtectiveCallResult(
                    status = CallEscalationStatus.BLOCKED_POLICY,
                    idempotencyKey = request.idempotencyKey,
                    incidentId = request.incidentId,
                    requiresUserDialer = true,
                    dialerUri = buildUserDialerSpec(normalizedPhone).uriString,
                    reason = "Cooldown active for trusted contact",
                ) to null
            }
            if (entries.size >= maxCallsPerDay) {
                return@withLock ProtectiveCallResult(
                    status = CallEscalationStatus.BLOCKED_POLICY,
                    idempotencyKey = request.idempotencyKey,
                    incidentId = request.incidentId,
                    requiresUserDialer = true,
                    dialerUri = buildUserDialerSpec(normalizedPhone).uriString,
                    reason = "Daily protective calling cap ($maxCallsPerDay) reached",
                ) to null
            }

            // Tentatively reserve slot against concurrent bursts.
            entries.add(request.idempotencyKey to nowMs)
            saveHistoryEntriesUnsafe(historyMap, normalizedPhone, entries)
            null to normalizedPhone
        }

        gateOutcome.first?.let { return it }
        val normalizedPhone = gateOutcome.second!!

        beforeTransportHook?.invoke()

        // Pre-dial re-verification of revocation, cancellation, and expiration.
        val preDialBlock: ProtectiveCallResult? = mutex.withLock {
            val checkNow = nowMsProvider()
            val cancelled = readJsonObject(KEY_CANCELLED_MAP).has(request.idempotencyKey)
            val consentNow = readConsentUnsafe(normalizedPhone)
            when {
                cancelled -> ProtectiveCallResult(
                    status = CallEscalationStatus.CANCELLED,
                    idempotencyKey = request.idempotencyKey,
                    incidentId = request.incidentId,
                    reason = "Cancelled prior to external placement",
                )
                consentNow != RecipientConsentState.VERIFIED -> ProtectiveCallResult(
                    status = CallEscalationStatus.BLOCKED_POLICY,
                    idempotencyKey = request.idempotencyKey,
                    incidentId = request.incidentId,
                    reason = "Recipient consent no longer verified prior to placement",
                )
                request.expiresAtMs > 0 && checkNow > request.expiresAtMs -> ProtectiveCallResult(
                    status = CallEscalationStatus.BLOCKED_POLICY,
                    idempotencyKey = request.idempotencyKey,
                    incidentId = request.incidentId,
                    reason = "Authorization expired prior to placement",
                )
                else -> null
            }?.also { blocked ->
                removeHistoryReservationUnsafe(normalizedPhone, request.idempotencyKey)
                persistResultUnsafe(blocked)
            }
        }
        if (preDialBlock != null) {
            return preDialBlock
        }

        val redactedSummary = redactSensitiveSummary(request.threatSummary)
        val payload = JSONObject().apply {
            put("idempotencyKey", request.idempotencyKey)
            put("incidentId", request.incidentId)
            put("to", normalizedPhone)
            put("protectedUserLabel", request.protectedUserLabel)
            put("riskBand", request.riskBand)
            put("riskScore", request.riskScore)
            put("threatSummary", redactedSummary)
            put("protectiveCallingOptIn", true)
            put("consentStatus", RecipientConsentState.VERIFIED.name)
            put("expiresAt", request.expiresAtMs)
        }

        val response = transport.placeCall(payload, request.backendUrl, request.authToken)
        val finalResult = ProtectiveCallResult(
            status = response.status,
            idempotencyKey = request.idempotencyKey,
            incidentId = request.incidentId,
            provider = response.provider,
            providerCallSid = response.providerCallSid,
            requiresUserDialer = response.requiresUserDialer,
            dialerUri = if (response.requiresUserDialer) buildUserDialerSpec(normalizedPhone).uriString else null,
            reason = response.reason,
        )

        mutex.withLock {
            if (response.status in QUOTA_COUNTED_STATUSES) {
                persistResultUnsafe(finalResult)
            } else {
                // Release slot when unconfigured or blocked so user isn't falsely rate-limited,
                // while not caching NOT_CONFIGURED permanently if credentials get configured later.
                removeHistoryReservationUnsafe(normalizedPhone, request.idempotencyKey)
                if (response.status != CallEscalationStatus.NOT_CONFIGURED) {
                    persistResultUnsafe(finalResult)
                }
            }
        }
        return finalResult
    }

    private fun readConsentUnsafe(normalizedPhone: String): RecipientConsentState {
        val map = readJsonObject(KEY_CONSENT_MAP)
        val rawState = map.optJSONObject(normalizedPhone)?.optString("state") ?: return RecipientConsentState.UNVERIFIED
        return RecipientConsentState.entries.firstOrNull { it.name == rawState } ?: RecipientConsentState.UNVERIFIED
    }

    private fun readJsonObject(key: String): JSONObject {
        val raw = store.getString(key) ?: return JSONObject()
        return runCatching { JSONObject(raw) }.getOrElse { JSONObject() }
    }

    private fun pruneRecentHistory(arr: JSONArray?, nowMs: Long): MutableList<Pair<String, Long>> {
        val result = mutableListOf<Pair<String, Long>>()
        if (arr == null) return result
        for (i in 0 until arr.length()) {
            val item = arr.optJSONObject(i) ?: continue
            val ts = item.optLong("ts", 0L)
            val key = item.optString("key", "")
            if (key.isNotBlank() && ts > 0L && nowMs - ts < DAY_MS) {
                result.add(key to ts)
            }
        }
        return result
    }

    private fun saveHistoryEntriesUnsafe(historyMap: JSONObject, phone: String, entries: List<Pair<String, Long>>) {
        val arr = JSONArray()
        for ((key, ts) in entries) {
            arr.put(JSONObject().apply {
                put("key", key)
                put("ts", ts)
            })
        }
        historyMap.put(phone, arr)
        store.putString(KEY_HISTORY_MAP, historyMap.toString())
    }

    private fun removeHistoryReservationUnsafe(phone: String, idempotencyKey: String) {
        val historyMap = readJsonObject(KEY_HISTORY_MAP)
        val arr = historyMap.optJSONArray(phone) ?: return
        val filtered = JSONArray()
        for (i in 0 until arr.length()) {
            val item = arr.optJSONObject(i) ?: continue
            if (item.optString("key") != idempotencyKey) {
                filtered.put(item)
            }
        }
        historyMap.put(phone, filtered)
        store.putString(KEY_HISTORY_MAP, historyMap.toString())
    }

    private fun persistResultUnsafe(result: ProtectiveCallResult) {
        val records = readJsonObject(KEY_RECORDS_MAP)
        records.put(
            result.idempotencyKey,
            JSONObject().apply {
                put("status", result.status.name)
                put("idempotencyKey", result.idempotencyKey)
                put("incidentId", result.incidentId)
                put("provider", result.provider)
                if (result.providerCallSid != null) put("providerCallSid", result.providerCallSid)
                put("requiresUserDialer", result.requiresUserDialer)
                if (result.dialerUri != null) put("dialerUri", result.dialerUri)
                if (result.reason != null) put("reason", result.reason)
            },
        )
        store.putString(KEY_RECORDS_MAP, records.toString())
    }

    private fun decodeResult(obj: JSONObject): ProtectiveCallResult {
        val statusName = obj.optString("status", CallEscalationStatus.FAILED.name)
        val status = CallEscalationStatus.entries.firstOrNull { it.name == statusName } ?: CallEscalationStatus.FAILED
        return ProtectiveCallResult(
            status = status,
            idempotencyKey = obj.optString("idempotencyKey"),
            incidentId = obj.optString("incidentId"),
            provider = obj.optString("provider", "none"),
            providerCallSid = obj.optString("providerCallSid").takeIf { it.isNotBlank() },
            requiresUserDialer = obj.optBoolean("requiresUserDialer", false),
            dialerUri = obj.optString("dialerUri").takeIf { it.isNotBlank() },
            reason = obj.optString("reason").takeIf { it.isNotBlank() },
        )
    }

    companion object {
        const val DEFAULT_COOLDOWN_MS = 30 * 60 * 1000L
        const val DEFAULT_MAX_CALLS_PER_DAY = 3
        const val DEFAULT_MIN_RISK_SCORE = 80
        private const val DAY_MS = 24 * 60 * 60 * 1000L

        private const val KEY_OPT_IN = "protective_calling_opt_in"
        private const val KEY_CONSENT_MAP = "recipient_consent_map"
        private const val KEY_HISTORY_MAP = "call_history_map"
        private const val KEY_RECORDS_MAP = "call_records_map"
        private const val KEY_CANCELLED_MAP = "cancelled_keys_map"

        private val QUOTA_COUNTED_STATUSES = setOf(
            CallEscalationStatus.PROVIDER_ACCEPTED,
            CallEscalationStatus.RINGING,
            CallEscalationStatus.ANSWERED,
            CallEscalationStatus.COMPLETED,
            CallEscalationStatus.NO_ANSWER,
            CallEscalationStatus.BUSY,
        )

        private val EMERGENCY_NUMBERS = setOf(
            "100", "101", "102", "108", "1090", "1091", "1098", "112", "181", "1930", "911", "999",
        )

        fun isEmergencyNumber(rawPhone: String?): Boolean {
            if (rawPhone.isNullOrBlank()) return false
            val digits = rawPhone.filter(Char::isDigit)
            if (digits in EMERGENCY_NUMBERS) return true
            return digits.startsWith("91") && digits.drop(2) in EMERGENCY_NUMBERS
        }

        fun normalizePhoneNumber(rawPhone: String?): String? {
            if (rawPhone.isNullOrBlank()) return null
            val trimmed = rawPhone.trim()
            val digits = trimmed.filter(Char::isDigit)
            if (digits.isEmpty()) return null
            if (isEmergencyNumber(trimmed)) {
                return if (digits.startsWith("91") && digits.drop(2) in EMERGENCY_NUMBERS) digits.drop(2) else digits
            }
            return when {
                trimmed.startsWith("+") && digits.length in 8..15 -> "+$digits"
                digits.length == 10 -> "+91$digits"
                digits.length == 12 && digits.startsWith("91") -> "+$digits"
                digits.length in 7..15 -> "+$digits"
                else -> null
            }
        }

        fun redactSensitiveSummary(raw: String): String {
            if (raw.isBlank()) return ""
            return raw
                .replace(Regex("(?i)\\b(?:otp|pin|mpin|cvv|passcode|password)\\s*(?:is|:|=)?\\s*\\d{4,8}\\b"), "[REDACTED_SECRET]")
                .replace(Regex("(?i)\\b\\d{4,8}\\s*(?:is\\s+your\\s+)?(?:otp|pin|mpin|verification\\s+code)\\b"), "[REDACTED_SECRET]")
                .replace(Regex("\\b[A-Za-z0-9._-]+@[A-Za-z0-9.-]+\\b"), "[REDACTED_HANDLE]")
                .replace(Regex("(?<!\\w)(?:\\+?91[-\\s]?)?[6-9]\\d{9}(?!\\w)"), "[REDACTED_PHONE]")
                .replace(Regex("\\b(?:\\d[ -]*?){12,19}\\b"), "[REDACTED_ID]")
                .trim()
                .take(240)
        }

        fun buildUserDialerSpec(phoneNumber: String): DialerIntentSpec {
            val normalized = normalizePhoneNumber(phoneNumber)
                ?: phoneNumber.filter { it.isDigit() || it == '+' }
            // Never use Intent.ACTION_CALL or CALL_PHONE; always open user-confirmed system dialer via ACTION_DIAL.
            return DialerIntentSpec(action = Intent.ACTION_DIAL, uriString = "tel:$normalized")
        }

        fun buildUserConfirmedDialerIntent(phoneNumber: String): Intent {
            val spec = buildUserDialerSpec(phoneNumber)
            return Intent(spec.action).apply {
                data = Uri.parse(spec.uriString)
            }
        }
    }
}

object TrustedContactProtectiveCaller {
    fun createCoordinator(
        context: Context,
        transport: ProtectiveCallTransport = OkHttpProtectiveCallTransport(),
    ): ProtectiveCallCoordinator = ProtectiveCallCoordinator(
        store = SharedPreferencesKeyValueStore(context),
        transport = transport,
    )
}
