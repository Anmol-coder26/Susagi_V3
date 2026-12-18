package com.guardian.app.protect.advanced

import android.content.Context
import android.content.Intent
import android.net.Uri
import com.susagi.trustledger.TrustLedgerCanonicalizer
import com.susagi.trustledger.TrustLedgerEventType
import com.susagi.trustledger.TrustLedgerRecorder
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

enum class DeliveryStatus {
    NOT_CONFIGURED,
    PREPARED,
    QUEUED,
    PROVIDER_ACCEPTED,
    SENT,
    DELIVERED,
    FAILED,
    UNKNOWN
}

enum class NativeSmsDeliveryState {
    ALERT_PREPARED,
    SMS_COMPOSER_OPENED,
    DELIVERY_UNVERIFIED,
    DELIVERY_CONFIRMED
}

data class PreparedNativeSmsAlert(
    val success: Boolean,
    val recipientPhone: String = "",
    val contactName: String = "",
    val incidentRef: String = "",
    val riskBand: String = "HIGH",
    val threatCategory: String = "",
    val messageBody: String = "",
    val deliveryState: NativeSmsDeliveryState = NativeSmsDeliveryState.ALERT_PREPARED,
    val reason: String = ""
)

data class NativeSmsLaunchResult(
    val composerOpened: Boolean,
    val deliveryState: NativeSmsDeliveryState,
    val preparedAlert: PreparedNativeSmsAlert,
    val reason: String = ""
)

data class SmsDispatchRequest(
    val idempotencyKey: String,
    val incidentId: String,
    val recipientPhone: String,
    val contactName: String,
    val threatCategory: String,
    val detectedSignals: List<String>,
    val riskScore: Int
)

data class SmsDispatchResult(
    val status: DeliveryStatus,
    val idempotencyKey: String,
    val provider: String = "",
    val providerMessageId: String? = null,
    val httpCode: Int = 0,
    val reason: String = "",
    val deduplicated: Boolean = false,
    val isSimulated: Boolean = false
) {
    val acceptedByTransport: Boolean
        get() = status == DeliveryStatus.PROVIDER_ACCEPTED ||
            status == DeliveryStatus.SENT ||
            status == DeliveryStatus.DELIVERED
}

interface TrustedContactSmsTransport {
    suspend fun dispatch(request: SmsDispatchRequest, bearerToken: String? = null): SmsDispatchResult
}

class HttpTrustedContactSmsTransport(
    private val backendUrl: String,
    private val client: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(8, TimeUnit.SECONDS)
        .build()
) : TrustedContactSmsTransport {

    override suspend fun dispatch(request: SmsDispatchRequest, bearerToken: String?): SmsDispatchResult =
        withContext(Dispatchers.IO) {
            val base = backendUrl.trim().trimEnd('/')
            if (base.isEmpty()) {
                return@withContext SmsDispatchResult(
                    status = DeliveryStatus.NOT_CONFIGURED,
                    idempotencyKey = request.idempotencyKey,
                    reason = "BACKEND_URL_NOT_CONFIGURED"
                )
            }
            val payload = JSONObject().apply {
                put("to", request.recipientPhone)
                put("contactName", request.contactName)
                put("incidentId", request.incidentId)
                put("authorizedAction", "SEND_TRUSTED_SMS")
                put("idempotencyKey", request.idempotencyKey)
                put("threatCategory", request.threatCategory)
                put("riskScore", request.riskScore)
                put("detectedSignals", JSONArray(request.detectedSignals))
            }

            val reqBuilder = Request.Builder()
                .url("$base/alerts/trusted-contact")
                .post(payload.toString().toRequestBody("application/json".toMediaType()))
            if (!bearerToken.isNullOrBlank()) {
                reqBuilder.header("Authorization", "Bearer $bearerToken")
            }

            try {
                client.newCall(reqBuilder.build()).execute().use { resp ->
                    val raw = resp.body?.string().orEmpty()
                    val json = runCatching { JSONObject(raw) }.getOrNull()
                    val statusStr = json?.optString("status", "")?.uppercase().orEmpty()
                    val mappedStatus = runCatching { DeliveryStatus.valueOf(statusStr) }.getOrNull() ?: when {
                        resp.code == 503 -> DeliveryStatus.NOT_CONFIGURED
                        resp.isSuccessful && json?.optBoolean("success", false) == true -> DeliveryStatus.PROVIDER_ACCEPTED
                        resp.code in 400..499 -> DeliveryStatus.FAILED
                        resp.code >= 500 -> DeliveryStatus.UNKNOWN
                        else -> DeliveryStatus.UNKNOWN
                    }
                    SmsDispatchResult(
                        status = mappedStatus,
                        idempotencyKey = request.idempotencyKey,
                        provider = json?.optString("provider", "").orEmpty(),
                        providerMessageId = json?.optString("providerMessageId", "")?.takeIf { it.isNotBlank() },
                        httpCode = resp.code,
                        reason = json?.optString("message")?.ifBlank { json.optString("reason") }?.ifBlank { json.optString("error") }
                            ?: "HTTP ${resp.code}",
                        deduplicated = json?.optBoolean("deduplicated", false) ?: false,
                        isSimulated = (json?.optBoolean("isSimulatedDelivery", false) == true) ||
                            json?.optString("provider", "")?.contains("sandbox", ignoreCase = true) == true
                    )
                }
            } catch (e: Exception) {
                SmsDispatchResult(
                    status = DeliveryStatus.UNKNOWN,
                    idempotencyKey = request.idempotencyKey,
                    reason = e.message ?: "NETWORK_ERROR"
                )
            }
        }
}

object TrustedContactAlertSender {
    private const val LEDGER_PREFS = "guardian_trusted_alert_ledger"
    private const val KEY_TIMESTAMPS = "alert_timestamps_json"
    private const val KEY_RECORDS = "alert_records_json"
    private const val COOLDOWN_MS = 300_000L
    private const val MAX_PER_HOUR = 3
    private val EMERGENCY_NUMBERS = setOf("100", "101", "102", "108", "112", "181", "1098", "1930", "911", "999")
    private val E164_PHONE = Regex("""^\+[1-9]\d{7,14}$""")
    private val mutex = Mutex()
    private val inFlightDispatches = ConcurrentHashMap<String, CompletableDeferred<SmsDispatchResult>>()

    fun normalizePhoneOrNull(raw: String): String? {
        val cleaned = raw.replace(Regex("""[\s()-]"""), "").trim()
        if (cleaned.isEmpty()) return null
        val digits = cleaned.filter { it.isDigit() }
        if (digits in EMERGENCY_NUMBERS) return null
        if (E164_PHONE.matches(cleaned)) return cleaned
        if (Regex("""^[6-9]\d{9}$""").matches(cleaned)) return "+91$cleaned"
        return null
    }

    fun redactText(input: String): String {
        return input
            .replace(Regex("""\b\d{4,8}\b"""), "[CODE_REDACTED]")
            .replace(Regex("""(?:\+?91[- ]?)?[6-9]\d{9}"""), "[PHONE_REDACTED]")
            .replace(Regex("""\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\b"""), "[ID_REDACTED]")
            .replace(Regex("""\s+"""), " ")
            .trim()
            .take(160)
    }

    fun buildIncidentIdempotencyKey(incidentId: String, normalizedPhone: String, action: String = "SEND_TRUSTED_SMS"): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("${incidentId.trim()}|${normalizedPhone.trim()}|$action".toByteArray(Charsets.UTF_8))
        val hex = digest.joinToString("") { "%02x".format(it) }.take(24)
        return "sg-alert-$hex"
    }

    suspend fun sendAlertDetailed(
        context: Context,
        callerNumber: String,
        riskScore: Int,
        topSignals: List<String>,
        backendUrl: String,
        incidentId: String = "inc-${callerNumber.hashCode().toUInt()}-${riskScore}",
        threatCategory: String = "Suspicious Call",
        transportOverride: TrustedContactSmsTransport? = null,
        clockMs: () -> Long = { System.currentTimeMillis() },
        maxRetries: Int = 1,
        retryDelayMs: Long = 200L,
        bearerToken: String? = null
    ): SmsDispatchResult = withContext(Dispatchers.IO) {
        val sanitizedSignals = topSignals.map { redactText(it) }.filter { it.isNotBlank() }.take(5)
        if (sanitizedSignals.isEmpty()) {
            return@withContext SmsDispatchResult(
                status = DeliveryStatus.FAILED,
                idempotencyKey = "",
                reason = "INVALID_DETECTED_SIGNALS"
            )
        }

        val contact = TrustedContactManager.load(context)
            ?: return@withContext SmsDispatchResult(
                status = DeliveryStatus.NOT_CONFIGURED,
                idempotencyKey = "",
                reason = "NO_TRUSTED_CONTACT_CONFIGURED"
            )

        val normalizedPhone = normalizePhoneOrNull(contact.phone)
            ?: return@withContext SmsDispatchResult(
                status = DeliveryStatus.FAILED,
                idempotencyKey = "",
                reason = "INVALID_OR_EMERGENCY_RECIPIENT"
            )

        val idempotencyKey = buildIncidentIdempotencyKey(incidentId, normalizedPhone)

        if (contact.consentStatus == ConsentStatus.REVOKED) {
            return@withContext SmsDispatchResult(
                status = DeliveryStatus.FAILED,
                idempotencyKey = idempotencyKey,
                reason = "RECIPIENT_REVOKED"
            )
        }
        if (!contact.enabled || !contact.ownerOptIn) {
            return@withContext SmsDispatchResult(
                status = DeliveryStatus.FAILED,
                idempotencyKey = idempotencyKey,
                reason = "OWNER_OPT_IN_DISABLED"
            )
        }
        if (contact.consentStatus != ConsentStatus.VERIFIED) {
            return@withContext SmsDispatchResult(
                status = DeliveryStatus.FAILED,
                idempotencyKey = idempotencyKey,
                reason = "RECIPIENT_CONSENT_UNVERIFIED"
            )
        }

        val (existingOrRejected, ownedDeferred) = mutex.withLock {
            inFlightDispatches[idempotencyKey]?.let { activeDeferred ->
                return@withLock (null to activeDeferred) to false
            }

            val prefs = context.getSharedPreferences(LEDGER_PREFS, Context.MODE_PRIVATE)
            val recordsJson = runCatching { JSONObject(prefs.getString(KEY_RECORDS, "{}") ?: "{}") }.getOrElse { JSONObject() }
            if (recordsJson.has(idempotencyKey)) {
                val existing = recordsJson.getJSONObject(idempotencyKey)
                val st = runCatching { DeliveryStatus.valueOf(existing.optString("status", "UNKNOWN")) }.getOrDefault(DeliveryStatus.UNKNOWN)
                if (st == DeliveryStatus.PROVIDER_ACCEPTED || st == DeliveryStatus.SENT || st == DeliveryStatus.DELIVERED) {
                    val cached = SmsDispatchResult(
                        status = st,
                        idempotencyKey = idempotencyKey,
                        provider = existing.optString("provider", ""),
                        providerMessageId = existing.optString("providerMessageId", "").takeIf { it.isNotBlank() },
                        reason = existing.optString("reason", "DEDUPLICATED"),
                        deduplicated = true
                    )
                    return@withLock (cached to null) to false
                }
            }

            val now = clockMs()
            val tsArr = runCatching { JSONArray(prefs.getString(KEY_TIMESTAMPS, "[]") ?: "[]") }.getOrElse { JSONArray() }
            val recent = mutableListOf<Long>()
            for (i in 0 until tsArr.length()) {
                val ts = tsArr.optLong(i, 0L)
                if (ts > 0L && (now - ts) <= 3_600_000L) {
                    recent.add(ts)
                }
            }
            if (recent.any { (now - it) < COOLDOWN_MS }) {
                val rejected = SmsDispatchResult(
                    status = DeliveryStatus.FAILED,
                    idempotencyKey = idempotencyKey,
                    reason = "COOLDOWN_ACTIVE"
                )
                return@withLock (rejected to null) to false
            }
            if (recent.size >= MAX_PER_HOUR) {
                val rejected = SmsDispatchResult(
                    status = DeliveryStatus.FAILED,
                    idempotencyKey = idempotencyKey,
                    reason = "HOURLY_RATE_LIMIT_EXCEEDED"
                )
                return@withLock (rejected to null) to false
            }

            recent.add(now)
            val updatedArr = JSONArray()
            recent.forEach { updatedArr.put(it) }
            recordsJson.put(
                idempotencyKey,
                JSONObject().apply {
                    put("status", DeliveryStatus.QUEUED.name)
                    put("updatedAt", now)
                }
            )
            prefs.edit()
                .putString(KEY_TIMESTAMPS, updatedArr.toString())
                .putString(KEY_RECORDS, recordsJson.toString())
                .commit()
            val deferred = CompletableDeferred<SmsDispatchResult>()
            inFlightDispatches[idempotencyKey] = deferred
            (null to deferred) to true
        }

        val (immediateResult, deferred) = existingOrRejected
        if (immediateResult != null) return@withContext immediateResult
        if (!ownedDeferred && deferred != null) {
            return@withContext deferred.await().copy(deduplicated = true)
        }

        val transport = transportOverride ?: HttpTrustedContactSmsTransport(backendUrl)
        val req = SmsDispatchRequest(
            idempotencyKey = idempotencyKey,
            incidentId = incidentId,
            recipientPhone = normalizedPhone,
            contactName = contact.name.ifBlank { "Trusted Contact" },
            threatCategory = redactText(threatCategory),
            detectedSignals = sanitizedSignals,
            riskScore = riskScore
        )

        var lastResult = SmsDispatchResult(status = DeliveryStatus.UNKNOWN, idempotencyKey = idempotencyKey)
        try {
            for (attempt in 0..maxRetries) {
                // Re-check recipient revocation right before each network dispatch
                val latestContact = TrustedContactManager.load(context)
                if (latestContact == null || !latestContact.enabled || !latestContact.ownerOptIn || latestContact.consentStatus != ConsentStatus.VERIFIED) {
                    lastResult = SmsDispatchResult(
                        status = DeliveryStatus.FAILED,
                        idempotencyKey = idempotencyKey,
                        reason = "RECIPIENT_REVOKED_DURING_DISPATCH"
                    )
                    break
                }
                lastResult = transport.dispatch(req, bearerToken)
                // If backend store had not synced this verified contact yet, sync consent once and retry dispatch
                if (transportOverride == null &&
                    lastResult.httpCode == 403 &&
                    lastResult.reason.contains("CONSENT", ignoreCase = true) &&
                    syncConsentToBackend(latestContact, backendUrl, bearerToken)
                ) {
                    lastResult = transport.dispatch(req, bearerToken)
                }
                if (lastResult.acceptedByTransport ||
                    lastResult.status == DeliveryStatus.FAILED ||
                    lastResult.status == DeliveryStatus.NOT_CONFIGURED
                ) {
                    break
                }
                if (attempt < maxRetries && retryDelayMs > 0L) {
                    delay(retryDelayMs)
                }
            }

            mutex.withLock {
                val prefs = context.getSharedPreferences(LEDGER_PREFS, Context.MODE_PRIVATE)
                val recordsJson = runCatching { JSONObject(prefs.getString(KEY_RECORDS, "{}") ?: "{}") }.getOrElse { JSONObject() }
                recordsJson.put(
                    idempotencyKey,
                    JSONObject().apply {
                        put("status", lastResult.status.name)
                        put("provider", lastResult.provider)
                        put("providerMessageId", lastResult.providerMessageId ?: "")
                        put("reason", lastResult.reason)
                        put("updatedAt", clockMs())
                    }
                )
                prefs.edit().putString(KEY_RECORDS, recordsJson.toString()).commit()
            }
            deferred?.complete(lastResult)
        } catch (t: Throwable) {
            deferred?.complete(
                SmsDispatchResult(
                    status = DeliveryStatus.FAILED,
                    idempotencyKey = idempotencyKey,
                    reason = t.message ?: "DISPATCH_EXCEPTION"
                )
            )
            throw t
        } finally {
            inFlightDispatches.remove(idempotencyKey, deferred)
        }

        lastResult
    }

    /**
     * Backward-compatible boolean wrapper: returns true ONLY when a real provider
     * accepted, sent, or delivered the alert (never on stub/NOT_CONFIGURED).
     */
    suspend fun sendAlert(
        context: Context,
        callerNumber: String,
        riskScore: Int,
        topSignals: List<String>,
        backendUrl: String,
        bearerToken: String? = null
    ): Boolean {
        val result = sendAlertDetailed(
            context = context,
            callerNumber = callerNumber,
            riskScore = riskScore,
            topSignals = topSignals,
            backendUrl = backendUrl,
            bearerToken = bearerToken
        )
        return result.acceptedByTransport
    }

    suspend fun syncConsentToBackend(
        contact: TrustedContactManager.TrustedContact,
        backendUrl: String,
        bearerToken: String?
    ): Boolean = withContext(Dispatchers.IO) {
        val base = backendUrl.trim().trimEnd('/')
        if (base.isEmpty() || bearerToken.isNullOrBlank()) return@withContext false
        val payload = JSONObject().apply {
            put("phone", contact.phone)
            put("displayName", contact.name.ifBlank { "Trusted Contact" })
            put("ownerOptIn", contact.ownerOptIn)
            put("consentStatus", contact.consentStatus.name)
        }
        val req = Request.Builder()
            .url("$base/alerts/trusted-contact/consent")
            .header("Authorization", "Bearer $bearerToken")
            .post(payload.toString().toRequestBody("application/json".toMediaType()))
            .build()
        runCatching {
            val client = OkHttpClient.Builder()
                .connectTimeout(5, TimeUnit.SECONDS)
                .readTimeout(8, TimeUnit.SECONDS)
                .build()
            client.newCall(req).execute().use { it.isSuccessful }
        }.getOrDefault(false)
    }

    suspend fun fetchDeliveryStatus(
        backendUrl: String,
        idempotencyKey: String,
        bearerToken: String?
    ): SmsDispatchResult? = withContext(Dispatchers.IO) {
        val base = backendUrl.trim().trimEnd('/')
        if (base.isEmpty() || idempotencyKey.isBlank() || bearerToken.isNullOrBlank()) return@withContext null
        val req = Request.Builder()
            .url("$base/alerts/trusted-contact/$idempotencyKey/status")
            .header("Authorization", "Bearer $bearerToken")
            .get()
            .build()
        runCatching {
            val client = OkHttpClient.Builder()
                .connectTimeout(5, TimeUnit.SECONDS)
                .readTimeout(8, TimeUnit.SECONDS)
                .build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use null
                val json = JSONObject(resp.body?.string().orEmpty())
                val statusStr = json.optString("status", "").uppercase()
                val mapped = runCatching { DeliveryStatus.valueOf(statusStr) }.getOrDefault(DeliveryStatus.UNKNOWN)
                val prov = json.optString("provider", "")
                SmsDispatchResult(
                    status = mapped,
                    idempotencyKey = idempotencyKey,
                    provider = prov,
                    providerMessageId = json.optString("providerMessageId", "").takeIf { it.isNotBlank() },
                    httpCode = resp.code,
                    reason = json.optString("reason", mapped.name),
                    isSimulated = prov.contains("sandbox", ignoreCase = true)
                )
            }
        }.getOrNull()
    }

    /**
     * Prepare a user-authorized native SMS composer alert without requiring Twilio/MSG91
     * or restricted SEND_SMS permissions. Never includes conversation transcripts, OTPs,
     * passwords, or financial details. Records ALERT_PREPARED in TrustLedger.
     */
    fun prepareNativeSmsAlert(
        context: Context,
        incidentId: String,
        riskBand: String = "HIGH",
        threatCategory: String = "Suspicious Activity"
    ): PreparedNativeSmsAlert {
        val cleanIncId = TrustLedgerCanonicalizer.sanitizeFreeField(incidentId.ifBlank { "inc-manual" }, 64)
        val cleanRisk = TrustLedgerCanonicalizer.normalizeRiskBand(riskBand)
        val cleanCat = redactText(threatCategory.ifBlank { "Suspicious Activity" }).take(48)
            .ifBlank { "Suspicious Activity" }

        val contact = TrustedContactManager.load(context)
            ?: return PreparedNativeSmsAlert(
                success = false,
                incidentRef = cleanIncId,
                riskBand = cleanRisk,
                threatCategory = cleanCat,
                reason = "NO_TRUSTED_CONTACT_CONFIGURED"
            )

        if (!contact.enabled || !contact.ownerOptIn) {
            return PreparedNativeSmsAlert(
                success = false,
                incidentRef = cleanIncId,
                riskBand = cleanRisk,
                threatCategory = cleanCat,
                reason = "OWNER_OPT_IN_REQUIRED"
            )
        }

        if (contact.consentStatus == ConsentStatus.REVOKED) {
            return PreparedNativeSmsAlert(
                success = false,
                incidentRef = cleanIncId,
                riskBand = cleanRisk,
                threatCategory = cleanCat,
                reason = "RECIPIENT_REVOKED"
            )
        }

        val normalizedPhone = normalizePhoneOrNull(contact.phone)
            ?: return PreparedNativeSmsAlert(
                success = false,
                incidentRef = cleanIncId,
                riskBand = cleanRisk,
                threatCategory = cleanCat,
                reason = "INVALID_OR_EMERGENCY_RECIPIENT"
            )

        val body = redactText(
            "SuSagi Security Alert [Ref: $cleanIncId | Risk: $cleanRisk]: " +
                "Potential $cleanCat threat detected. Please check in immediately. " +
                "No transcript or financial details included."
        )

        TrustLedgerRecorder.recordAsync(
            context = context.applicationContext,
            incidentId = cleanIncId,
            sessionId = cleanIncId,
            eventType = TrustLedgerEventType.NOTIFICATION_DISPATCHED,
            actor = "TrustedContactSmsFallback",
            riskBand = cleanRisk,
            summary = "deliveryState=${NativeSmsDeliveryState.ALERT_PREPARED.name} channel=NATIVE_SMS_INTENT ref=$cleanIncId"
        )

        return PreparedNativeSmsAlert(
            success = true,
            recipientPhone = normalizedPhone,
            contactName = contact.name.ifBlank { "Trusted Contact" },
            incidentRef = cleanIncId,
            riskBand = cleanRisk,
            threatCategory = cleanCat,
            messageBody = body,
            deliveryState = NativeSmsDeliveryState.ALERT_PREPARED,
            reason = "ALERT_PREPARED"
        )
    }

    fun buildNativeSmsIntent(prepared: PreparedNativeSmsAlert): Intent {
        return Intent(Intent.ACTION_SENDTO, Uri.parse("smsto:${Uri.encode(prepared.recipientPhone)}")).apply {
            putExtra("sms_body", prepared.messageBody)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }

    /**
     * Launches Android's messaging composer via ACTION_SENDTO. Never records SENT or
     * DELIVERED on composer launch alone; emits SMS_COMPOSER_OPENED and DELIVERY_UNVERIFIED.
     */
    fun launchNativeSmsComposer(
        context: Context,
        prepared: PreparedNativeSmsAlert,
        startActivityOverride: ((Intent) -> Boolean)? = null
    ): NativeSmsLaunchResult {
        if (!prepared.success || prepared.recipientPhone.isBlank()) {
            return NativeSmsLaunchResult(
                composerOpened = false,
                deliveryState = NativeSmsDeliveryState.DELIVERY_UNVERIFIED,
                preparedAlert = prepared,
                reason = prepared.reason.ifBlank { "ALERT_NOT_PREPARED" }
            )
        }
        val intent = buildNativeSmsIntent(prepared)
        val launched = runCatching {
            if (startActivityOverride != null) {
                startActivityOverride(intent)
            } else {
                val resolved = intent.resolveActivity(context.packageManager)
                if (resolved == null) false
                else {
                    context.startActivity(intent)
                    true
                }
            }
        }.getOrDefault(false)

        if (!launched) {
            return NativeSmsLaunchResult(
                composerOpened = false,
                deliveryState = NativeSmsDeliveryState.DELIVERY_UNVERIFIED,
                preparedAlert = prepared.copy(deliveryState = NativeSmsDeliveryState.DELIVERY_UNVERIFIED),
                reason = "NO_SMS_APP_AVAILABLE"
            )
        }

        TrustLedgerRecorder.recordAsync(
            context = context.applicationContext,
            incidentId = prepared.incidentRef,
            sessionId = prepared.incidentRef,
            eventType = TrustLedgerEventType.NOTIFICATION_DISPATCHED,
            actor = "TrustedContactSmsFallback",
            riskBand = prepared.riskBand,
            summary = "deliveryState=${NativeSmsDeliveryState.SMS_COMPOSER_OPENED.name} channel=NATIVE_SMS_INTENT ref=${prepared.incidentRef}"
        )
        TrustLedgerRecorder.recordAsync(
            context = context.applicationContext,
            incidentId = prepared.incidentRef,
            sessionId = prepared.incidentRef,
            eventType = TrustLedgerEventType.NOTIFICATION_DISPATCHED,
            actor = "TrustedContactSmsFallback",
            riskBand = prepared.riskBand,
            summary = "deliveryState=${NativeSmsDeliveryState.DELIVERY_UNVERIFIED.name} reason=EXTERNAL_SMS_APP_USER_SEND ref=${prepared.incidentRef}"
        )

        return NativeSmsLaunchResult(
            composerOpened = true,
            deliveryState = NativeSmsDeliveryState.DELIVERY_UNVERIFIED,
            preparedAlert = prepared.copy(deliveryState = NativeSmsDeliveryState.DELIVERY_UNVERIFIED),
            reason = "SMS_COMPOSER_OPENED_DELIVERY_UNVERIFIED"
        )
    }

    /**
     * Records DELIVERY_CONFIRMED into TrustLedger ONLY when independent provider delivery
     * evidence (receiptId) has been received and validated.
     */
    fun recordConfirmedDeliveryEvidence(
        context: Context,
        incidentId: String,
        receiptId: String,
        provider: String,
        riskBand: String = "HIGH"
    ): Boolean {
        if (receiptId.isBlank()) return false
        val cleanInc = TrustLedgerCanonicalizer.sanitizeFreeField(incidentId.ifBlank { "inc-unknown" }, 64)
        val cleanProv = TrustLedgerCanonicalizer.sanitizeFreeField(provider.ifBlank { "sms" }, 32)
        val cleanRcpt = TrustLedgerCanonicalizer.sanitizeFreeField(receiptId, 32)
        return TrustLedgerRecorder.recordAsync(
            context = context.applicationContext,
            incidentId = cleanInc,
            sessionId = cleanInc,
            eventType = TrustLedgerEventType.NOTIFICATION_DISPATCHED,
            actor = "TrustedContactAlertSender",
            riskBand = TrustLedgerCanonicalizer.normalizeRiskBand(riskBand),
            summary = "deliveryState=${NativeSmsDeliveryState.DELIVERY_CONFIRMED.name} provider=$cleanProv receipt=$cleanRcpt",
            evidenceRefs = listOf(receiptId)
        )
    }

    fun clearLedgerForTests(context: Context) {
        context.getSharedPreferences(LEDGER_PREFS, Context.MODE_PRIVATE).edit().clear().commit()
    }
}
