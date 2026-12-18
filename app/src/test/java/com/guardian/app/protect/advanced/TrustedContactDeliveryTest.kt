package com.guardian.app.protect.advanced

import android.content.Context
import android.content.SharedPreferences
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TrustedContactDeliveryTest {

    private class InMemorySharedPreferences : SharedPreferences {
        private val data = linkedMapOf<String, Any?>()
        override fun getAll(): MutableMap<String, *> = HashMap(data)
        override fun getString(key: String?, defValue: String?): String? = (data[key] as? String) ?: defValue
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? = defValues
        override fun getInt(key: String?, defValue: Int): Int = (data[key] as? Int) ?: defValue
        override fun getLong(key: String?, defValue: Long): Long = (data[key] as? Long) ?: defValue
        override fun getFloat(key: String?, defValue: Float): Float = (data[key] as? Float) ?: defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = (data[key] as? Boolean) ?: defValue
        override fun contains(key: String?): Boolean = data.containsKey(key)
        override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
        override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
        override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
            private val pending = linkedMapOf<String, Any?>()
            private var clearAll = false
            override fun putString(k: String?, v: String?) = apply { if (k != null) pending[k] = v }
            override fun putStringSet(k: String?, v: MutableSet<String>?) = apply { if (k != null) pending[k] = v }
            override fun putInt(k: String?, v: Int) = apply { if (k != null) pending[k] = v }
            override fun putLong(k: String?, v: Long) = apply { if (k != null) pending[k] = v }
            override fun putFloat(k: String?, v: Float) = apply { if (k != null) pending[k] = v }
            override fun putBoolean(k: String?, v: Boolean) = apply { if (k != null) pending[k] = v }
            override fun remove(k: String?) = apply { if (k != null) pending[k] = null }
            override fun clear() = apply { clearAll = true }
            override fun commit(): Boolean {
                if (clearAll) data.clear()
                for ((k, v) in pending) {
                    if (v == null) data.remove(k) else data[k] = v
                }
                return true
            }
            override fun apply() { commit() }
        }
    }

    private class FakeContext : android.content.ContextWrapper(null) {
        private val prefs = mutableMapOf<String, InMemorySharedPreferences>()
        override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences {
            return prefs.getOrPut(name ?: "default") { InMemorySharedPreferences() }
        }
        override fun getApplicationContext(): Context = this
    }

    @Test
    fun testAlertSender_enforcesConsent_redaction_idempotency_retry_and_honestAcceptance() = runBlocking {
        val ctx = FakeContext()
        TrustedContactAlertSender.clearLedgerForTests(ctx)
        TrustedContactManager.save(
            ctx,
            TrustedContactManager.TrustedContact(
                name = "Sister",
                phone = "+919876543210",
                enabled = true,
                ownerOptIn = true,
                consentStatus = ConsentStatus.UNVERIFIED
            )
        )

        val captured = mutableListOf<SmsDispatchRequest>()
        val flakyTransport = object : TrustedContactSmsTransport {
            override suspend fun dispatch(request: SmsDispatchRequest, bearerToken: String?): SmsDispatchResult {
                captured.add(request)
                return if (captured.size == 1) {
                    SmsDispatchResult(DeliveryStatus.UNKNOWN, request.idempotencyKey, reason = "timeout")
                } else {
                    SmsDispatchResult(
                        status = DeliveryStatus.PROVIDER_ACCEPTED,
                        idempotencyKey = request.idempotencyKey,
                        provider = "msg91-dlt",
                        providerMessageId = "req-901",
                        httpCode = 202
                    )
                }
            }
        }

        // Unverified consent rejected
        val unverified = TrustedContactAlertSender.sendAlertDetailed(
            context = ctx,
            callerNumber = "+911122334455",
            riskScore = 90,
            topSignals = listOf("OTP 554433 coerced"),
            backendUrl = "https://example.invalid",
            incidentId = "inc-1",
            transportOverride = flakyTransport
        )
        assertEquals(DeliveryStatus.FAILED, unverified.status)
        assertEquals("RECIPIENT_CONSENT_UNVERIFIED", unverified.reason)
        assertTrue(captured.isEmpty())

        // Verify consent and send concurrently; retry preserves same idempotencyKey and deduplicates
        TrustedContactManager.markConsentVerified(ctx)
        val results = (1..3).map {
            async {
                TrustedContactAlertSender.sendAlertDetailed(
                    context = ctx,
                    callerNumber = "+911122334455",
                    riskScore = 90,
                    topSignals = listOf("Shared OTP 554433"),
                    backendUrl = "https://example.invalid",
                    incidentId = "inc-1",
                    transportOverride = flakyTransport,
                    clockMs = { 1_000_000L },
                    retryDelayMs = 1L
                )
            }
        }.awaitAll()

        assertEquals(2, captured.size)
        assertEquals(captured[0].idempotencyKey, captured[1].idempotencyKey)
        assertFalse(captured[0].detectedSignals.joinToString().contains("554433"))
        assertTrue(results.all { it.status == DeliveryStatus.PROVIDER_ACCEPTED })
        assertTrue(results.any { it.deduplicated })

        // Revocation mid-flight blocks new incident immediately
        TrustedContactManager.revokeConsent(ctx)
        val afterRevoke = TrustedContactAlertSender.sendAlertDetailed(
            context = ctx,
            callerNumber = "+911122334455",
            riskScore = 95,
            topSignals = listOf("Digital arrest"),
            backendUrl = "https://example.invalid",
            incidentId = "inc-2",
            transportOverride = flakyTransport,
            clockMs = { 2_000_000L }
        )
        assertEquals(DeliveryStatus.FAILED, afterRevoke.status)
        assertEquals("RECIPIENT_REVOKED", afterRevoke.reason)
    }

    @Test
    fun testNormalizePhone_rejectsEmergencyNumbersAndInvalidFormats() {
        assertEquals(null, TrustedContactAlertSender.normalizePhoneOrNull("1930"))
        assertEquals(null, TrustedContactAlertSender.normalizePhoneOrNull("112"))
        assertEquals(null, TrustedContactAlertSender.normalizePhoneOrNull("not-a-phone"))
        assertEquals("+919876543210", TrustedContactAlertSender.normalizePhoneOrNull("98765 43210"))
    }

    @Test
    fun testNativeSmsFallback_preparesRedactedAlertWithoutMarkingDelivered() {
        val ctx = FakeContext()
        // Without configured contact -> blocked cleanly
        val unconfigured = TrustedContactAlertSender.prepareNativeSmsAlert(
            context = ctx,
            incidentId = "inc-sms-1",
            riskBand = "HIGH",
            threatCategory = "KYC Scam OTP 493821 https://bad.link"
        )
        assertFalse(unconfigured.success)
        assertEquals("NO_TRUSTED_CONTACT_CONFIGURED", unconfigured.reason)

        // With opted-in verified contact -> prepares concise redacted alert in ALERT_PREPARED state
        TrustedContactManager.save(
            ctx,
            TrustedContactManager.TrustedContact(
                name = "Sister",
                phone = "9876543210",
                enabled = true,
                ownerOptIn = true,
                consentStatus = ConsentStatus.VERIFIED
            )
        )
        val prepared = TrustedContactAlertSender.prepareNativeSmsAlert(
            context = ctx,
            incidentId = "inc-sms-1",
            riskBand = "HIGH",
            threatCategory = "KYC Scam OTP 493821"
        )
        assertTrue(prepared.success)
        assertEquals("+919876543210", prepared.recipientPhone)
        assertEquals("inc-sms-1", prepared.incidentRef)
        assertEquals(NativeSmsDeliveryState.ALERT_PREPARED, prepared.deliveryState)
        assertTrue(prepared.messageBody.contains("inc-sms-1"))
        assertFalse(prepared.messageBody.contains("493821"))
    }
}
