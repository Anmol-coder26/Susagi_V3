package com.guardian.app.protect.advanced

import android.content.Intent
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.ConcurrentHashMap

class TrustedContactProtectiveCallerTest {

    private class InMemoryKeyValueStore : KeyValueStore {
        private val map = ConcurrentHashMap<String, String>()
        override fun getString(key: String): String? = map[key]
        override fun putString(key: String, value: String) {
            map[key] = value
        }
    }

    private class RecordingTransport(
        private val responder: (JSONObject) -> TransportCallResponse = {
            TransportCallResponse(
                status = CallEscalationStatus.PROVIDER_ACCEPTED,
                provider = "twilio-voice",
                providerCallSid = "CA_TEST_1",
            )
        },
    ) : ProtectiveCallTransport {
        val payloads = mutableListOf<JSONObject>()
        override suspend fun placeCall(
            payload: JSONObject,
            backendUrl: String,
            authToken: String?,
        ): TransportCallResponse {
            synchronized(payloads) {
                payloads.add(payload)
            }
            return responder(payload)
        }
    }

    @Test
    fun `blocks opt-in disabled, unverified consent, emergency dial, and expired authorization`() = runBlocking {
        val store = InMemoryKeyValueStore()
        val transport = RecordingTransport()
        val coordinator = ProtectiveCallCoordinator(store = store, transport = transport)

        val noOptIn = coordinator.initiateProtectiveCall(
            ProtectiveCallRequest(
                incidentId = "inc-1",
                idempotencyKey = "k-opt",
                protectedUserLabel = "Asha",
                riskBand = "HIGH",
                riskScore = 90,
                threatSummary = "Digital arrest extortion",
                expiresAtMs = 50_000L,
                overrideRecipientPhone = "9876543210",
            ),
            nowMsProvider = { 1_000L },
        )
        assertEquals(CallEscalationStatus.BLOCKED_POLICY, noOptIn.status)
        assertTrue(noOptIn.requiresUserDialer)

        coordinator.setProtectiveCallingOptIn(true)
        val noConsent = coordinator.initiateProtectiveCall(
            ProtectiveCallRequest(
                incidentId = "inc-2",
                idempotencyKey = "k-consent",
                protectedUserLabel = "Asha",
                riskBand = "CRITICAL",
                riskScore = 95,
                threatSummary = "Coercion",
                expiresAtMs = 50_000L,
                overrideRecipientPhone = "9876543210",
            ),
            nowMsProvider = { 1_000L },
        )
        assertEquals(CallEscalationStatus.BLOCKED_POLICY, noConsent.status)

        val emergency = coordinator.initiateProtectiveCall(
            ProtectiveCallRequest(
                incidentId = "inc-3",
                idempotencyKey = "k-emg",
                protectedUserLabel = "Asha",
                riskBand = "CRITICAL",
                riskScore = 99,
                threatSummary = "Emergency",
                expiresAtMs = 50_000L,
                overrideRecipientPhone = "1930",
            ),
            nowMsProvider = { 1_000L },
        )
        assertEquals(CallEscalationStatus.USER_DIALER_REQUIRED, emergency.status)
        assertEquals("tel:1930", emergency.dialerUri)

        coordinator.setRecipientConsent("9876543210", RecipientConsentState.VERIFIED, "sms-yes")
        val expired = coordinator.initiateProtectiveCall(
            ProtectiveCallRequest(
                incidentId = "inc-4",
                idempotencyKey = "k-exp",
                protectedUserLabel = "Asha",
                riskBand = "HIGH",
                riskScore = 88,
                threatSummary = "Coercion",
                expiresAtMs = 5_000L,
                overrideRecipientPhone = "9876543210",
            ),
            nowMsProvider = { 6_000L },
        )
        assertEquals(CallEscalationStatus.BLOCKED_POLICY, expired.status)
        assertEquals(0, transport.payloads.size)
    }

    @Test
    fun `enforces concurrent idempotency, cooldown, daily cap, persistence, revocation, and redaction`() = runBlocking {
        val store = InMemoryKeyValueStore()
        val transport = RecordingTransport()
        val coordinator = ProtectiveCallCoordinator(
            store = store,
            transport = transport,
            cooldownMs = 1_000L,
            maxCallsPerDay = 2,
        )
        coordinator.setProtectiveCallingOptIn(true)
        coordinator.setRecipientConsent("+919876543210", RecipientConsentState.VERIFIED, "confirmed")

        val req = ProtectiveCallRequest(
            incidentId = "inc-concurrent",
            idempotencyKey = "k-concurrent",
            protectedUserLabel = "Asha",
            riskBand = "CRITICAL",
            riskScore = 92,
            threatSummary = "Caller demanded OTP 918273 and UPI rohit@okaxis call 9988776655",
            expiresAtMs = 100_000L,
            overrideRecipientPhone = "9876543210",
        )

        val concurrentResults = listOf(
            async { coordinator.initiateProtectiveCall(req, nowMsProvider = { 10_000L }) },
            async { coordinator.initiateProtectiveCall(req, nowMsProvider = { 10_000L }) },
        ).awaitAll()
        assertEquals(1, transport.payloads.size)
        assertTrue(concurrentResults.all { it.status == CallEscalationStatus.PROVIDER_ACCEPTED })
        val sentSummary = transport.payloads.first().getString("threatSummary")
        assertFalse(sentSummary.contains("918273"))
        assertFalse(sentSummary.contains("rohit@okaxis"))
        assertFalse(sentSummary.contains("9988776655"))

        // Cooldown rejection
        val cooldown = coordinator.initiateProtectiveCall(
            req.copy(idempotencyKey = "k-cool", incidentId = "inc-cool"),
            nowMsProvider = { 10_500L },
        )
        assertEquals(CallEscalationStatus.BLOCKED_POLICY, cooldown.status)

        // Second call allowed after cooldown
        val secondOk = coordinator.initiateProtectiveCall(
            req.copy(idempotencyKey = "k-second", incidentId = "inc-second"),
            nowMsProvider = { 12_000L },
        )
        assertEquals(CallEscalationStatus.PROVIDER_ACCEPTED, secondOk.status)

        // New coordinator sharing same store proves persisted daily cap of 2
        val restartedCoordinator = ProtectiveCallCoordinator(
            store = store,
            transport = transport,
            cooldownMs = 1_000L,
            maxCallsPerDay = 2,
        )
        val capBlocked = restartedCoordinator.initiateProtectiveCall(
            req.copy(idempotencyKey = "k-cap", incidentId = "inc-cap"),
            nowMsProvider = { 20_000L },
        )
        assertEquals(CallEscalationStatus.BLOCKED_POLICY, capBlocked.status)

        // Revocation before dispatch blocks placement
        val freshStore = InMemoryKeyValueStore()
        val revTransport = RecordingTransport()
        val revCoordinator = ProtectiveCallCoordinator(store = freshStore, transport = revTransport, cooldownMs = 0L, maxCallsPerDay = 5)
        revCoordinator.setProtectiveCallingOptIn(true)
        revCoordinator.setRecipientConsent("+919111222333", RecipientConsentState.VERIFIED)
        val revResult = revCoordinator.initiateProtectiveCall(
            req.copy(idempotencyKey = "k-rev", overrideRecipientPhone = "+919111222333"),
            nowMsProvider = { 30_000L },
            beforeTransportHook = { revCoordinator.revokeRecipientConsent("+919111222333") },
        )
        assertEquals(CallEscalationStatus.BLOCKED_POLICY, revResult.status)
        assertEquals(0, revTransport.payloads.size)

        // Pre-placement cancellation blocks placement
        revCoordinator.cancelCall("k-cancel")
        val cancelResult = revCoordinator.initiateProtectiveCall(
            req.copy(idempotencyKey = "k-cancel", overrideRecipientPhone = "+919111222333"),
            nowMsProvider = { 31_000L },
        )
        assertEquals(CallEscalationStatus.CANCELLED, cancelResult.status)
    }

    @Test
    fun `unconfigured transport reports NOT_CONFIGURED and uses ACTION_DIAL spec only`() = runBlocking {
        val store = InMemoryKeyValueStore()
        val httpTransport = OkHttpProtectiveCallTransport()
        val coordinator = ProtectiveCallCoordinator(store = store, transport = httpTransport)
        coordinator.setProtectiveCallingOptIn(true)
        coordinator.setRecipientConsent("9876543210", RecipientConsentState.VERIFIED)

        val res = coordinator.initiateProtectiveCall(
            ProtectiveCallRequest(
                incidentId = "inc-unconf",
                idempotencyKey = "k-unconf",
                protectedUserLabel = "Asha",
                riskBand = "HIGH",
                riskScore = 88,
                threatSummary = "Bank impersonation",
                expiresAtMs = 50_000L,
                overrideRecipientPhone = "9876543210",
                backendUrl = "",
            ),
            nowMsProvider = { 10_000L },
        )
        assertEquals(CallEscalationStatus.NOT_CONFIGURED, res.status)
        assertTrue(res.requiresUserDialer)
        assertEquals("tel:+919876543210", res.dialerUri)

        val spec = ProtectiveCallCoordinator.buildUserDialerSpec("9876543210")
        assertEquals(Intent.ACTION_DIAL, spec.action)
        assertEquals("tel:+919876543210", spec.uriString)
        val intent = ProtectiveCallCoordinator.buildUserConfirmedDialerIntent("9876543210")
        assertNotNull(intent)
    }
}
