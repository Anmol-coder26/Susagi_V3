package com.guardian.app.auth

import android.app.Activity
import com.guardian.app.BuildConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FirebaseAvailabilityTest {

    @Test
    fun `checkState distinguishes NOT_CONFIGURED, INITIALIZATION_FAILED, AVAILABLE, and RUNTIME_ERROR`() {
        val activity = Activity()

        assertEquals(
            ServiceAvailabilityState.NOT_CONFIGURED,
            FirebaseAvailability.checkState(
                context = activity,
                buildConfigured = false,
                hasInitializedApp = { true }
            )
        )
        assertEquals(
            ServiceAvailabilityState.INITIALIZATION_FAILED,
            FirebaseAvailability.checkState(
                context = activity,
                buildConfigured = true,
                hasInitializedApp = { false }
            )
        )
        assertEquals(
            ServiceAvailabilityState.AVAILABLE,
            FirebaseAvailability.checkState(
                context = activity,
                buildConfigured = true,
                hasInitializedApp = { true }
            )
        )
        assertEquals(
            ServiceAvailabilityState.RUNTIME_ERROR,
            FirebaseAvailability.checkState(
                context = activity,
                buildConfigured = true,
                hasInitializedApp = { throw IllegalStateException("Simulated SDK failure") }
            )
        )
    }

    @Test
    fun `statusMessage maps each availability state to a distinct non-empty message`() {
        val messages = ServiceAvailabilityState.values().map { FirebaseAvailability.statusMessage(it) }
        assertEquals(5, messages.toSet().size)
        assertEquals(FirebaseAvailability.NOT_CONFIGURED_MESSAGE, FirebaseAvailability.statusMessage(ServiceAvailabilityState.NOT_CONFIGURED))
        assertEquals(FirebaseAvailability.INITIALIZING_MESSAGE, FirebaseAvailability.statusMessage(ServiceAvailabilityState.INITIALIZING))
        assertEquals(FirebaseAvailability.INITIALIZATION_FAILED_MESSAGE, FirebaseAvailability.statusMessage(ServiceAvailabilityState.INITIALIZATION_FAILED))
        assertEquals(FirebaseAvailability.RUNTIME_ERROR_MESSAGE, FirebaseAvailability.statusMessage(ServiceAvailabilityState.RUNTIME_ERROR))
    }

    @Test
    fun `isConfigured and isInitialized return true only when AVAILABLE`() {
        val activity = Activity()

        assertFalse(FirebaseAvailability.isConfigured(activity, buildConfigured = false, hasInitializedApp = { true }))
        assertFalse(FirebaseAvailability.isConfigured(activity, buildConfigured = true, hasInitializedApp = { false }))
        assertTrue(FirebaseAvailability.isConfigured(activity, buildConfigured = true, hasInitializedApp = { true }))

        assertFalse(FirebaseAvailability.isInitialized(buildConfigured = false, checkDefaultApp = { true }))
        assertFalse(FirebaseAvailability.isInitialized(buildConfigured = true, checkDefaultApp = { false }))
        assertTrue(FirebaseAvailability.isInitialized(buildConfigured = true, checkDefaultApp = { true }))
    }

    @Test
    fun `unconfigured build safely returns null Firebase singletons and reports NOT_CONFIGURED`() {
        if (!BuildConfig.FIREBASE_CONFIGURED) {
            assertEquals(ServiceAvailabilityState.NOT_CONFIGURED, FirebaseAvailability.checkState())
            assertNull(FirebaseAvailability.getAuthOrNull())
            assertNull(FirebaseAvailability.getMessagingOrNull())

            var errorMsg: String? = null
            AuthManager.verifyOtp(
                verificationId = "dummy",
                code = "123456",
                onSuccess = {},
                onError = { errorMsg = it }
            )
            assertEquals(FirebaseAvailability.NOT_CONFIGURED_MESSAGE, errorMsg)
        }
    }

    @Test
    fun `buildConfig defaults remain non-null when credentials are omitted`() {
        assertEquals("gemini-1.5-flash", BuildConfig.GEMINI_MODEL.ifBlank { "gemini-1.5-flash" })
        assertTrue(BuildConfig.BACKEND_URL.isNotBlank())
        assertTrue(BuildConfig.BHASHINI_TRANSPORT.isNotBlank())
    }
}
