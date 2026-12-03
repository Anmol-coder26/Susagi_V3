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
    fun `isConfigured requires both build config flag and initialized FirebaseApp`() {
        val activity = Activity()

        assertFalse(
            FirebaseAvailability.isConfigured(
                context = activity,
                buildConfigured = false,
                hasInitializedApp = { true }
            )
        )
        assertFalse(
            FirebaseAvailability.isConfigured(
                context = activity,
                buildConfigured = true,
                hasInitializedApp = { false }
            )
        )
        assertTrue(
            FirebaseAvailability.isConfigured(
                context = activity,
                buildConfigured = true,
                hasInitializedApp = { true }
            )
        )
    }

    @Test
    fun `isInitialized requires both build config flag and default FirebaseApp`() {
        assertFalse(
            FirebaseAvailability.isInitialized(
                buildConfigured = false,
                checkDefaultApp = { true }
            )
        )
        assertFalse(
            FirebaseAvailability.isInitialized(
                buildConfigured = true,
                checkDefaultApp = { false }
            )
        )
        assertTrue(
            FirebaseAvailability.isInitialized(
                buildConfigured = true,
                checkDefaultApp = { true }
            )
        )
    }

    @Test
    fun `unconfigured build safely returns null Firebase singletons and reports clear error`() {
        if (!BuildConfig.FIREBASE_CONFIGURED) {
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
