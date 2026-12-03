package com.guardian.app.auth

import android.content.Context
import com.google.firebase.FirebaseApp
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.messaging.FirebaseMessaging
import com.guardian.app.BuildConfig

enum class ServiceAvailabilityState {
    NOT_CONFIGURED,
    INITIALIZING,
    AVAILABLE,
    INITIALIZATION_FAILED,
    RUNTIME_ERROR
}

/**
 * Guards optional Firebase access when the app is built without variant google-services.json
 * and distinguishes NOT_CONFIGURED, INITIALIZING, AVAILABLE, INITIALIZATION_FAILED, and RUNTIME_ERROR.
 */
object FirebaseAvailability {
    const val NOT_CONFIGURED_MESSAGE =
        "Firebase is not configured in this build (missing google-services.json)."
    const val INITIALIZING_MESSAGE =
        "Firebase initialization is in progress."
    const val INITIALIZATION_FAILED_MESSAGE =
        "Firebase is configured in this build, but FirebaseApp failed to initialize."
    const val RUNTIME_ERROR_MESSAGE =
        "Firebase encountered an unexpected runtime error during availability check."

    fun statusMessage(state: ServiceAvailabilityState): String = when (state) {
        ServiceAvailabilityState.NOT_CONFIGURED -> NOT_CONFIGURED_MESSAGE
        ServiceAvailabilityState.INITIALIZING -> INITIALIZING_MESSAGE
        ServiceAvailabilityState.AVAILABLE -> "Firebase is configured and available."
        ServiceAvailabilityState.INITIALIZATION_FAILED -> INITIALIZATION_FAILED_MESSAGE
        ServiceAvailabilityState.RUNTIME_ERROR -> RUNTIME_ERROR_MESSAGE
    }

    fun checkState(
        context: Context? = null,
        buildConfigured: Boolean = BuildConfig.FIREBASE_CONFIGURED,
        hasInitializedApp: ((Context) -> Boolean)? = null,
        checkDefaultApp: (() -> Boolean)? = null
    ): ServiceAvailabilityState {
        if (!buildConfigured) return ServiceAvailabilityState.NOT_CONFIGURED
        return try {
            val initialized = if (context != null) {
                val checker = hasInitializedApp ?: { ctx -> FirebaseApp.getApps(ctx).isNotEmpty() }
                checker(context)
            } else {
                val checker = checkDefaultApp ?: {
                    try {
                        FirebaseApp.getInstance()
                        true
                    } catch (_: IllegalStateException) {
                        false
                    }
                }
                checker()
            }
            if (initialized) ServiceAvailabilityState.AVAILABLE else ServiceAvailabilityState.INITIALIZATION_FAILED
        } catch (_: Throwable) {
            ServiceAvailabilityState.RUNTIME_ERROR
        }
    }

    fun isConfigured(
        context: Context,
        buildConfigured: Boolean = BuildConfig.FIREBASE_CONFIGURED,
        hasInitializedApp: (Context) -> Boolean = { ctx -> FirebaseApp.getApps(ctx).isNotEmpty() }
    ): Boolean = checkState(
        context = context,
        buildConfigured = buildConfigured,
        hasInitializedApp = hasInitializedApp
    ) == ServiceAvailabilityState.AVAILABLE

    fun isInitialized(
        buildConfigured: Boolean = BuildConfig.FIREBASE_CONFIGURED,
        checkDefaultApp: () -> Boolean = {
            try {
                FirebaseApp.getInstance()
                true
            } catch (_: IllegalStateException) {
                false
            }
        }
    ): Boolean = checkState(
        context = null,
        buildConfigured = buildConfigured,
        checkDefaultApp = checkDefaultApp
    ) == ServiceAvailabilityState.AVAILABLE

    fun getAuthOrNull(context: Context? = null): FirebaseAuth? {
        if (checkState(context) != ServiceAvailabilityState.AVAILABLE) return null
        return try {
            FirebaseAuth.getInstance()
        } catch (_: Throwable) {
            null
        }
    }

    fun getMessagingOrNull(context: Context? = null): FirebaseMessaging? {
        if (checkState(context) != ServiceAvailabilityState.AVAILABLE) return null
        return try {
            FirebaseMessaging.getInstance()
        } catch (_: Throwable) {
            null
        }
    }
}
