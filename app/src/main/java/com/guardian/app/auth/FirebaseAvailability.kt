package com.guardian.app.auth

import android.content.Context
import com.google.firebase.FirebaseApp
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.messaging.FirebaseMessaging
import com.guardian.app.BuildConfig

/**
 * Guards optional Firebase access when the app is built without google-services.json
 * (where BuildConfig.FIREBASE_CONFIGURED is false and no default FirebaseApp is initialized).
 */
object FirebaseAvailability {
    const val NOT_CONFIGURED_MESSAGE =
        "Firebase is not configured in this build (missing google-services.json)."

    fun isConfigured(
        context: Context,
        buildConfigured: Boolean = BuildConfig.FIREBASE_CONFIGURED,
        hasInitializedApp: (Context) -> Boolean = { ctx ->
            try {
                FirebaseApp.getApps(ctx).isNotEmpty()
            } catch (_: Throwable) {
                false
            }
        }
    ): Boolean = buildConfigured && hasInitializedApp(context)

    fun isInitialized(
        buildConfigured: Boolean = BuildConfig.FIREBASE_CONFIGURED,
        checkDefaultApp: () -> Boolean = {
            try {
                FirebaseApp.getInstance()
                true
            } catch (_: Throwable) {
                false
            }
        }
    ): Boolean = buildConfigured && checkDefaultApp()

    fun getAuthOrNull(context: Context? = null): FirebaseAuth? {
        val ready = if (context != null) isConfigured(context) else isInitialized()
        if (!ready) return null
        return try {
            FirebaseAuth.getInstance()
        } catch (_: Throwable) {
            null
        }
    }

    fun getMessagingOrNull(context: Context? = null): FirebaseMessaging? {
        val ready = if (context != null) isConfigured(context) else isInitialized()
        if (!ready) return null
        return try {
            FirebaseMessaging.getInstance()
        } catch (_: Throwable) {
            null
        }
    }
}
