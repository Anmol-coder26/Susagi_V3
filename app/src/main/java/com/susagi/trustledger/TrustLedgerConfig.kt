package com.susagi.trustledger

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Feature flag and safe rollback gate for SuSagi TrustLedger (Directive 017 / 018).
 *
 * Disabled by default in production-oriented builds until backend handover and full
 * regression verification complete. When disabled, all recorder hooks are immediate no-ops.
 */
object TrustLedgerConfig {
    private const val PREFS_NAME = "trustledger_feature_prefs"
    private const val KEY_ENABLED = "trustledger_enabled"
    private const val KEY_DELAY_SYNC_DEMO = "trustledger_demo_delay_sync"

    const val DEFAULT_ENABLED: Boolean = false
    const val MAX_BOUNDED_QUEUE_SIZE: Int = 128
    const val MAX_PRODUCTION_EVENTS: Int = 2000

    private val _enabledFlow = MutableStateFlow(DEFAULT_ENABLED)
    val enabledFlow: StateFlow<Boolean> = _enabledFlow.asStateFlow()

    @Volatile
    private var cachedEnabled: Boolean? = null

    fun isEnabled(context: Context?): Boolean {
        cachedEnabled?.let { return it }
        if (context == null) return DEFAULT_ENABLED
        val ctx = context.applicationContext ?: context
        val sp = runCatching { ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE) }.getOrNull()
            ?: return DEFAULT_ENABLED
        val v = sp.getBoolean(KEY_ENABLED, DEFAULT_ENABLED)
        cachedEnabled = v
        _enabledFlow.value = v
        return v
    }

    fun setEnabled(context: Context, enabled: Boolean) {
        val ctx = context.applicationContext ?: context
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            ?.edit()
            ?.putBoolean(KEY_ENABLED, enabled)
            ?.commit()
        cachedEnabled = enabled
        _enabledFlow.value = enabled
    }

    fun resetForTests(context: Context? = null, enabled: Boolean = DEFAULT_ENABLED) {
        cachedEnabled = enabled
        _enabledFlow.value = enabled
        context?.applicationContext?.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            ?.edit()
            ?.putBoolean(KEY_ENABLED, enabled)
            ?.putBoolean(KEY_DELAY_SYNC_DEMO, false)
            ?.commit()
    }

    /** Clears only the in-memory cache so the next [isEnabled] read tests SharedPreferences cold-restart reload. */
    fun resetCacheForProcessRestartForTests() {
        cachedEnabled = null
    }

    fun isDemoSyncDelayed(context: Context): Boolean =
        (context.applicationContext ?: context).getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            ?.getBoolean(KEY_DELAY_SYNC_DEMO, false) ?: false

    fun setDemoSyncDelayed(context: Context, delayed: Boolean) {
        (context.applicationContext ?: context).getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            ?.edit()
            ?.putBoolean(KEY_DELAY_SYNC_DEMO, delayed)
            ?.commit()
    }
}
