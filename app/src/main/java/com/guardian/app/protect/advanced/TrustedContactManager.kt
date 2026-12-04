package com.guardian.app.protect.advanced

import android.content.Context

enum class ConsentStatus {
    UNVERIFIED,
    VERIFIED,
    REVOKED
}

object TrustedContactManager {
    private const val PREFS = "guardian_trusted_contact"

    data class TrustedContact(
        val name: String,
        val phone: String,
        val enabled: Boolean,
        val ownerOptIn: Boolean = false,
        val consentStatus: ConsentStatus = ConsentStatus.UNVERIFIED,
        val consentUpdatedAtMs: Long = 0L,
        val protectiveCallingOptIn: Boolean = false
    )

    fun save(context: Context, contact: TrustedContact) {
        val now = if (contact.consentUpdatedAtMs > 0L) contact.consentUpdatedAtMs else System.currentTimeMillis()
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString("name", contact.name.trim())
            .putString("phone", contact.phone.trim())
            .putBoolean("enabled", contact.enabled)
            .putBoolean("owner_opt_in", contact.ownerOptIn)
            .putString("consent_status", contact.consentStatus.name)
            .putLong("consent_updated_at", now)
            .putBoolean("protective_calling_opt_in", contact.protectiveCallingOptIn)
            .commit()
    }

    fun load(context: Context): TrustedContact? {
        val p = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val phone = p.getString("phone", null)?.trim() ?: return null
        if (phone.isEmpty()) return null
        val consentStr = p.getString("consent_status", ConsentStatus.UNVERIFIED.name) ?: ConsentStatus.UNVERIFIED.name
        val consent = runCatching { ConsentStatus.valueOf(consentStr) }.getOrDefault(ConsentStatus.UNVERIFIED)
        return TrustedContact(
            name = p.getString("name", "") ?: "",
            phone = phone,
            enabled = p.getBoolean("enabled", true),
            ownerOptIn = p.getBoolean("owner_opt_in", false),
            consentStatus = consent,
            consentUpdatedAtMs = p.getLong("consent_updated_at", 0L),
            protectiveCallingOptIn = p.getBoolean("protective_calling_opt_in", false)
        )
    }

    fun markConsentVerified(context: Context): TrustedContact? {
        val existing = load(context) ?: return null
        val updated = existing.copy(
            consentStatus = ConsentStatus.VERIFIED,
            consentUpdatedAtMs = System.currentTimeMillis()
        )
        save(context, updated)
        return updated
    }

    fun revokeConsent(context: Context): TrustedContact? {
        val existing = load(context) ?: return null
        val updated = existing.copy(
            enabled = false,
            consentStatus = ConsentStatus.REVOKED,
            consentUpdatedAtMs = System.currentTimeMillis()
        )
        save(context, updated)
        return updated
    }

    fun clear(context: Context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().clear().commit()
    }
}
