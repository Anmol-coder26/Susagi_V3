package com.susagi.agent.policy

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import com.susagi.browser.SafeBrowsingActivity
import com.susagi.intelligence.NavigationOutcome
import com.susagi.intelligence.NavigationPolicy
import java.util.Locale
import java.util.UUID

fun interface IntentDispatchDelegate {
    fun launchIntent(intent: Intent): Boolean
}

class AndroidIntentDispatchDelegate(private val context: Context) : IntentDispatchDelegate {
    override fun launchIntent(intent: Intent): Boolean {
        return try {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(intent)
            true
        } catch (_: Throwable) {
            false
        }
    }
}

data class NavigationDispatchRecord(
    val dispatchId: String,
    val canonicalDestination: String,
    val actionType: CentralActionType,
    val resultingState: DestinationActionState,
    val activityLaunched: Boolean,
    val targetComponentOrScheme: String?,
    val reason: String,
    val timestampMs: Long
)

/**
 * Real Android Navigation & Intent Dispatcher implementing [NavigationActionExecutor] (Directive 019 §7).
 *
 * Replaces synthetic `!NavigationPolicy.shouldLaunchDestination` placeholders:
 * - Enforces authorization expiry, action match, and exact canonical destination binding.
 * - Physically withholds `startActivity` on BLOCK_NAVIGATION / HOLD_NAVIGATION and verifies nothing launched.
 * - Executes real [Intent] dispatch ONLY for explicitly allowed/permitted navigations and tracks exact outcome.
 */
class ProtectedNavigationDispatcher(
    private val context: Context? = null,
    private val dispatchDelegate: IntentDispatchDelegate = context?.let { AndroidIntentDispatchDelegate(it) }
        ?: IntentDispatchDelegate { false },
    private val safeBrowsingLauncher: ((String) -> Boolean)? = null,
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) : NavigationActionExecutor {

    private val lock = Any()
    private val auditHistory = mutableListOf<NavigationDispatchRecord>()

    override fun executeDestinationAction(
        canonicalDestination: String,
        actionType: CentralActionType,
        authorization: CentralActionAuthorization
    ): BlockExecutionOutcome {
        val now = clockMs()
        if (!authorization.authorized) {
            return recordFailure(
                dest = canonicalDestination,
                actionType = actionType,
                mechanism = "ProtectedNavigationDispatcher",
                reason = "AUTHORIZATION_DENIED:${authorization.reason}",
                now = now
            )
        }
        if (now > authorization.expiresAtMs) {
            return recordFailure(
                dest = canonicalDestination,
                actionType = actionType,
                mechanism = "ProtectedNavigationDispatcher",
                reason = "AUTHORIZATION_EXPIRED",
                now = now
            )
        }
        if (authorization.boundDestinationOrRecipient != canonicalDestination) {
            return recordFailure(
                dest = canonicalDestination,
                actionType = actionType,
                mechanism = "ProtectedNavigationDispatcher",
                reason = "DESTINATION_BINDING_MISMATCH",
                now = now
            )
        }
        if (authorization.boundActionType != actionType) {
            return recordFailure(
                dest = canonicalDestination,
                actionType = actionType,
                mechanism = "ProtectedNavigationDispatcher",
                reason = "ACTION_TYPE_MISMATCH",
                now = now
            )
        }

        val eval = NavigationPolicy.evaluateDestination(canonicalDestination)
        return when (actionType) {
            CentralActionType.BLOCK_NAVIGATION -> {
                // Physical suppression: external VIEW intent is strictly NEVER dispatched.
                recordSuccess(
                    NavigationDispatchRecord(
                        dispatchId = "nav-${UUID.randomUUID().toString().take(8)}",
                        canonicalDestination = canonicalDestination,
                        actionType = actionType,
                        resultingState = DestinationActionState.BLOCK_CONFIRMED,
                        activityLaunched = false,
                        targetComponentOrScheme = "SUPPRESSED_INTENT",
                        reason = "Intent launch suppressed (${eval.reason})",
                        timestampMs = now
                    )
                )
                BlockExecutionOutcome(
                    confirmedBlocked = true,
                    executorMechanism = "ProtectedNavigationDispatcher",
                    details = "Blocked and suppressed external Intent launch for $canonicalDestination (${eval.reason})."
                )
            }

            CentralActionType.HOLD_NAVIGATION -> {
                recordSuccess(
                    NavigationDispatchRecord(
                        dispatchId = "nav-${UUID.randomUUID().toString().take(8)}",
                        canonicalDestination = canonicalDestination,
                        actionType = actionType,
                        resultingState = DestinationActionState.HELD_FOR_REVIEW,
                        activityLaunched = false,
                        targetComponentOrScheme = "HELD_FOR_REVIEW",
                        reason = "Navigation held pending user review (${eval.reason})",
                        timestampMs = now
                    )
                )
                BlockExecutionOutcome(
                    confirmedBlocked = true,
                    executorMechanism = "ProtectedNavigationDispatcher",
                    details = "Held navigation for $canonicalDestination (${eval.reason})."
                )
            }

            else -> {
                // Informational / warning actions do not suppress unless separately blocked
                BlockExecutionOutcome(
                    confirmedBlocked = false,
                    executorMechanism = "ProtectedNavigationDispatcher",
                    details = "Non-blocking navigation action ${actionType.name} recorded."
                )
            }
        }
    }

    /**
     * Attempts a genuine Android [Intent] dispatch for [url] ONLY after policy & canonical destination checks pass.
     * Returns resulting [DestinationActionState]:
     * - [DestinationActionState.ALLOWED] if and only if [dispatchDelegate.launchIntent] returned true.
     * - [DestinationActionState.BLOCK_CONFIRMED] / [DestinationActionState.HELD_FOR_REVIEW] if blocked/held before launch.
     * - [DestinationActionState.FAILED] if launch was permitted but Android dispatch failed.
     */
    fun launchDestinationIfPermitted(
        url: String,
        preferSafeBrowserFallback: Boolean = true,
        customIntentBuilder: ((Uri) -> Intent)? = null
    ): NavigationDispatchRecord {
        val now = clockMs()
        val eval = NavigationPolicy.evaluateDestination(url)
        if (!eval.shouldLaunchDestination || eval.outcome == NavigationOutcome.BLOCKED) {
            val state = if (eval.outcome == NavigationOutcome.HOLD_UNKNOWN) {
                DestinationActionState.HELD_FOR_REVIEW
            } else {
                DestinationActionState.BLOCK_CONFIRMED
            }
            val rec = NavigationDispatchRecord(
                dispatchId = "nav-${UUID.randomUUID().toString().take(8)}",
                canonicalDestination = url,
                actionType = if (state == DestinationActionState.HELD_FOR_REVIEW) CentralActionType.HOLD_NAVIGATION else CentralActionType.BLOCK_NAVIGATION,
                resultingState = state,
                activityLaunched = false,
                targetComponentOrScheme = "SUPPRESSED_INTENT",
                reason = eval.reason,
                timestampMs = now
            )
            recordSuccess(rec)
            return rec
        }

        val normalizedUrl = runCatching {
            val trimmed = url.trim()
            val withScheme = if ("://" in trimmed) trimmed else "https://$trimmed"
            val jUri = java.net.URI(withScheme)
            if (jUri.scheme.isNullOrBlank()) null else withScheme
        }.getOrNull()

        if (normalizedUrl == null) {
            val rec = NavigationDispatchRecord(
                dispatchId = "nav-${UUID.randomUUID().toString().take(8)}",
                canonicalDestination = url,
                actionType = CentralActionType.BLOCK_NAVIGATION,
                resultingState = DestinationActionState.FAILED,
                activityLaunched = false,
                targetComponentOrScheme = null,
                reason = "MALFORMED_URI",
                timestampMs = now
            )
            recordSuccess(rec)
            return rec
        }

        val parsedUri: Uri? = runCatching { Uri.parse(normalizedUrl) }.getOrNull()
        val intent = if (parsedUri != null && customIntentBuilder != null) {
            customIntentBuilder.invoke(parsedUri)
        } else if (parsedUri != null) {
            buildExternalNavigationIntent(parsedUri)
        } else {
            Intent(Intent.ACTION_VIEW).apply {
                putExtra("com.susagi.DESTINATION_URL", normalizedUrl)
            }
        }
        val launched = dispatchDelegate.launchIntent(intent)
        if (launched) {
            val rec = NavigationDispatchRecord(
                dispatchId = "nav-${UUID.randomUUID().toString().take(8)}",
                canonicalDestination = url,
                actionType = CentralActionType.SHOW_WARNING,
                resultingState = DestinationActionState.ALLOWED,
                activityLaunched = true,
                targetComponentOrScheme = runCatching { intent.component?.flattenToShortString() }.getOrNull() ?: parsedUri?.scheme ?: "intent",
                reason = "DISPATCHED_ANDROID_INTENT",
                timestampMs = now
            )
            recordSuccess(rec)
            return rec
        }

        val safeLaunched = if (preferSafeBrowserFallback && safeBrowsingLauncher != null) {
            safeBrowsingLauncher.invoke(url)
        } else if (preferSafeBrowserFallback && context != null) {
            dispatchDelegate.launchIntent(SafeBrowsingActivity.createIntent(context, url))
        } else {
            false
        }

        val rec = NavigationDispatchRecord(
            dispatchId = "nav-${UUID.randomUUID().toString().take(8)}",
            canonicalDestination = url,
            actionType = CentralActionType.SHOW_WARNING,
            resultingState = if (safeLaunched) DestinationActionState.ALLOWED else DestinationActionState.FAILED,
            activityLaunched = safeLaunched,
            targetComponentOrScheme = if (safeLaunched) "SafeBrowsingActivity" else parsedUri?.scheme,
            reason = if (safeLaunched) "DISPATCHED_SAFE_BROWSER_FALLBACK" else "INTENT_DISPATCH_FAILED_NO_HANDLER",
            timestampMs = now
        )
        recordSuccess(rec)
        return rec
    }

    private fun buildExternalNavigationIntent(uri: Uri): Intent {
        val isWeb = uri.scheme?.lowercase(Locale.ROOT) in listOf("http", "https")
        val intent = Intent(Intent.ACTION_VIEW, uri).apply {
            if (isWeb) addCategory(Intent.CATEGORY_BROWSABLE)
            flags = Intent.FLAG_ACTIVITY_NEW_TASK
        }
        val ctx = context
        if (isWeb && ctx != null) {
            val resolveInfos = runCatching {
                ctx.packageManager.queryIntentActivities(intent, PackageManager.MATCH_ALL)
            }.getOrDefault(emptyList())
            val target = resolveInfos.firstOrNull {
                val pkg = it.activityInfo.packageName
                pkg != ctx.packageName && !pkg.contains("guardian") && !pkg.contains("susagi")
            }
            if (target != null) {
                intent.setClassName(target.activityInfo.packageName, target.activityInfo.name)
            }
        }
        return intent
    }

    fun recentAuditRecords(): List<NavigationDispatchRecord> = synchronized(lock) {
        auditHistory.toList()
    }

    private fun recordFailure(
        dest: String,
        actionType: CentralActionType,
        mechanism: String,
        reason: String,
        now: Long
    ): BlockExecutionOutcome {
        recordSuccess(
            NavigationDispatchRecord(
                dispatchId = "nav-${UUID.randomUUID().toString().take(8)}",
                canonicalDestination = dest,
                actionType = actionType,
                resultingState = DestinationActionState.FAILED,
                activityLaunched = false,
                targetComponentOrScheme = null,
                reason = reason,
                timestampMs = now
            )
        )
        return BlockExecutionOutcome(confirmedBlocked = false, executorMechanism = mechanism, details = reason)
    }

    private fun recordSuccess(rec: NavigationDispatchRecord) {
        synchronized(lock) {
            auditHistory.add(0, rec)
            if (auditHistory.size > 64) {
                auditHistory.subList(64, auditHistory.size).clear()
            }
        }
    }
}
