package com.susagi.security

import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.test.InstrumentationTestCase
import com.susagi.safety.Risk
import com.susagi.safety.SafetyBarrier
import kotlinx.coroutines.runBlocking
import org.junit.Test

/**
 * Non-destructive Level-B instrumentation suite runnable on disposable Android emulators
 * or physical devices without internet, credentials, or large .pte AI weights.
 *
 * NOTE: Does NOT validate ARM64 ExecuTorch native inference; use physical arm64-v8a
 * hardware (e.g. Firebase Test Lab physical devices) for Whisper/Llama execution verification.
 */
class AutonomousSecurityAndPermissionDeviceTest : InstrumentationTestCase() {

    @Test
    fun testInstalledPackage_enforcesLeastPrivilegeAndDisablesBackup() {
        val context = instrumentation.targetContext
        val pm = context.packageManager

        @Suppress("DEPRECATION")
        val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(
                context.packageName,
                PackageManager.PackageInfoFlags.of(
                    (PackageManager.GET_PERMISSIONS or
                        PackageManager.GET_ACTIVITIES or
                        PackageManager.GET_SERVICES).toLong()
                )
            )
        } else {
            pm.getPackageInfo(
                context.packageName,
                PackageManager.GET_PERMISSIONS or PackageManager.GET_ACTIVITIES or PackageManager.GET_SERVICES
            )
        }

        val appFlags = pkgInfo.applicationInfo?.flags ?: 0
        val allowBackupEnabled = (appFlags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0
        assertFalse("FLAG_ALLOW_BACKUP must be disabled on installed package", allowBackupEnabled)

        val declaredPerms = pkgInfo.requestedPermissions?.toSet().orEmpty()
        listOf(
            "android.permission.MANAGE_EXTERNAL_STORAGE",
            "android.permission.MANAGE_OWN_CALLS",
            "android.permission.CALL_PHONE",
            "android.permission.READ_PHONE_NUMBERS",
            "android.permission.FOREGROUND_SERVICE_PHONE_CALL"
        ).forEach { forbidden ->
            assertFalse("Forbidden permission must not be present in merged manifest: $forbidden", declaredPerms.contains(forbidden))
        }

        val internalActivities = setOf(
            "com.guardian.app.CallRiskActivity",
            "com.guardian.app.voip.VoipCallActivity",
            "com.guardian.app.ScamWarningActivity",
            "com.guardian.app.FamilyAlertDetailActivity"
        )
        pkgInfo.activities.orEmpty()
            .filter { it.name in internalActivities }
            .forEach { info ->
                assertFalse("Internal activity must not be exported: ${info.name}", info.exported)
            }

        pkgInfo.services.orEmpty()
            .filter { it.name == "com.guardian.app.CallProtectionService" }
            .forEach { info ->
                assertFalse("Internal service must not be exported: ${info.name}", info.exported)
            }
    }

    @Test
    fun testAppLaunchIntentAndOfflineSafetyBarrierOnDevice() = runBlocking {
        val context = instrumentation.targetContext
        val launchIntent = context.packageManager.getLaunchIntentForPackage(context.packageName)
        assertNotNull("Launcher MainActivity intent must resolve on device", launchIntent)
        assertEquals(Intent.ACTION_MAIN, launchIntent?.action)

        val highRisk = SafetyBarrier.analyze(
            null,
            "Approve this ₹4,999 UPI collect mandate immediately to claim your electricity refund."
        )
        assertEquals(Risk.HIGH, highRisk.risk)

        val lowRisk = SafetyBarrier.analyze(
            null,
            "Good morning, see you at college at 9 AM."
        )
        assertEquals(Risk.LOW, lowRisk.risk)
    }
}
