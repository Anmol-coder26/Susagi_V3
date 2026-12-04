package com.susagi.security

import android.app.Activity
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.os.Build
import android.test.InstrumentationTestCase
import android.util.Log
import com.guardian.app.KeywordScorer
import com.guardian.app.LinkCheckActivity
import com.guardian.app.MainActivity
import com.guardian.app.QrScannerActivity
import com.guardian.app.RiskStatus
import com.susagi.browser.SafeBrowsingActivity
import com.susagi.safety.Risk
import com.susagi.safety.SafetyBarrier
import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.io.File
import java.io.FileOutputStream

/**
 * Non-destructive Level-B instrumentation suite runnable on disposable Android emulators
 * or physical devices without internet, credentials, or large .pte AI weights.
 *
 * NOTE: Does NOT validate ARM64 ExecuTorch native inference; use physical arm64-v8a
 * hardware (e.g. Firebase Test Lab physical devices) for Whisper/Llama execution verification.
 */
class AutonomousSecurityAndPermissionDeviceTest : InstrumentationTestCase() {

    private fun captureScreenshot(name: String) {
        try {
            val context = instrumentation.targetContext
            val outDir = File(context.getExternalFilesDir(null), "test_screenshots").apply { mkdirs() }
            val bitmap: Bitmap? = instrumentation.uiAutomation.takeScreenshot()
            if (bitmap != null) {
                FileOutputStream(File(outDir, name)).use { fos ->
                    bitmap.compress(Bitmap.CompressFormat.PNG, 90, fos)
                }
                bitmap.recycle()
                Log.i("SusagiLevelB", "Captured screenshot: $name")
            } else {
                Log.w("SusagiLevelB", "takeScreenshot returned null for $name")
            }
        } catch (t: Throwable) {
            Log.w("SusagiLevelB", "Screenshot capture skipped for $name: ${t.message}")
        }
    }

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
    fun testAppStartupNavigationRestartAndControlledNavigationBlock() {
        val context = instrumentation.targetContext
        val launchIntent = context.packageManager.getLaunchIntentForPackage(context.packageName)
        assertNotNull("Launcher MainActivity intent must resolve on device", launchIntent)
        assertEquals(Intent.ACTION_MAIN, launchIntent?.action)
        launchIntent!!.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)

        // 1. Launch MainActivity, verify restart (finish + relaunch) without crash/ANR
        var mainActivity: Activity? = null
        var restartedMain: Activity? = null
        try {
            mainActivity = instrumentation.startActivitySync(launchIntent)
            instrumentation.waitForIdleSync()
            Thread.sleep(900)
            assertNotNull("MainActivity must start cleanly", mainActivity)
            assertFalse("MainActivity must remain active after launch", mainActivity!!.isFinishing)
            captureScreenshot("01_main_dashboard.png")
            instrumentation.runOnMainSync { if (!mainActivity!!.isFinishing) mainActivity!!.finish() }
            instrumentation.waitForIdleSync()

            restartedMain = instrumentation.startActivitySync(launchIntent)
            instrumentation.waitForIdleSync()
            Thread.sleep(700)
            assertNotNull("Restarted MainActivity must relaunch cleanly", restartedMain)
            assertFalse("Restarted MainActivity must remain active", restartedMain!!.isFinishing)
        } finally {
            restartedMain?.let { act ->
                instrumentation.runOnMainSync { if (!act.isFinishing) act.finish() }
            }
            mainActivity?.let { act ->
                instrumentation.runOnMainSync { if (!act.isFinishing) act.finish() }
            }
        }

        // 2. Navigate to LinkCheckActivity via ACTION_SEND with phishing APK payload
        val linkIntent = Intent(Intent.ACTION_SEND).apply {
            setClassName(context.packageName, "com.guardian.app.LinkCheckActivity")
            type = "text/plain"
            putExtra(Intent.EXTRA_TEXT, "Urgent SBI KYC expiring at https://sbi-kyc-update.top/app.apk")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        var linkActivity: Activity? = null
        try {
            linkActivity = instrumentation.startActivitySync(linkIntent)
            instrumentation.waitForIdleSync()
            Thread.sleep(900)
            assertNotNull("LinkCheckActivity must render under zero optional permissions", linkActivity)
            assertFalse("LinkCheckActivity must remain open cleanly", linkActivity!!.isFinishing)
            captureScreenshot("02_link_check_phishing.png")
        } finally {
            linkActivity?.let { act ->
                instrumentation.runOnMainSync { if (!act.isFinishing) act.finish() }
            }
        }

        // 3. Open SafeBrowsingActivity with controlled dangerous APK target & verify actual interception block
        val dangerousIntent = SafeBrowsingActivity.createIntent(
            context,
            "https://update-sbi-portal.top/verify.apk"
        )
        var browserActivity: Activity? = null
        try {
            browserActivity = instrumentation.startActivitySync(dangerousIntent)
            instrumentation.waitForIdleSync()
            assertNotNull("SafeBrowsingActivity must start and hold blocked target", browserActivity)
            val safeBrowser = browserActivity as SafeBrowsingActivity
            for (i in 0 until 25) {
                if (safeBrowser.isNavigationBlocked()) break
                Thread.sleep(200)
            }
            assertTrue("SafeBrowsingActivity must intercept dangerous APK navigation", safeBrowser.isNavigationBlocked())
            captureScreenshot("03_safe_browser_blocked_apk.png")
        } finally {
            browserActivity?.let { act ->
                instrumentation.runOnMainSync { if (!act.isFinishing) act.finish() }
            }
        }

        // 4. Open QrScannerActivity without granting CAMERA permission (denial resilience; run last due to OS permission dialog)
        val qrIntent = Intent().apply {
            setClassName(context.packageName, "com.guardian.app.QrScannerActivity")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        var qrActivity: Activity? = null
        try {
            qrActivity = instrumentation.startActivitySync(qrIntent)
            instrumentation.waitForIdleSync()
            Thread.sleep(900)
            assertNotNull("QrScannerActivity must render fallback rationale when CAMERA is denied", qrActivity)
            assertFalse("QrScannerActivity must not crash on missing CAMERA permission", qrActivity!!.isFinishing)
            captureScreenshot("04_qr_permission_denied_fallback.png")
        } finally {
            qrActivity?.let { act ->
                instrumentation.runOnMainSync { if (!act.isFinishing) act.finish() }
            }
        }
    }

    @Test
    fun testOfflineMessageUrlQrAndNetworkFallbackProtection() = runBlocking {
        // 1. Offline message inspection (simulating network failure / airplane mode)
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

        val keywordReport = KeywordScorer.score("CBI officer digital arrest warrant issued. Transfer money immediately.")
        assertTrue("Offline KeywordScorer fallback must operate without internet", keywordReport.isOffline && keywordReport.riskScore >= 70)

        // 2. URL inspection
        val apkVerdict = LinkCheckActivity.evaluateLinkSafety("https://update-sbi-portal.top/verify.apk")
        assertEquals(RiskStatus.High, apkVerdict.status)

        // 3. QR payload inspection (reverse-debit UPI QR vs empty payload)
        val reverseUpiQr = QrScannerActivity.evaluateQrContent(
            "upi://pay?pa=fraudster@upi&pn=Cashback%20Help&am=4999&tn=Cashback%20refund"
        )
        assertEquals(RiskStatus.High, reverseUpiQr.status)

        val emptyQr = QrScannerActivity.evaluateQrContent("   ")
        assertEquals(RiskStatus.Low, emptyQr.status)
    }
}
