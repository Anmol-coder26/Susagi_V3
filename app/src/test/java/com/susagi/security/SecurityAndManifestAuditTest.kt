package com.susagi.security

import com.susagi.intelligence.UnifiedThreatEngine
import com.susagi.safety.Risk
import com.susagi.safety.SafetyBarrier
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/**
 * JVM security and acceptance regression suite verifying:
 * 1. Least-privilege AndroidManifest permissions and explicit component export hardening.
 * 2. Strict cleartext-disabled base network security policy and release secret zeroing.
 * 3. Deterministic offline Scenario A-C/J baseline phishing & benign control decisions.
 */
class SecurityAndManifestAuditTest {

    private fun resolveProjectFile(relativePath: String): File {
        val candidates = listOf(
            File(relativePath),
            File("..", relativePath)
        )
        return candidates.firstOrNull { it.exists() }
            ?: error("Unable to locate $relativePath from working dir ${File(".").absolutePath}")
    }

    @Test
    fun manifest_removesOverPrivilegedStorageAndUnusedTelecomPermissions() {
        val manifest = resolveProjectFile("app/src/main/AndroidManifest.xml").readText()
        val forbiddenPermissions = listOf(
            "android.permission.MANAGE_EXTERNAL_STORAGE",
            "android.permission.MANAGE_OWN_CALLS",
            "android.permission.CALL_PHONE",
            "android.permission.READ_PHONE_NUMBERS",
            "android.permission.FOREGROUND_SERVICE_PHONE_CALL"
        )
        forbiddenPermissions.forEach { perm ->
            assertFalse("Forbidden over-privileged permission remains declared: $perm", manifest.contains(perm))
        }
        assertFalse(
            "Legacy external storage opt-in must be removed for Scoped Storage compliance",
            manifest.contains("android:requestLegacyExternalStorage=\"true\"")
        )
    }

    @Test
    fun manifest_disablesBackupAndInternalComponentExports() {
        val manifestFile = resolveProjectFile("app/src/main/AndroidManifest.xml")
        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(manifestFile)
        val appNode = doc.getElementsByTagName("application").item(0)
        val allowBackup = appNode.attributes.getNamedItem("android:allowBackup")?.nodeValue
        assertEquals("android:allowBackup must be false", "false", allowBackup)

        val internalOnlyComponents = setOf(
            ".CallRiskActivity",
            ".voip.VoipCallActivity",
            ".CallProtectionService",
            ".ScamWarningActivity",
            ".FamilyAlertDetailActivity"
        )
        val exportedByName = mutableMapOf<String, String>()
        listOf("activity", "service", "receiver", "provider").forEach { tag ->
            val nodes = doc.getElementsByTagName(tag)
            for (i in 0 until nodes.length) {
                val attrs = nodes.item(i).attributes
                val name = attrs.getNamedItem("android:name")?.nodeValue ?: continue
                val exported = attrs.getNamedItem("android:exported")?.nodeValue ?: ""
                exportedByName[name] = exported
            }
        }

        internalOnlyComponents.forEach { component ->
            assertEquals(
                "Internal component $component must explicitly set android:exported=\"false\"",
                "false",
                exportedByName[component]
            )
        }
    }

    @Test
    fun networkSecurityConfig_deniesCleartextInReleaseBaseConfig() {
        val netCfg = resolveProjectFile("app/src/main/res/xml/network_security_config.xml").readText()
        assertTrue(
            "Main network_security_config.xml must enforce cleartextTrafficPermitted=\"false\" on base-config",
            netCfg.contains("<base-config cleartextTrafficPermitted=\"false\">")
        )
    }

    @Test
    fun gradleConfig_stripsCloudSecretsInReleaseBuildType() {
        val buildGradle = resolveProjectFile("app/build.gradle.kts").readText()
        listOf("GEMINI_API_KEY", "BHASHINI_ULCA_API_KEY", "BHASHINI_INFERENCE_API_KEY", "ABLY_API_KEY").forEach { key ->
            assertTrue(
                "Release buildType must explicitly zero $key",
                buildGradle.contains("buildConfigField(\"String\", \"$key\", \"\\\"\\\"\")")
            )
        }
    }

    @Test
    fun scenarioControl_benignMessageAndHighRiskScamStaySeparatedOffline() = runBlocking {
        val benign = SafetyBarrier.analyze(null, "Reached hostel safely. Will call you after dinner.")
        assertEquals(Risk.LOW, benign.risk)

        val scam = SafetyBarrier.analyze(
            "https://sbi-kyc-update.top/app.apk",
            "Urgent: Your KYC will expire tonight. Download https://sbi-kyc-update.top/app.apk immediately."
        )
        assertEquals(Risk.HIGH, scam.risk)

        val engineResult = UnifiedThreatEngine().analyzeMessage(
            "This is CBI Officer. Digital arrest warrant issued in your name, do not hang up."
        )
        assertTrue("Digital arrest extortion must be flagged dangerous offline", engineResult.isDangerous)
    }
}
