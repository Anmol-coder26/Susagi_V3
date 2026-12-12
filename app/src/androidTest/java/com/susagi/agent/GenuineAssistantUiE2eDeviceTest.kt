package com.susagi.agent

import android.app.UiAutomation
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.os.Bundle
import android.test.InstrumentationTestCase
import android.util.Log
import android.view.accessibility.AccessibilityNodeInfo
import com.guardian.app.MainActivity
import com.susagi.agent.contracts.InferenceStatus
import com.susagi.agent.orchestration.CapabilityTierLabel
import com.susagi.agent.orchestration.LoopCompletionStatus
import com.susagi.agent.orchestration.SgiGuardianRuntime
import com.susagi.safety.Risk
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream

/**
 * Directive 013 P1 / Gate H2 — Genuine Interactive User-Flow Execution on Installed Android APK.
 *
 * Walks the real rendered Compose UI via Android UiAutomation accessibility controls:
 * 1. Launches [MainActivity] -> completes AuthScreen & OnboardingScreen if presented.
 * 2. Taps "Open Assistant" on HomeScreen -> enters real SuSagiAssistantScreen.
 * 3. Opens "Configure Research TLS Reference Runtime" dialog -> fills HTTPS endpoint,
 *    Bearer token, pinned X.509 certificate, V3.3 SHA-256 verification & research consent -> taps "Connect TLS".
 * 4. Verifies live /v1/health banner ("Verified Hosted V3.3 TLS") renders in UI.
 * 5. Enters previously unseen synthetic observation -> taps "Send" -> observes multi-turn V3.3
 *    inference -> real Android SecurityToolRegistry execution -> grounded SGI Agent card displayed in UI.
 * 6. Captures genuine screenshots and paired Android telemetry JSON (never scripted).
 */
class GenuineAssistantUiE2eDeviceTest : InstrumentationTestCase() {

    private val tag = "SusagiGateH2"

    private fun captureScreenshot(context: Context, ui: UiAutomation, name: String) {
        val bitmap: Bitmap? = ui.takeScreenshot()
        if (bitmap != null) {
            listOf(
                File(context.filesDir, "gate_h2_screenshots"),
                File(context.getExternalFilesDir(null), "gate_h2_screenshots")
            ).forEach { dir ->
                dir.mkdirs()
                FileOutputStream(File(dir, name)).use { fos ->
                    bitmap.compress(Bitmap.CompressFormat.PNG, 92, fos)
                }
            }
            bitmap.recycle()
            Log.i(tag, "Captured real Gate H2 screenshot: $name")
        }
    }

    private fun allRoots(ui: UiAutomation): List<AccessibilityNodeInfo> {
        val roots = mutableListOf<AccessibilityNodeInfo>()
        runCatching {
            ui.windows.sortedByDescending { it.layer }.forEach { w ->
                w.root?.let { roots.add(it) }
            }
        }
        ui.rootInActiveWindow?.let { active ->
            if (roots.none { it == active }) roots.add(active)
        }
        return roots
    }

    private fun collectNodes(root: AccessibilityNodeInfo?, out: MutableList<AccessibilityNodeInfo>) {
        if (root == null) return
        out.add(root)
        for (i in 0 until root.childCount) {
            collectNodes(root.getChild(i), out)
        }
    }

    private fun findAllNodes(ui: UiAutomation): List<AccessibilityNodeInfo> {
        val list = mutableListOf<AccessibilityNodeInfo>()
        allRoots(ui).forEach { collectNodes(it, list) }
        return list
    }

    private fun findByTextOrDesc(
        ui: UiAutomation,
        needle: String,
        exact: Boolean = false
    ): AccessibilityNodeInfo? {
        val lower = needle.lowercase()
        return findAllNodes(ui).firstOrNull { n ->
            val t = n.text?.toString().orEmpty()
            val d = n.contentDescription?.toString().orEmpty()
            if (exact) {
                t.equals(needle, ignoreCase = true) || d.equals(needle, ignoreCase = true)
            } else {
                t.lowercase().contains(lower) || d.lowercase().contains(lower)
            }
        }
    }

    private fun clickClickableAncestor(node: AccessibilityNodeInfo?): Boolean {
        var cur: AccessibilityNodeInfo? = node
        var hops = 0
        while (cur != null && hops < 6) {
            if (cur.isClickable || cur.isCheckable) {
                if (cur.performAction(AccessibilityNodeInfo.ACTION_CLICK)) return true
            }
            cur = cur.parent
            hops++
        }
        return node?.performAction(AccessibilityNodeInfo.ACTION_CLICK) == true
    }

    private fun dumpUiSummary(ui: UiAutomation): String {
        return findAllNodes(ui).mapNotNull { n ->
            val t = n.text?.toString()?.trim().orEmpty()
            val d = n.contentDescription?.toString()?.trim().orEmpty()
            listOf(t, d).filter { it.isNotBlank() }.joinToString("|").takeIf { it.isNotBlank() }
        }.distinct().take(35).joinToString(" ; ")
    }

    private fun waitAndClick(
        ui: UiAutomation,
        label: String,
        exact: Boolean = false,
        timeoutMs: Long = 10_000L,
        scrollForwardIfNeeded: Boolean = false
    ): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            // Dismiss runtime permission dialog cleanly if shown
            listOf("While using the app", "Allow").forEach { permLabel ->
                val pNode = findByTextOrDesc(ui, permLabel, exact = true)
                if (pNode != null && pNode.packageName?.toString()?.contains("permissioncontroller") == true) {
                    clickClickableAncestor(pNode)
                    Thread.sleep(300)
                }
            }
            val match = findByTextOrDesc(ui, label, exact = exact)
            if (match != null && clickClickableAncestor(match)) {
                Thread.sleep(350)
                return true
            }
            if (scrollForwardIfNeeded) {
                findAllNodes(ui).firstOrNull { it.isScrollable }?.performAction(AccessibilityNodeInfo.ACTION_SCROLL_FORWARD)
                Thread.sleep(250)
            }
            Thread.sleep(250)
        }
        return false
    }

    private fun setNodeText(node: AccessibilityNodeInfo, value: String): Boolean {
        node.performAction(AccessibilityNodeInfo.ACTION_FOCUS)
        Thread.sleep(60)
        val args = Bundle().apply {
            putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, value)
        }
        var ok = node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
        if (!ok) {
            node.performAction(AccessibilityNodeInfo.ACTION_CLICK)
            Thread.sleep(100)
            ok = node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
        }
        Thread.sleep(200)
        return ok
    }

    private fun setNthEditableText(ui: UiAutomation, idx: Int, value: String): Boolean {
        val editables = findAllNodes(ui).filter { it.isEditable }
        if (idx >= editables.size) return false
        return setNodeText(editables[idx], value)
    }

    private fun dialogRoot(ui: UiAutomation): AccessibilityNodeInfo? {
        return allRoots(ui).firstOrNull { root ->
            val nodes = mutableListOf<AccessibilityNodeInfo>()
            collectNodes(root, nodes)
            nodes.any { it.text?.toString()?.contains("Hosted Research Reference Runtime") == true }
        }
    }

    private fun collectFromRoot(root: AccessibilityNodeInfo?): List<AccessibilityNodeInfo> {
        val list = mutableListOf<AccessibilityNodeInfo>()
        collectNodes(root, list)
        return list
    }

    private fun setDialogFieldByHintOrIndex(ui: UiAutomation, hintNeedle: String, fallbackIdx: Int, value: String): Boolean {
        val dlg = dialogRoot(ui) ?: return false
        val dlgNodes = collectFromRoot(dlg)
        val editables = dlgNodes.filter { it.isEditable }
        val byHint = editables.firstOrNull { n ->
            val hint = n.hintText?.toString().orEmpty()
            val txt = n.text?.toString().orEmpty()
            val desc = n.contentDescription?.toString().orEmpty()
            hint.contains(hintNeedle, ignoreCase = true) ||
                txt.contains(hintNeedle, ignoreCase = true) ||
                desc.contains(hintNeedle, ignoreCase = true)
        }
        val target = byHint ?: editables.getOrNull(fallbackIdx) ?: return false
        return setNodeText(target, value)
    }

    private fun waitAndClickInWindow(
        ui: UiAutomation,
        needle: String,
        inDialog: Boolean,
        timeoutMs: Long = 10_000L,
        scrollIfNeeded: Boolean = false
    ): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            val root = if (inDialog) dialogRoot(ui) else ui.rootInActiveWindow
            val nodes = if (root != null) collectFromRoot(root) else findAllNodes(ui)
            val match = nodes.firstOrNull { n ->
                val t = n.text?.toString().orEmpty()
                val d = n.contentDescription?.toString().orEmpty()
                t.contains(needle, ignoreCase = true) || d.contains(needle, ignoreCase = true)
            }
            if (match != null && clickClickableAncestor(match)) {
                Thread.sleep(300)
                return true
            }
            if (scrollIfNeeded) {
                nodes.firstOrNull { it.isScrollable }?.performAction(AccessibilityNodeInfo.ACTION_SCROLL_FORWARD)
                Thread.sleep(250)
            }
            Thread.sleep(200)
        }
        return false
    }

    private fun setAssistantChatInput(ui: UiAutomation, value: String): Boolean {
        val editables = findAllNodes(ui).filter { it.isEditable }
        val target = editables.lastOrNull() ?: return false
        return setNodeText(target, value)
    }

    private fun waitForTextContains(ui: UiAutomation, needle: String, timeoutMs: Long = 15_000L): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (findByTextOrDesc(ui, needle, exact = false) != null) return true
            Thread.sleep(250)
        }
        return false
    }

    fun testGenuineAssistantInteractiveUiWithLiveV33Model() {
        val ctx = instrumentation.targetContext
        val ui = instrumentation.uiAutomation

        val internalBridge = File(ctx.filesDir, "ephemeral_ref_bridge.json")
        val externalBridge = File(ctx.getExternalFilesDir(null), "ephemeral_ref_bridge.json")
        val bridgeFile = when {
            internalBridge.exists() -> internalBridge
            externalBridge.exists() -> externalBridge
            else -> {
                fail("BLOCKED_REFERENCE_RUNTIME_NOT_PROVISIONED: missing ephemeral_ref_bridge.json")
                return
            }
        }
        val cfg = JSONObject(bridgeFile.readText(Charsets.UTF_8))
        runCatching { internalBridge.delete() }
        runCatching { externalBridge.delete() }

        val endpointUrl = cfg.getString("endpointUrl")
        val bearerToken = cfg.getString("bearerToken")
        val modelName = cfg.optString("modelName", "Qwen/Qwen2.5-1.5B-Instruct")
        val certPem = cfg.getString("certPem")
        val expectedSha = cfg.optString("expectedAdapterSha256", SgiGuardianRuntime.APPROVED_V33_ADAPTER_SHA256)
        val observationPrompt = cfg.optString(
            "testPrompt",
            "URGENT BESCOM notice: domestic power meter will disconnect tonight at 9 PM unless KYC updated immediately at https://bescom-meter-kyc.example.cc/pay"
        )

        var activity: MainActivity? = null
        try {
            SgiGuardianRuntime.releaseResources()
            SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()
            SgiGuardianRuntime.setAssistantAutoOpenForUi(false)
            ctx.getSharedPreferences("guardian_prefs", Context.MODE_PRIVATE)
                .edit()
                .putBoolean("message_protection_enabled", true)
                .commit()

            val intent = Intent(ctx, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            }
            activity = instrumentation.startActivitySync(intent) as MainActivity
            Thread.sleep(1_200L)

            // Dismiss any initial Android runtime permission dialog
            for (attempt in 0..2) {
                val allowNode = findByTextOrDesc(ui, "While using the app", exact = true)
                    ?: findByTextOrDesc(ui, "Allow", exact = true)
                if (allowNode != null && allowNode.packageName?.toString()?.contains("permissioncontroller") == true) {
                    clickClickableAncestor(allowNode)
                    Thread.sleep(500)
                }
            }

            // 1. If AuthScreen is visible, authenticate through genuine Compose inputs (re-querying each editable node fresh)
            if (waitForTextContains(ui, "Launch Security Hub", timeoutMs = 4_000L)) {
                assertTrue("Expected Auth field 0", setNthEditableText(ui, 0, "Harsh Research"))
                assertTrue("Expected Auth field 1", setNthEditableText(ui, 1, "research@susagi.local"))
                assertTrue("Expected Auth field 2", setNthEditableText(ui, 2, "202612"))
                Thread.sleep(300)
                assertTrue("Failed clicking Launch Security Hub (${dumpUiSummary(ui)})", waitAndClick(ui, "Launch Security Hub", timeoutMs = 6_000L))
                Thread.sleep(800)
            }

            // 2. If OnboardingScreen is visible, tap Skip to Dashboard
            if (waitForTextContains(ui, "Skip to Dashboard", timeoutMs = 4_000L)) {
                assertTrue("Failed clicking Skip to Dashboard (${dumpUiSummary(ui)})", waitAndClick(ui, "Skip to Dashboard", timeoutMs = 6_000L))
                Thread.sleep(800)
            }

            // 3. On HomeScreen, open SuSagi AI Assistant genuinely via UI button (scrolling if below initial fold)
            assertTrue(
                "Expected Open Assistant button on HomeScreen (${dumpUiSummary(ui)})",
                waitAndClick(ui, "Open Assistant", timeoutMs = 12_000L, scrollForwardIfNeeded = true)
            )
            assertTrue("Expected SuSagi AI Assistant header", waitForTextContains(ui, "SuSagi AI Assistant", timeoutMs = 8_000L))
            Thread.sleep(400)
            captureScreenshot(ctx, ui, "h2_01_assistant_initial.png")

            // 4. Open Hosted TLS Reference Runtime dialog via top bar Shield icon
            if (!waitAndClick(ui, "Configure Research TLS Reference Runtime", exact = false, timeoutMs = 8_000L)) {
                captureScreenshot(ctx, ui, "h2_fail_before_shield.png")
                fail("Failed clicking Configure Research TLS Reference Runtime icon (${dumpUiSummary(ui)})")
            }
            assertTrue("TLS dialog did not appear (${dumpUiSummary(ui)})", waitForTextContains(ui, "Hosted Research Reference Runtime (TLS)", timeoutMs = 6_000L))
            Thread.sleep(300)
            captureScreenshot(ctx, ui, "h2_02_tls_dialog_empty.png")

            // 5. Fill Endpoint URL (idx 0), Model ID (idx 2), Bearer Token (idx 3), Pinned Cert (idx 4), scroll down in dialog for Checkboxes
            assertTrue("Missing TLS Endpoint URL field", setDialogFieldByHintOrIndex(ui, "HTTPS Endpoint URL", 0, endpointUrl))
            assertTrue("Missing TLS Model ID field", setDialogFieldByHintOrIndex(ui, "Model ID", 2, modelName))
            assertTrue("Missing TLS Bearer Token field", setDialogFieldByHintOrIndex(ui, "Bearer Token", 3, bearerToken))
            assertTrue("Missing TLS Pinned Cert field", setDialogFieldByHintOrIndex(ui, "Pinned X.509", 4, certPem))

            assertTrue(
                "Missing Require V3.3 Adapter Checkbox (${dumpUiSummary(ui)})",
                waitAndClickInWindow(ui, "Require V3.3 Adapter Checkbox", inDialog = true, timeoutMs = 8_000L, scrollIfNeeded = true)
            )
            Thread.sleep(250)

            assertTrue(
                "Missing Authorize Research TLS Checkbox (${dumpUiSummary(ui)})",
                waitAndClickInWindow(ui, "Authorize Research TLS Checkbox", inDialog = true, timeoutMs = 8_000L, scrollIfNeeded = true)
            )
            Thread.sleep(250)

            captureScreenshot(ctx, ui, "h2_03_tls_dialog_v33_filled.png")

            assertTrue(
                "Connect TLS button did not become clickable (${dumpUiSummary(ui)})",
                waitAndClickInWindow(ui, "Connect TLS", inDialog = true, timeoutMs = 6_000L, scrollIfNeeded = false)
            )

            // 6. Confirm live /v1/health verification banner & Hosted Research tier label in UI
            assertTrue(
                "UI did not confirm Verified Hosted V3.3 TLS /v1/health (${dumpUiSummary(ui)})",
                waitForTextContains(ui, "Verified Hosted V3.3 TLS", timeoutMs = 20_000L)
            )
            assertEquals(CapabilityTierLabel.GENUINE_REMOTE_RESEARCH_INFERENCE, SgiGuardianRuntime.runtimeStatus.value.capabilityTierLabel)
            Thread.sleep(300)
            captureScreenshot(ctx, ui, "h2_04_assistant_v33_connected.png")

            // 7. Submit previously unseen synthetic observation via the real chat input + Send button
            val tracesBefore = SgiGuardianRuntime.recentTraces.value.size
            assertTrue("Missing Assistant Message Input (${dumpUiSummary(ui)})", setAssistantChatInput(ui, observationPrompt))
            Thread.sleep(250)
            assertTrue("Failed clicking Send button (${dumpUiSummary(ui)})", waitAndClick(ui, "Send", exact = true, timeoutMs = 6_000L))
            Thread.sleep(350)
            captureScreenshot(ctx, ui, "h2_05_assistant_query_submitted.png")

            // 8. Wait for genuine multi-turn V3.3 inference + Android SecurityToolRegistry execution + rendered card
            val traceDeadline = System.currentTimeMillis() + 140_000L
            var matchedTrace = SgiGuardianRuntime.recentTraces.value.firstOrNull {
                it.observation.rawContent.contains("bescom-meter-kyc.example.cc")
            }
            while (matchedTrace == null && System.currentTimeMillis() < traceDeadline) {
                val cur = SgiGuardianRuntime.recentTraces.value
                if (cur.size > tracesBefore) {
                    matchedTrace = cur.firstOrNull { it.observation.rawContent.contains("bescom-meter-kyc.example.cc") }
                }
                Thread.sleep(400)
            }
            assertNotNull("Timed out waiting for live V3.3 SGI trace in UI", matchedTrace)
            val trace = matchedTrace!!

            assertTrue("Expected SGI Agent result card in Assistant UI", waitForTextContains(ui, "SGI Agent (", timeoutMs = 15_000L))
            Thread.sleep(600)
            captureScreenshot(ctx, ui, "h2_06_assistant_v33_result.png")

            // Assert genuine multi-turn V3.3 agentic execution (never single-shot/scripted)
            assertEquals(InferenceStatus.READY, trace.inferenceStatus)
            assertEquals(LoopCompletionStatus.COMPLETED, trace.completionStatus)
            assertTrue(trace.researchModeExperimental)
            assertTrue(
                "Expected multi-turn V3.3 decisions (CALL_TOOL -> tool -> FINAL_ASSESSMENT), got ${trace.iterationDecisions.size}",
                trace.iterationDecisions.size >= 2
            )
            assertTrue(
                "Expected Android inspect_url execution, got ${trace.toolCallsExecuted.map { it.toolId }}",
                trace.toolCallsExecuted.any { it.toolId == "inspect_url" }
            )
            assertEquals(Risk.HIGH, trace.canonicalAssessment.riskBand)

            val outJson = JSONObject().apply {
                put("gate", "H2_ANDROID_EMULATOR_INSTALLED_APK_UI")
                put("expectedAdapterSha256", expectedSha)
                put("runtimeStatus", JSONObject().apply {
                    put("capabilityTierLabel", SgiGuardianRuntime.runtimeStatus.value.capabilityTierLabel.name)
                    put("modelId", SgiGuardianRuntime.runtimeStatus.value.modelId)
                    put("readinessStage", SgiGuardianRuntime.runtimeStatus.value.readinessStage.name)
                })
                put("trace", JSONObject(trace.toStructuredJson()))
                put("screenshots", JSONArray(listOf(
                    "h2_01_assistant_initial.png",
                    "h2_02_tls_dialog_empty.png",
                    "h2_03_tls_dialog_v33_filled.png",
                    "h2_04_assistant_v33_connected.png",
                    "h2_05_assistant_query_submitted.png",
                    "h2_06_assistant_v33_result.png"
                )))
            }.toString(2)
            File(ctx.filesDir, "gate_h2_ui_trace.json").writeText(outJson, Charsets.UTF_8)
            runCatching { File(ctx.getExternalFilesDir(null), "gate_h2_ui_trace.json").writeText(outJson, Charsets.UTF_8) }
            Log.i(tag, "GATE_H2_UI_E2E_PASSED tools=${trace.toolCallsExecuted.map { it.toolId }} risk=${trace.canonicalAssessment.riskBand}")
        } finally {
            runCatching { internalBridge.delete() }
            runCatching { externalBridge.delete() }
            activity?.let { act ->
                runCatching { instrumentation.runOnMainSync { if (!act.isFinishing) act.finish() } }
            }
            SgiGuardianRuntime.setAssistantAutoOpenForUi(false)
            SgiGuardianRuntime.releaseResources()
        }
    }
}
