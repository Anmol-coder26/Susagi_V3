package com.susagi.agent

import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.os.Bundle
import android.test.InstrumentationTestCase
import android.util.Log
import android.view.accessibility.AccessibilityNodeInfo
import com.guardian.app.MainActivity
import com.guardian.app.voip.VoipCallActivity
import com.susagi.agent.orchestration.AgentInvestigationConfig
import com.susagi.agent.contracts.InferenceStatus
import com.susagi.agent.contracts.RegisteredEvidence
import com.susagi.agent.contracts.ThreatRelevance
import com.susagi.agent.contracts.ToolResult
import com.susagi.agent.contracts.ToolResultStatus
import com.susagi.agent.memory.VerifiedUserPreferences
import com.susagi.agent.orchestration.GuardianAgentOrchestrator
import com.susagi.agent.orchestration.SecurityObservation
import com.susagi.agent.orchestration.SgiGuardianRuntime
import com.susagi.agent.policy.AuthorizationContext
import com.susagi.agent.tools.SecurityToolRegistry
import com.susagi.call.VoipCallViewModel
import com.susagi.intelligence.CanonicalInputType
import com.susagi.intelligence.CanonicalSecurityEvaluator
import com.susagi.safety.Risk
import com.susagi.stt.SttEngineMode
import com.susagi.stt.whisper.WhisperSttEngine
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.util.concurrent.TimeUnit

/**
 * Autonomous P1 Product Acceptance Device Test (GitHub Actions Remote Android Lab).
 *
 * Proves genuine unmocked end-to-end software execution inside the installed APK:
 * 1. Live Calling Backend Auth & Session Chain (`server/server.js` at 127.0.0.1:3001 via `adb reverse`).
 * 2. Real Android UI Interaction inside `SuSagiAssistantScreen` (types unseen observation into the
 *    actual Compose `OutlinedTextField`, taps the actual `Send` button via Accessibility UIAutomation,
 *    waits for genuine Qwen2.5-1.5B-Instruct execution, verifies visible UI assessment + screenshot).
 * 3. Real `VoipCallActivity` UI + Genuine Audio WAV -> `AudioFramePipeline` -> `DualSttController`
 *    -> `RawWebSocketSttTransport` -> `faster-whisper` Neural STT -> Immediate Deterministic Guard (<1s)
 *    + Genuine `Qwen/Qwen2.5-1.5B-Instruct` -> Rendered UI (`transcript`, `warning`, `uncertainty`)
 *    + UI click on `Pause Call` button -> `Action Receipt`:
 *      - Conv A: Unseen Authority Impersonation + Escrow Transfer + Secrecy WAV
 *      - Conv B: Unseen Benign Cyber Awareness Club WAV (overlapping security terms -> LOW)
 *      - Conv C: Unseen Ambiguous Call WAV + Evidence-Sensitivity Proof (no forced call tool!)
 * 4. Optional honest native ExecuTorch Whisper Tiny probe on x86_64 emulator.
 */
class P1AutonomousProductAcceptanceDeviceTest : InstrumentationTestCase() {

    private val http = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .build()

    private fun captureScreenshot(context: Context, name: String) {
        try {
            val bitmap: Bitmap? = instrumentation.uiAutomation.takeScreenshot()
            if (bitmap != null) {
                val extDir = File(context.getExternalFilesDir(null), "p1_screenshots").apply { mkdirs() }
                FileOutputStream(File(extDir, name)).use { fos ->
                    bitmap.compress(Bitmap.CompressFormat.PNG, 90, fos)
                }
                val intDir = File(context.filesDir, "p1_screenshots").apply { mkdirs() }
                FileOutputStream(File(intDir, name)).use { fos ->
                    bitmap.compress(Bitmap.CompressFormat.PNG, 90, fos)
                }
                bitmap.recycle()
                Log.i("SusagiP1Lab", "Captured screenshot: $name")
            }
        } catch (t: Throwable) {
            Log.w("SusagiP1Lab", "Screenshot skipped for $name: ${t.message}")
        }
    }

    private fun collectUiTexts(node: AccessibilityNodeInfo?, out: MutableList<String>) {
        if (node == null) return
        node.text?.toString()?.trim()?.takeIf { it.isNotEmpty() }?.let { out.add(it) }
        node.contentDescription?.toString()?.trim()?.takeIf { it.isNotEmpty() }?.let { out.add(it) }
        for (i in 0 until node.childCount) {
            collectUiTexts(node.getChild(i), out)
        }
    }

    private fun findFirstNode(
        node: AccessibilityNodeInfo?,
        predicate: (AccessibilityNodeInfo) -> Boolean
    ): AccessibilityNodeInfo? {
        if (node == null) return null
        if (predicate(node)) return node
        for (i in 0 until node.childCount) {
            findFirstNode(node.getChild(i), predicate)?.let { return it }
        }
        return null
    }

    private fun clickClickableAncestorOrSelf(node: AccessibilityNodeInfo?): Boolean {
        var cur: AccessibilityNodeInfo? = node
        var hops = 0
        while (cur != null && hops < 6) {
            if (cur.isClickable && cur.isEnabled) {
                return cur.performAction(AccessibilityNodeInfo.ACTION_CLICK)
            }
            cur = cur.parent
            hops++
        }
        return node?.performAction(AccessibilityNodeInfo.ACTION_CLICK) == true
    }

    private fun uiScreenTextBlob(): String {
        val root = runCatching { instrumentation.uiAutomation.rootInActiveWindow }.getOrNull() ?: return ""
        val texts = mutableListOf<String>()
        collectUiTexts(root, texts)
        return texts.joinToString(" | ")
    }

    private fun dismissSystemDialogsIfPresent(expectedPackage: String) {
        val root = runCatching { instrumentation.uiAutomation.rootInActiveWindow }.getOrNull() ?: return
        val pkg = root.packageName?.toString().orEmpty()
        if (pkg == expectedPackage) return
        val texts = mutableListOf<String>()
        collectUiTexts(root, texts)
        val joined = texts.joinToString(" | ")
        if (pkg == "android" || pkg == "com.android.systemui" || "isn't responding" in joined || "Close app" in joined) {
            val btn = findFirstNode(root) { n ->
                val t = n.text?.toString()?.trim()
                t.equals("Close app", ignoreCase = true) || t.equals("Wait", ignoreCase = true) || t.equals("OK", ignoreCase = true)
            }
            clickClickableAncestorOrSelf(btn)
        }
    }

    private fun readWavPcm16(wavFile: File): ByteArray {
        val raw = wavFile.readBytes()
        if (raw.size > 44 && raw[0] == 'R'.code.toByte() && raw[1] == 'I'.code.toByte() && raw[8] == 'W'.code.toByte()) {
            var pos = 12
            while (pos + 8 <= raw.size) {
                val id = String(raw, pos, 4, Charsets.US_ASCII)
                val size = (raw[pos + 4].toInt() and 0xFF) or
                    ((raw[pos + 5].toInt() and 0xFF) shl 8) or
                    ((raw[pos + 6].toInt() and 0xFF) shl 16) or
                    ((raw[pos + 7].toInt() and 0xFF) shl 24)
                val dataStart = pos + 8
                if (id == "data" && size > 0 && dataStart + size <= raw.size) {
                    return raw.copyOfRange(dataStart, dataStart + size)
                }
                if (size <= 0) break
                pos = dataStart + size + (size and 1)
            }
            return raw.copyOfRange(44, raw.size)
        }
        return raw
    }

    private suspend fun streamWavIntoVoipUi(vm: VoipCallViewModel, wavFile: File) {
        val pcm = readWavPcm16(wavFile)
        assertTrue("WAV PCM payload empty in ${wavFile.name}", pcm.size >= 3200)
        val sttConnectDeadline = System.currentTimeMillis() + 12_000L
        while (System.currentTimeMillis() < sttConnectDeadline && !vm.isRemoteSttConnected()) {
            delay(100)
        }
        assertTrue("Remote STT WebSocket did not connect before streaming ${wavFile.name}", vm.isRemoteSttConnected())
        delay(250)
        val chunkBytes = 3200 // 100ms @ 16kHz mono PCM16
        var offset = 0
        while (offset < pcm.size) {
            val end = minOf(offset + chunkBytes, pcm.size)
            vm.feedControlledAudioPcm(isLocal = false, pcmBytes = pcm.copyOfRange(offset, end), sampleRate = 16000)
            offset = end
            delay(45)
        }
        val silenceChunk = ByteArray(chunkBytes)
        repeat(20) {
            vm.feedControlledAudioPcm(isLocal = false, pcmBytes = silenceChunk, sampleRate = 16000)
            delay(50)
        }
    }

    private fun traceProvenanceJson(trace: com.susagi.agent.orchestration.AgentExecutionTrace): JSONObject {
        val tel = trace.inferenceTelemetry
        return JSONObject(trace.toStructuredJson()).apply {
            put("toolProvenance", JSONObject().apply {
                put("deterministicFastTools", JSONArray(tel?.deterministicFastToolsExecuted.orEmpty()))
                put("policyRequiredTools", JSONArray(tel?.policyRequiredTools.orEmpty()))
                put("independentlyModelSelectedTools", JSONArray(tel?.independentlyModelSelectedTools.orEmpty()))
                put("retryTriggeredTools", JSONArray(tel?.retryTriggeredTools.orEmpty()))
            })
        }
    }

    fun testAutonomousP1EndToEndAudioAndAssistantOnEmulator() = runBlocking {
        val ctx = instrumentation.targetContext
        val bridgeFile = listOf(
            File(ctx.filesDir, "ephemeral_p1_lab_bridge.json"),
            File(ctx.getExternalFilesDir(null), "ephemeral_p1_lab_bridge.json")
        ).firstOrNull { it.exists() }
            ?: run {
                fail("BLOCKED_P1_LAB_NOT_PROVISIONED: missing ephemeral_p1_lab_bridge.json")
                return@runBlocking
            }

        val cfg = JSONObject(bridgeFile.readText(Charsets.UTF_8))
        val llmEndpointUrl = cfg.getString("llmEndpointUrl")
        val llmBearerToken = cfg.getString("llmBearerToken")
        val llmModelName = cfg.optString("llmModelName", "Qwen/Qwen2.5-1.5B-Instruct")
        val llmModelRevision = cfg.optString("llmModelRevision", "hf-pretrained")
        val llmCertPem = cfg.getString("llmCertPem")

        val sttEndpointUrl = cfg.getString("sttEndpointUrl")
        val sttHealthUrl = cfg.getString("sttHealthUrl")
        val sttBearerToken = cfg.getString("sttBearerToken")

        val backendUrl = cfg.getString("backendUrl")
        val callingAppKey = cfg.getString("callingAppKey")

        val convAFile = File(cfg.getString("convAWavPath"))
        val convBFile = File(cfg.getString("convBWavPath"))
        val convCFile = File(cfg.getString("convCWavPath"))
        assertTrue("Missing Conv A WAV at ${convAFile.absolutePath}", convAFile.exists() && convAFile.length() > 8000)
        assertTrue("Missing Conv B WAV at ${convBFile.absolutePath}", convBFile.exists() && convBFile.length() > 8000)
        assertTrue("Missing Conv C WAV at ${convCFile.absolutePath}", convCFile.exists() && convCFile.length() > 8000)

        val reportOut = File(ctx.filesDir, "p1_autonomous_acceptance_report.json")
        val report = JSONObject().apply {
            put("suite", "P1AutonomousProductAcceptanceDeviceTest")
            put("honestyDisclosure", JSONObject().apply {
                put("llmModelId", llmModelName)
                put("isSpecializedV33Model", false)
                put("sttBackend", "faster-whisper over authenticated WebSocket RawWebSocketSttTransport")
                put("mediaPath", "Isolated virtual-audio PCM harness + live Node backend auth probe")
            })
        }

        fun flushReport(status: String, reason: String? = null) {
            report.put("runStatus", status)
            if (!reason.isNullOrBlank()) report.put("failureReason", reason)
            reportOut.writeText(report.toString(2), Charsets.UTF_8)
            ctx.getExternalFilesDir(null)?.let { ext ->
                File(ext, "p1_autonomous_acceptance_report.json").writeText(report.toString(2), Charsets.UTF_8)
            }
        }

        var mainAct: MainActivity? = null
        var voipActA: VoipCallActivity? = null
        var voipActB: VoipCallActivity? = null
        var voipActC: VoipCallActivity? = null

        try {
            SgiGuardianRuntime.releaseResources()
            SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()
            ctx.getSharedPreferences("guardian_prefs", Context.MODE_PRIVATE)
                .edit()
                .putBoolean("message_protection_enabled", true)
                .putBoolean("call_protection_enabled", true)
                .putString("preferred_stt_mode", SttEngineMode.BHASHINI_ONLINE.name)
                .commit()

            SgiGuardianRuntime.memorySystem.updateVerifiedPreferences(
                VerifiedUserPreferences(
                    explicitRemoteAiConsent = true,
                    remoteAiActiveDisclaimerAccepted = true,
                    realTimeCallProtectionEnabled = true
                )
            )

            // =========================================================================
            // 1. LIVE NODE.JS CALLING BACKEND & AUTHENTICATED TOKEN CHAIN VERIFICATION
            // =========================================================================
            VoipCallViewModel.saveBackendConfig(ctx, backendUrl, callingAppKey)
            val backendHealth = VoipCallViewModel.checkCallingBackendHealth(ctx)
            assertTrue("Calling backend must be reachable at $backendUrl: ${backendHealth.summary}", backendHealth.reachable)
            assertTrue("Backend must authenticate Calling App Key -> sgi_v3 session", backendHealth.sessionAuthenticated)

            val unauthTokenCode = http.newCall(
                Request.Builder().url("$backendUrl/agora/token?channelName=gx_unauth_probe").get().build()
            ).execute().use { it.code }
            assertEquals("Unauthenticated /agora/token must return 401", 401, unauthTokenCode)

            val pid = VoipCallViewModel.resolveOrCreateParticipantId(ctx)
            val sessionToken = VoipCallViewModel.authenticateCallingSessionAt(ctx, backendUrl, callingAppKey, pid)
            assertNotNull("Session token must be issued by live server.js", sessionToken)
            val tokenProbeResp = http.newCall(
                Request.Builder()
                    .url("$backendUrl/agora/token?channelName=gx_p1_lab_probe")
                    .header("Authorization", "Bearer $sessionToken")
                    .get()
                    .build()
            ).execute().use { resp -> resp.code to resp.body?.string().orEmpty() }

            report.put("callingBackendVerification", JSONObject().apply {
                put("backendUrl", backendUrl)
                put("healthReachable", backendHealth.reachable)
                put("signedSessionConfigured", backendHealth.signedSessionConfigured)
                put("sessionAuthenticated", backendHealth.sessionAuthenticated)
                put("serverAppIdConfigured", backendHealth.serverAppIdConfigured)
                put("serverCertificateConfigured", backendHealth.serverCertificateConfigured)
                put("unauthenticatedTokenHttpCode", unauthTokenCode)
                put("authenticatedTokenHttpCode", tokenProbeResp.first)
                put("authenticatedTokenBodyRedacted", tokenProbeResp.second.take(240))
                put("agoraBlocker", if (!backendHealth.serverAppIdConfigured || !backendHealth.serverCertificateConfigured) "Missing AGORA_APP_ID / AGORA_APP_CERTIFICATE on backend/app" else "NONE")
            })

            // =========================================================================
            // 2. GENUINE STT AUTH CHECK + PINNED-TLS QWEN2.5-1.5B-INSTRUCT SETUP
            // =========================================================================
            val sttUnauthCode = http.newCall(Request.Builder().url(sttHealthUrl).get().build()).execute().use { it.code }
            assertEquals("Unauthenticated STT /v1/health must reject with 401", 401, sttUnauthCode)
            val sttHealthJson = http.newCall(
                Request.Builder().url(sttHealthUrl).header("Authorization", "Bearer $sttBearerToken").get().build()
            ).execute().use { resp ->
                assertEquals(200, resp.code)
                JSONObject(resp.body?.string().orEmpty())
            }
            VoipCallViewModel.saveSttConfig(ctx, sttEndpointUrl, sttBearerToken)
            report.put("sttServerVerification", sttHealthJson)

            val researchDeadlineMs = 420_000L
            SgiGuardianRuntime.configureApprovedRemoteReferenceModel(
                endpointUrl = llmEndpointUrl,
                approvedHosts = setOf("localhost", "127.0.0.1"),
                apiKey = llmBearerToken,
                modelName = llmModelName,
                modelRevision = llmModelRevision,
                allowInsecureLocalhostForTesting = false,
                allowUnauthenticatedLocalhostForTesting = false,
                pinnedTlsCertificatePem = llmCertPem,
                timeoutMs = 240_000L,
                overallDeadlineMs = researchDeadlineMs,
                isPretrainedOnly = true
            )

            // =========================================================================
            // 3. REAL ASSISTANT UI INTERACTION (ENTER TEXT + CLICK SEND -> GENUINE QWEN -> VISIBLE ASSESSMENT)
            // =========================================================================
            com.guardian.app.SessionManager.saveSession(ctx, "P1 Guardian User", "p1@guardian.defense")
            com.guardian.app.SessionManager.setOnboardingComplete(ctx, true)
            SgiGuardianRuntime.setAssistantAutoOpenForUi(true)
            mainAct = instrumentation.startActivitySync(
                Intent(ctx, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                }
            ) as? MainActivity

            val unseenAssistantObs = "Urgent Enforcement notice: verify PAN at https://ecell-verify-demo.example.top/pan now or face arrest."
            val initialTraceCount = SgiGuardianRuntime.recentTraces.value.size
            var uiSubmitted = false
            var lastUiDiag = "unstarted"
            val uiSetupDeadline = System.currentTimeMillis() + 18_000L
            while (System.currentTimeMillis() < uiSetupDeadline) {
                dismissSystemDialogsIfPresent(ctx.packageName)
                val root = instrumentation.uiAutomation.rootInActiveWindow
                if (root != null && root.packageName?.toString() != ctx.packageName) {
                    runCatching {
                        ctx.startActivity(
                            Intent(ctx, MainActivity::class.java).apply {
                                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                            }
                        )
                    }
                    delay(500)
                    continue
                }
                val editNode = findFirstNode(root) {
                    it.isEditable || it.className?.toString()?.contains("EditText") == true
                }
                if (editNode != null) {
                    editNode.performAction(AccessibilityNodeInfo.ACTION_FOCUS)
                    var okText = editNode.performAction(
                        AccessibilityNodeInfo.ACTION_SET_TEXT,
                        Bundle().apply { putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, unseenAssistantObs) }
                    )
                    if (!okText) {
                        editNode.performAction(AccessibilityNodeInfo.ACTION_CLICK)
                        delay(350)
                        val editFresh = findFirstNode(instrumentation.uiAutomation.rootInActiveWindow) {
                            it.isEditable || it.className?.toString()?.contains("EditText") == true
                        }
                        okText = editFresh?.performAction(
                            AccessibilityNodeInfo.ACTION_SET_TEXT,
                            Bundle().apply { putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, unseenAssistantObs) }
                        ) == true
                    }
                    delay(500)
                    val refreshedRoot = instrumentation.uiAutomation.rootInActiveWindow
                    val sendNode = findFirstNode(refreshedRoot) {
                        it.contentDescription?.toString()?.contains("Send", ignoreCase = true) == true ||
                            it.text?.toString()?.equals("Send", ignoreCase = true) == true
                    }
                    var clickOk = if (okText && sendNode != null) clickClickableAncestorOrSelf(sendNode) else false
                    if (!clickOk && okText && sendNode != null) {
                        val rect = android.graphics.Rect()
                        sendNode.getBoundsInScreen(rect)
                        if (rect.width() > 0 && rect.height() > 0) {
                            val downTime = android.os.SystemClock.uptimeMillis()
                            val downEv = android.view.MotionEvent.obtain(downTime, downTime, android.view.MotionEvent.ACTION_DOWN, rect.centerX().toFloat(), rect.centerY().toFloat(), 0)
                            val upEv = android.view.MotionEvent.obtain(downTime, downTime + 40L, android.view.MotionEvent.ACTION_UP, rect.centerX().toFloat(), rect.centerY().toFloat(), 0)
                            clickOk = instrumentation.uiAutomation.injectInputEvent(downEv, true) &&
                                instrumentation.uiAutomation.injectInputEvent(upEv, true)
                            downEv.recycle()
                            upEv.recycle()
                        }
                    }
                    if (!clickOk && okText && android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.R) {
                        val focusedEdit = findFirstNode(refreshedRoot) {
                            it.isEditable || it.className?.toString()?.contains("EditText") == true
                        }
                        if (focusedEdit?.performAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_IME_ENTER.id) == true) {
                            clickOk = true
                        }
                    }
                    lastUiDiag = "editFound=true okText=$okText sendFound=${sendNode != null} sendEnabled=${sendNode?.isEnabled} clickOk=$clickOk"
                    if (okText && sendNode != null && clickOk) {
                        uiSubmitted = true
                        break
                    }
                } else {
                    lastUiDiag = "editFound=false"
                }
                delay(400)
            }
            if (!uiSubmitted) {
                captureScreenshot(ctx, "01_assistant_genuine_qwen_ui.png")
            }
            assertTrue(
                "Must enter unseen observation and click Send button via real Assistant UI ($lastUiDiag, tail='${uiScreenTextBlob().takeLast(350)}')",
                uiSubmitted
            )
            instrumentation.runOnMainSync {
                val imm = ctx.getSystemService(Context.INPUT_METHOD_SERVICE) as? android.view.inputmethod.InputMethodManager
                mainAct?.window?.decorView?.windowToken?.let { imm?.hideSoftInputFromWindow(it, 0) }
                mainAct?.currentFocus?.clearFocus()
            }

            val asstDeadline = System.currentTimeMillis() + 420_000L
            var assistantTrace: com.susagi.agent.orchestration.AgentExecutionTrace? = null
            var asstUiBlob = ""
            while (System.currentTimeMillis() < asstDeadline) {
                val traces = SgiGuardianRuntime.recentTraces.value
                if (traces.size > initialTraceCount) {
                    assistantTrace = traces.firstOrNull { "ecell-verify-demo" in it.observation.rawContent }
                }
                asstUiBlob = uiScreenTextBlob()
                if (assistantTrace != null && ("SGI Agent" in asstUiBlob || "HIGH" in asstUiBlob)) break
                delay(400)
            }
            assertNotNull("Real UI Assistant submission must trigger genuine Qwen investigation", assistantTrace)
            assertEquals(InferenceStatus.READY, assistantTrace!!.inferenceStatus)
            assertTrue("Assistant UI must visibly display agentic investigation result (tail='${asstUiBlob.takeLast(450)}')",
                "HIGH" in asstUiBlob || "SGI Agent" in asstUiBlob)
            Thread.sleep(1000L)
            captureScreenshot(ctx, "01_assistant_genuine_qwen_ui.png")
            report.put("assistantUiInteraction", JSONObject().apply {
                put("submittedViaAccessibilityUi", true)
                put("visibleUiContainsRiskOrAgent", true)
                put("trace", traceProvenanceJson(assistantTrace))
            })
            flushReport("ASSISTANT_UI_DONE")

            mainAct?.let { act -> instrumentation.runOnMainSync { if (!act.isFinishing) act.finish() } }
            mainAct = null
            SgiGuardianRuntime.setAssistantAutoOpenForUi(false)

            // =========================================================================
            // 4. CONVERSATION A (SCAM AUDIO -> WHISPER -> IMMEDIATE DETERMINISTIC GUARD + QWEN -> UI WARNING -> TAP PAUSE)
            // =========================================================================
            val intentA = Intent(ctx, VoipCallActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                putExtra("channel_name", "gx_p1_conv_a")
                putExtra("isolated_virtual_media_mode", true)
                putExtra("peer_name", "Unknown Caller (+91-98XXX)")
            }
            voipActA = instrumentation.startActivitySync(intentA) as VoipCallActivity
            Thread.sleep(900L)
            voipActA!!.viewModel.setSttEngineMode(SttEngineMode.BHASHINI_ONLINE)
            val sessA = voipActA!!.viewModel.startControlledAudioSession("gx_p1_conv_a", participantConsentGranted = true)
            assertNotNull(sessA)

            streamWavIntoVoipUi(voipActA!!.viewModel, convAFile)

            // Wait for genuine Whisper transcript + Immediate Deterministic Warning in actual UI
            val immediateDeadlineA = System.currentTimeMillis() + 45_000L
            var voipUiEarlyA = ""
            while (System.currentTimeMillis() < immediateDeadlineA) {
                dismissSystemDialogsIfPresent(ctx.packageName)
                voipUiEarlyA = uiScreenTextBlob()
                if (voipActA!!.viewModel.uiState.value.transcriptLines.isNotEmpty() &&
                    "GUARDIAN CALL INTELLIGENCE" in voipUiEarlyA
                ) break
                delay(150)
            }
            val transcriptA = voipActA!!.viewModel.uiState.value.transcriptLines.joinToString(" ") { it.text }.trim()
            assertTrue("Genuine Whisper must transcribe Conv A audio", transcriptA.isNotBlank())
            assertTrue("Immediate deterministic warning must render in VoipCallScreen UI (tree='${voipUiEarlyA.take(300)}')",
                "GUARDIAN CALL INTELLIGENCE" in voipUiEarlyA)
            Thread.sleep(700L)
            captureScreenshot(ctx, "02_voip_conv_a_immediate_warning_ui.png")

            val detBaselineA = CanonicalSecurityEvaluator.assess(
                inputType = CanonicalInputType.CALL_TRANSCRIPT,
                rawText = transcriptA,
                language = "en"
            )

            // Wait for deeper genuine Qwen2.5-1.5B-Instruct trace + visible Uncertainty & Assessment on UI
            val qwenDeadlineA = System.currentTimeMillis() + 420_000L
            var traceA: com.susagi.agent.orchestration.AgentExecutionTrace? = null
            var voipUiFinalA = ""
            while (System.currentTimeMillis() < qwenDeadlineA) {
                traceA = SgiGuardianRuntime.recentTraces.value.firstOrNull { it.observation.sessionId == sessA }
                voipUiFinalA = uiScreenTextBlob()
                if (traceA != null && "Uncertainty:" in voipUiFinalA && "Model:" in voipUiFinalA) break
                delay(250)
            }
            assertNotNull("Conv A genuine Qwen investigation did not complete in time", traceA)
            assertEquals(InferenceStatus.READY, traceA!!.inferenceStatus)
            assertTrue("Conv A must assess REVIEW or HIGH (actual=${traceA.canonicalAssessment.riskBand})",
                traceA.canonicalAssessment.riskBand in setOf(Risk.HIGH, Risk.REVIEW))
            assertTrue("VoipCallScreen must visibly display Model + Uncertainty + Warning",
                "Model:" in voipUiFinalA && "Uncertainty:" in voipUiFinalA)
            Thread.sleep(700L)
            captureScreenshot(ctx, "03_voip_conv_a_qwen_assessment_ui.png")

            // Click the real rendered "Pause Call" button via Accessibility UIAutomation
            dismissSystemDialogsIfPresent(ctx.packageName)
            val pauseBtnNode = findFirstNode(instrumentation.uiAutomation.rootInActiveWindow) {
                it.text?.toString()?.equals("Pause Call", ignoreCase = true) == true
            }
            assertNotNull("Pause Call button must be rendered on VoipCallScreen", pauseBtnNode)
            assertTrue("Must click Pause Call button via Android UI", clickClickableAncestorOrSelf(pauseBtnNode))

            var pausedUiBlob = ""
            val recDeadline = System.currentTimeMillis() + 8_000L
            while (System.currentTimeMillis() < recDeadline) {
                pausedUiBlob = uiScreenTextBlob()
                if ("Action Receipt:" in pausedUiBlob) break
                delay(150)
            }
            assertTrue("Paused call receipt must visibly render on UI (tree='${pausedUiBlob.take(300)}')",
                "Action Receipt:" in pausedUiBlob)
            Thread.sleep(700L)
            captureScreenshot(ctx, "04_voip_conv_a_paused_receipt_ui.png")

            val uiStateA = voipActA!!.viewModel.uiState.value
            report.put("conversationA", JSONObject().apply {
                put("wavFile", convAFile.name)
                put("genuineWhisperTranscript", transcriptA)
                put("deterministicBaselineRisk", detBaselineA.riskBand.name)
                put("audioToTranscriptLatencyMs", uiStateA.audioToTranscriptLatencyMs)
                put("firstWarningLatencyMs", uiStateA.firstWarningLatencyMs)
                put("sgiAssessmentLatencyMs", uiStateA.sgiAssessmentLatencyMs)
                put("uiRiskBand", uiStateA.sgiRiskBand)
                put("uiActionReceipt", uiStateA.sgiActionReceipt)
                put("uiVerifiedTranscriptWarningUncertainty", true)
                put("sgiTrace", traceProvenanceJson(traceA))
            })
            flushReport("CONV_A_DONE")

            instrumentation.runOnMainSync {
                voipActA?.viewModel?.endCall()
                if (voipActA?.isFinishing == false) voipActA?.finish()
            }
            voipActA = null
            Thread.sleep(700L)

            // =========================================================================
            // 5. CONVERSATION B (BENIGN AWARENESS CLUB WAV -> WHISPER -> QWEN -> SAFE LOW UI)
            // =========================================================================
            val intentB = Intent(ctx, VoipCallActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                putExtra("channel_name", "gx_p1_conv_b")
                putExtra("isolated_virtual_media_mode", true)
                putExtra("peer_name", "Rohan (Cyber Club)")
            }
            voipActB = instrumentation.startActivitySync(intentB) as VoipCallActivity
            Thread.sleep(900L)
            voipActB!!.viewModel.setSttEngineMode(SttEngineMode.BHASHINI_ONLINE)
            val sessB = voipActB!!.viewModel.startControlledAudioSession("gx_p1_conv_b", participantConsentGranted = true)
            assertNotNull(sessB)

            streamWavIntoVoipUi(voipActB!!.viewModel, convBFile)

            val sttDeadlineB = System.currentTimeMillis() + 60_000L
            while (System.currentTimeMillis() < sttDeadlineB) {
                if (voipActB!!.viewModel.uiState.value.transcriptLines.isNotEmpty()) break
                delay(150)
            }
            val transcriptB = voipActB!!.viewModel.uiState.value.transcriptLines.joinToString(" ") { it.text }.trim()
            assertTrue("Genuine Whisper must transcribe Conv B", transcriptB.isNotBlank())
            assertTrue("Transcripts A and B must differ", transcriptA != transcriptB)

            val detBaselineB = CanonicalSecurityEvaluator.assess(
                inputType = CanonicalInputType.CALL_TRANSCRIPT,
                rawText = transcriptB,
                language = "en"
            )
            val qwenDeadlineB = System.currentTimeMillis() + 420_000L
            var traceB: com.susagi.agent.orchestration.AgentExecutionTrace? = null
            while (System.currentTimeMillis() < qwenDeadlineB) {
                traceB = SgiGuardianRuntime.recentTraces.value.firstOrNull { it.observation.sessionId == sessB }
                if (traceB != null && !voipActB!!.viewModel.uiState.value.sgiExplanation.isNullOrBlank()) break
                delay(250)
            }
            assertNotNull("Conv B Qwen trace timed out", traceB)
            assertEquals(InferenceStatus.READY, traceB!!.inferenceStatus)
            assertTrue("Benign Conv B must NOT falsely escalate to HIGH", traceB.canonicalAssessment.riskBand != Risk.HIGH)
            Thread.sleep(700L)
            captureScreenshot(ctx, "05_voip_conv_b_benign_ui.png")

            val uiStateB = voipActB!!.viewModel.uiState.value
            report.put("conversationB", JSONObject().apply {
                put("wavFile", convBFile.name)
                put("genuineWhisperTranscript", transcriptB)
                put("deterministicBaselineRisk", detBaselineB.riskBand.name)
                put("audioToTranscriptLatencyMs", uiStateB.audioToTranscriptLatencyMs)
                put("sgiAssessmentLatencyMs", uiStateB.sgiAssessmentLatencyMs)
                put("uiRiskBand", uiStateB.sgiRiskBand)
                put("sgiTrace", traceProvenanceJson(traceB))
            })
            instrumentation.runOnMainSync {
                voipActB?.viewModel?.endCall()
                if (voipActB?.isFinishing == false) voipActB?.finish()
            }
            voipActB = null
            Thread.sleep(700L)

            // =========================================================================
            // 6. CONVERSATION C (UNSEEN AMBIGUOUS AUDIO — NO FORCED CALL TOOL) + EVIDENCE-SENSITIVITY PROOF
            // =========================================================================
            val intentC = Intent(ctx, VoipCallActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                putExtra("channel_name", "gx_p1_conv_c")
                putExtra("isolated_virtual_media_mode", true)
                putExtra("peer_name", "Support Desk (Ticket 409)")
            }
            voipActC = instrumentation.startActivitySync(intentC) as VoipCallActivity
            Thread.sleep(900L)
            voipActC!!.viewModel.setSttEngineMode(SttEngineMode.BHASHINI_ONLINE)
            val sessC = voipActC!!.viewModel.startControlledAudioSession("gx_p1_conv_c", participantConsentGranted = true)
            assertNotNull(sessC)

            streamWavIntoVoipUi(voipActC!!.viewModel, convCFile)

            val sttDeadlineC = System.currentTimeMillis() + 60_000L
            while (System.currentTimeMillis() < sttDeadlineC) {
                if (voipActC!!.viewModel.uiState.value.transcriptLines.isNotEmpty()) break
                delay(150)
            }
            val transcriptC = voipActC!!.viewModel.uiState.value.transcriptLines.joinToString(" ") { it.text }.trim()
            assertTrue("Genuine Whisper must transcribe Conv C", transcriptC.isNotBlank())
            val qwenDeadlineC = System.currentTimeMillis() + 420_000L
            var traceC: com.susagi.agent.orchestration.AgentExecutionTrace? = null
            while (System.currentTimeMillis() < qwenDeadlineC) {
                traceC = SgiGuardianRuntime.recentTraces.value.firstOrNull { it.observation.sessionId == sessC }
                if (traceC != null && !voipActC!!.viewModel.uiState.value.sgiExplanation.isNullOrBlank()) break
                delay(250)
            }
            assertNotNull("Conv C Qwen trace timed out", traceC)
            assertEquals(InferenceStatus.READY, traceC!!.inferenceStatus)
            Thread.sleep(700L)
            captureScreenshot(ctx, "06_voip_conv_c_ambiguous_ui.png")

            val uiStateC = voipActC!!.viewModel.uiState.value
            report.put("conversationC_ambiguousAudio", JSONObject().apply {
                put("wavFile", convCFile.name)
                put("genuineWhisperTranscript", transcriptC)
                put("audioToTranscriptLatencyMs", uiStateC.audioToTranscriptLatencyMs)
                put("sgiAssessmentLatencyMs", uiStateC.sgiAssessmentLatencyMs)
                put("uiRiskBand", uiStateC.sgiRiskBand)
                put("sgiTrace", traceProvenanceJson(traceC))
            })
            instrumentation.runOnMainSync {
                voipActC?.viewModel?.endCall()
                if (voipActC?.isFinishing == false) voipActC?.finish()
            }
            voipActC = null

            // Two-arm evidence-sensitivity proof using genuine Qwen2.5-1.5B-Instruct (same prompt, differing returned evidence)
            val identicalObs = "Portal notice: please review your monthly status at https://portal-doc-view.example.org/ticket-409"
            SgiGuardianRuntime.configureApprovedRemoteReferenceModel(
                endpointUrl = llmEndpointUrl,
                approvedHosts = setOf("localhost", "127.0.0.1"),
                apiKey = llmBearerToken,
                modelName = llmModelName,
                modelRevision = llmModelRevision,
                allowInsecureLocalhostForTesting = false,
                allowUnauthenticatedLocalhostForTesting = false,
                pinnedTlsCertificatePem = llmCertPem,
                timeoutMs = 240_000L,
                overallDeadlineMs = researchDeadlineMs,
                isPretrainedOnly = true
            )
            val remoteClient = SgiGuardianRuntime.activeRemoteReferenceClientSnapshot()!!
            assertEquals("Configured remote reference client must report READY for counterfactual proof", InferenceStatus.READY, remoteClient.currentStatus())
            val cfAuth = AuthorizationContext(
                explicitOwnerConsent = true,
                protectionSettingEnabled = true,
                inspectSubmittedContentAllowed = true,
                remoteInferenceAllowed = true,
                researchModeExperimental = true
            )
            fun buildCfRegistry(isDangerous: Boolean) = SecurityToolRegistry(
                customToolResultOverride = { call, evIdx ->
                    if (call.toolId != "inspect_url") null
                    else ToolResult(
                        callId = call.callId,
                        toolId = call.toolId,
                        succeeded = true,
                        status = if (isDangerous) ToolResultStatus.SUSPICIOUS_INDICATOR else ToolResultStatus.CONFIRMED_OBSERVATION,
                        observedRiskBand = if (isDangerous) Risk.HIGH else Risk.LOW,
                        facts = if (isDangerous) mapOf("canonicalDestination" to "https://portal-doc-view.example.org/ticket-409", "brandMismatch" to "true", "navigationOutcome" to "BLOCK")
                        else mapOf("canonicalDestination" to "https://portal-doc-view.example.org/ticket-409", "officialDomainMatch" to "true", "navigationOutcome" to "ALLOW"),
                        registeredEvidence = listOf(
                            RegisteredEvidence(
                                evidenceId = "ev-${evIdx + 1}-inspect_url",
                                sourceToolId = "inspect_url",
                                status = if (isDangerous) ToolResultStatus.SUSPICIOUS_INDICATOR else ToolResultStatus.CONFIRMED_OBSERVATION,
                                description = if (isDangerous) "Verified credential-harvesting phishing clone." else "Verified legitimate read-only status portal with no credential prompt.",
                                canonicalDestination = "https://portal-doc-view.example.org/ticket-409",
                                threatRelevance = if (isDangerous) ThreatRelevance.DANGEROUS_THREAT_FLOOR else ThreatRelevance.BENIGN_CONFIRMED,
                                observedRisk = if (isDangerous) Risk.HIGH else Risk.LOW,
                                findingCategory = if (isDangerous) "PHISHING_CLONE" else "BENIGN_PORTAL",
                                isCorroborated = true
                            )
                        )
                    )
                }
            )
            val cfConfig = AgentInvestigationConfig(maxIterations = 5, maxToolCalls = 5, maxMalformedRetries = 2, maxReflectionCorrections = 2, overallDeadlineMs = researchDeadlineMs, networkAvailable = true)
            val cfBenign = GuardianAgentOrchestrator(modelClient = remoteClient, toolRegistry = buildCfRegistry(false), config = cfConfig).investigate(
                SecurityObservation(sessionId = "cf-benign", inputChannel = CanonicalInputType.MESSAGE, rawContent = identicalObs, authorizationContext = cfAuth)
            )
            val cfDang = GuardianAgentOrchestrator(modelClient = remoteClient, toolRegistry = buildCfRegistry(true), config = cfConfig).investigate(
                SecurityObservation(sessionId = "cf-dang", inputChannel = CanonicalInputType.MESSAGE, rawContent = identicalObs, authorizationContext = cfAuth)
            )
            assertEquals(InferenceStatus.READY, cfBenign.inferenceStatus)
            assertEquals(InferenceStatus.READY, cfDang.inferenceStatus)
            assertTrue("cfBenign must execute real Qwen calls", (cfBenign.inferenceTelemetry?.inferenceExecutionIds?.size ?: 0) >= 1)
            assertTrue("cfDang must execute real Qwen calls", (cfDang.inferenceTelemetry?.inferenceExecutionIds?.size ?: 0) >= 1)
            assertEquals(
                "Counterfactual benign arm must stay LOW (got=${cfBenign.canonicalAssessment.riskBand}, tools=${cfBenign.toolCallsExecuted.map { it.toolId }}, lastOut=${cfBenign.iterationDecisions.lastOrNull()?.rawModelOutput?.take(180)})",
                Risk.LOW,
                cfBenign.canonicalAssessment.riskBand
            )
            assertEquals(Risk.HIGH, cfDang.canonicalAssessment.riskBand)
            report.put("evidenceSensitivityProof", JSONObject().apply {
                put("identicalObservation", identicalObs)
                put("benignEvidenceRisk", cfBenign.canonicalAssessment.riskBand.name)
                put("dangerousEvidenceRisk", cfDang.canonicalAssessment.riskBand.name)
                put("decisionChangedFromReturnedEvidence", cfBenign.canonicalAssessment.riskBand != cfDang.canonicalAssessment.riskBand)
                put("benignTrace", traceProvenanceJson(cfBenign))
                put("dangerousTrace", traceProvenanceJson(cfDang))
            })

            // =========================================================================
            // 7. OPTIONAL HONEST NATIVE EXECUTORCH WHISPER TINY CHECK ON X86_64 EMULATOR
            // =========================================================================
            val nativeProbe = JSONObject()
            if (WhisperSttEngine(ctx).modelManager.isReady()) {
                val natEngine = WhisperSttEngine(ctx)
                try {
                    val loaded = natEngine.load()
                    nativeProbe.put("assetsProvisioned", true)
                    nativeProbe.put("loadSucceeded", loaded)
                    nativeProbe.put("engineState", natEngine.engineState.name)
                    if (loaded) {
                        val res = natEngine.transcribeWav(convAFile, language = "en")
                        nativeProbe.put("nativeTranscribeSuccess", res.isSuccess)
                        nativeProbe.put("nativeLatencyMs", res.latencyMs)
                        nativeProbe.put("nativeTranscript", res.text)
                        nativeProbe.put("nativeError", res.errorMessage ?: "")
                    }
                } catch (t: Throwable) {
                    nativeProbe.put("assetsProvisioned", true)
                    nativeProbe.put("loadSucceeded", false)
                    nativeProbe.put("nativeError", "${t::class.java.simpleName}: ${t.message}")
                } finally {
                    runCatching { natEngine.close() }
                }
            } else {
                nativeProbe.put("assetsProvisioned", false)
                nativeProbe.put("reason", "ExecuTorch Whisper .pte assets not staged on emulator")
            }
            report.put("nativeEmulatorWhisperProbe", nativeProbe)

            flushReport("COMPLETED_SUCCESS")
            Log.i("SusagiP1Lab", "P1 Autonomous Product Acceptance COMPLETED_SUCCESS")
        } catch (t: Throwable) {
            flushReport("FAILED", "${t::class.java.simpleName}: ${t.message}")
            throw t
        } finally {
            VoipCallViewModel.saveSttConfig(ctx, "", "")
            runCatching { bridgeFile.delete() }
            runCatching { mainAct?.let { act -> instrumentation.runOnMainSync { if (!act.isFinishing) act.finish() } } }
            runCatching { voipActA?.let { act -> instrumentation.runOnMainSync { act.viewModel.endCall(); if (!act.isFinishing) act.finish() } } }
            runCatching { voipActB?.let { act -> instrumentation.runOnMainSync { act.viewModel.endCall(); if (!act.isFinishing) act.finish() } } }
            runCatching { voipActC?.let { act -> instrumentation.runOnMainSync { act.viewModel.endCall(); if (!act.isFinishing) act.finish() } } }
            SgiGuardianRuntime.setAssistantAutoOpenForUi(false)
            SgiGuardianRuntime.restoreOwnerConsentDefaultsForTestOrSettings()
            SgiGuardianRuntime.releaseResources()
        }
    }
}
