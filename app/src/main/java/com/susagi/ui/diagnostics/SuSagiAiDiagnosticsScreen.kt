package com.susagi.ui.diagnostics

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.MediaRecorder
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.HourglassTop
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.susagi.agent.orchestration.SgiGuardianRuntime
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import com.guardian.app.ui.theme.GxBase
import com.guardian.app.ui.theme.GxBorder
import com.guardian.app.ui.theme.GxDanger
import com.guardian.app.ui.theme.GxDangerSoft
import com.guardian.app.ui.theme.GxPrimary
import com.guardian.app.ui.theme.GxPrimarySoft
import com.guardian.app.ui.theme.GxSafe
import com.guardian.app.ui.theme.GxSafeSoft
import com.guardian.app.ui.theme.GxShapeLg
import com.guardian.app.ui.theme.GxShapeMd
import com.guardian.app.ui.theme.GxShapePill
import com.guardian.app.ui.theme.GxShapeSm
import com.guardian.app.ui.theme.GxSurface
import com.guardian.app.ui.theme.GxSurfaceAlt
import com.guardian.app.ui.theme.GxTextHi
import com.guardian.app.ui.theme.GxTextLo
import com.guardian.app.ui.theme.GxTextMid
import com.guardian.app.ui.theme.GxWarning
import com.guardian.app.ui.theme.GxWarningSoft
import com.susagi.edgeai.ConversationManager
import com.susagi.edgeai.DiagnosticReport
import com.susagi.edgeai.DiagnosticStepId
import com.susagi.edgeai.DiagnosticStepResult
import com.susagi.edgeai.DiagnosticStepStatus
import com.susagi.edgeai.ExecuTorchLlamaEngine
import com.susagi.edgeai.ModelManager
import com.susagi.edgeai.SuSagiAiDiagnosticsRunner
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean

/**
 * SuSagi AI Diagnostics Screen
 *
 * Implements Directive 54 Phase 4 & Phase 14:
 * Developer-accessible diagnostics inspecting the genuine state of the ExecuTorch runtime.
 * Evaluates all 10 diagnostic steps, displays precise error codes, and provides sanitized export.
 */
@Composable
fun SuSagiAiDiagnosticsScreen(
    onBack: () -> Unit,
    onOpenModelManager: () -> Unit
) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()

    val modelManager = remember { SgiGuardianRuntime.getModelManager(ctx) }
    val llamaEngine = remember { SgiGuardianRuntime.getLlamaEngine(ctx) }
    val runtimeStatus by SgiGuardianRuntime.runtimeStatus.collectAsState()
    val layeredTelemetry by SgiGuardianRuntime.layeredTelemetry.collectAsState()
    val conversationManager = remember { ConversationManager() }
    val runner = remember { SuSagiAiDiagnosticsRunner(ctx, modelManager, llamaEngine, conversationManager) }

    var isRunning by remember { mutableStateOf(false) }
    var currentReport by remember { mutableStateOf<DiagnosticReport?>(null) }
    var stepResults by remember {
        mutableStateOf<Map<DiagnosticStepId, DiagnosticStepResult>>(
            DiagnosticStepId.values().associateWith { id ->
                DiagnosticStepResult(
                    stepId = id,
                    title = id.title,
                    status = DiagnosticStepStatus.PENDING,
                    details = "Pending execution. Tap 'Run AI Diagnostics' to verify."
                )
            }
        )
    }

    val hardwareSummary = remember { modelManager.getHardwareSummary() }

    var isRecordingMic by remember { mutableStateOf(false) }
    var micLanguageCode by remember { mutableStateOf("hi") }
    var micPresetLabel by remember { mutableStateOf("Hinglish OTP") }
    var expectedMicPhrase by remember { mutableStateOf("Sir aapka KYC pending hai account unblock karne ke liye OTP share karo") }
    var micWhisperResult by remember { mutableStateOf<String?>(null) }
    var recordingJob by remember { mutableStateOf<Job?>(null) }
    val cancelMicFlag = remember { AtomicBoolean(false) }
    var isRunningFixtures by remember { mutableStateOf(false) }
    var fixturesSuiteOutput by remember { mutableStateOf<String?>(null) }
    var isRunningDemo by remember { mutableStateOf(false) }
    var demoSuiteOutput by remember { mutableStateOf<String?>(null) }
    val connectivityStateLabel = remember(currentReport) { runner.probeConnectivityState() }

    fun cancelOfflineMicRecording() {
        cancelMicFlag.set(true)
        recordingJob?.cancel()
        recordingJob = null
        isRecordingMic = false
        micWhisperResult = "Recording cancelled by user; audio buffer discarded (0 files saved)."
    }

    fun captureAndTranscribeOfflineMic() {
        if (isRecordingMic) return
        val granted = ContextCompat.checkSelfPermission(ctx, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
        if (!granted) {
            micWhisperResult = "Microphone permission required. Tap Record again and grant RECORD_AUDIO."
            return
        }
        cancelMicFlag.set(false)
        isRecordingMic = true
        micWhisperResult = "Recording 4s 16kHz mono PCM ($micPresetLabel / lang=$micLanguageCode)... Speak clearly or tap Cancel."
        recordingJob = scope.launch {
            try {
                val summary = withContext(Dispatchers.IO) {
                    val whisper = com.susagi.stt.whisper.WhisperSttEngine.getInstance(ctx)
                    if (!whisper.isReady && !whisper.load()) {
                        return@withContext "BLOCKED: Whisper Small INT8 weights not provisioned. Open Model Manager -> Tier 3 to download (SpeechRecognizer substitution disabled)."
                    }
                    val sampleRate = 16000
                    val minBuf = AudioRecord.getMinBufferSize(sampleRate, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT).coerceAtLeast(sampleRate * 2)
                    val recorder = AudioRecord(MediaRecorder.AudioSource.VOICE_RECOGNITION, sampleRate, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT, minBuf)
                    if (recorder.state != AudioRecord.STATE_INITIALIZED) {
                        runCatching { recorder.release() }
                        return@withContext "Microphone initialization failed (AudioRecord not initialized)."
                    }
                    val out = java.io.ByteArrayOutputStream()
                    val buf = ByteArray(4096)
                    try {
                        recorder.startRecording()
                        val deadline = System.currentTimeMillis() + 4000L
                        while (System.currentTimeMillis() < deadline && isActive && !cancelMicFlag.get()) {
                            val n = recorder.read(buf, 0, buf.size)
                            if (n > 0) out.write(buf, 0, n)
                        }
                    } finally {
                        runCatching { recorder.stop() }
                        runCatching { recorder.release() }
                    }
                    if (!isActive || cancelMicFlag.get()) {
                        out.reset()
                        return@withContext "Recording cancelled; captured buffer released without persisting."
                    }
                    val pcm = out.toByteArray()
                    out.reset()
                    val stt = whisper.transcribePcm(pcm, sampleRate = sampleRate, language = micLanguageCode)
                    if (!stt.isSuccess && stt.text.isBlank()) {
                        return@withContext "Whisper error: ${stt.errorMessage ?: "empty_output"} (Audio not persisted)"
                    }
                    val transcript = stt.text.trim()
                    val expected = expectedMicPhrase.trim()
                    val werText = if (expected.isNotEmpty() && transcript.isNotEmpty()) {
                        val wer = runner.computeWordErrorRate(expected, transcript)
                        val cer = runner.computeCharErrorRate(expected, transcript)
                        " | WER=${"%.2f".format(wer)} CER=${"%.2f".format(cer)}"
                    } else ""
                    val sgiSummary = if (transcript.isNotBlank()) {
                        val h = SgiGuardianRuntime.realTimeCoordinator.evaluateLayeredNonBlocking(
                            context = ctx,
                            moduleKey = "offline_mic_test",
                            triggerType = com.susagi.agent.orchestration.ProactiveTriggerType.TRANSCRIPT_EVENT,
                            inputChannel = com.susagi.intelligence.CanonicalInputType.CALL_TRANSCRIPT,
                            rawContent = transcript,
                            source = "offline_mic",
                            sessionId = "mic-${System.currentTimeMillis()}",
                            authorizationContext = com.susagi.agent.policy.AuthorizationContext(
                                explicitOwnerConsent = true,
                                protectionSettingEnabled = true,
                                inspectSubmittedContentAllowed = true,
                                analyzeCallAudioAllowed = true
                            )
                        )
                        val deep = h.asyncResult.await()
                        val tel = deep.trace?.inferenceTelemetry
                        "SGI L1=${h.immediate.riskBand.name} (${h.immediate.layer1DeterministicMs}ms), L3=${deep.trace?.canonicalAssessment?.riskBand?.name ?: h.immediate.riskBand.name} (${deep.layer3LatencyMs}ms, Provenance=${tel?.finalAssessmentProvenance?.name ?: "DETERMINISTIC_SAFETY_FLOOR"})"
                    } else {
                        "SGI=NO_SPEECH_DETECTED"
                    }
                    "Transcript: \"${transcript.ifBlank { "[silence / blank]" }}\"\nLatency=${stt.latencyMs}ms | RTF=${stt.realTimeFactor} | Tokens=${stt.tokensGenerated}$werText | AudioPersisted=false\n$sgiSummary"
                }
                micWhisperResult = summary
            } catch (c: kotlinx.coroutines.CancellationException) {
                micWhisperResult = "Recording cancelled; resources released."
                throw c
            } catch (t: Throwable) {
                micWhisperResult = "Mic capture error: ${t.message}"
            } finally {
                isRecordingMic = false
                recordingJob = null
            }
        }
    }

    val micPermLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        if (ok) captureAndTranscribeOfflineMic()
        else micWhisperResult = "RECORD_AUDIO permission denied."
    }

    fun runDiagnostics() {
        if (isRunning) return
        isRunning = true
        scope.launch {
            try {
                val report = runner.runAllDiagnostics { update ->
                    stepResults = stepResults + (update.stepId to update)
                }
                currentReport = report
            } finally {
                isRunning = false
            }
        }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(GxBase),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // Top Bar
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                IconButton(onClick = onBack, modifier = Modifier.size(36.dp)) {
                    Icon(
                        Icons.AutoMirrored.Filled.ArrowBack,
                        contentDescription = "Back",
                        tint = GxTextHi,
                        modifier = Modifier.size(20.dp)
                    )
                }
                Spacer(Modifier.width(10.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        "SuSagi AI Health Check",
                        color = GxTextHi,
                        fontSize = 20.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        "Arm ExecuTorch Native Runtime Self-Test & Diagnostics",
                        color = GxTextLo,
                        fontSize = 12.sp
                    )
                }
                Surface(
                    color = GxSurfaceAlt,
                    shape = GxShapeSm,
                    border = BorderStroke(0.5.dp, GxBorder)
                ) {
                    Text(
                        "DEV MODE",
                        color = GxPrimary,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                    )
                }
            }
        }

        // Shared SGI Guardian Runtime Telemetry
        item {
            Surface(
                color = GxSurface,
                shape = GxShapeMd,
                border = BorderStroke(1.dp, GxBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        "Shared SGI Runtime • ${runtimeStatus.readinessStage.name}",
                        color = GxTextHi,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        "Model: ${runtimeStatus.modelId} (${runtimeStatus.modelOrigin.name}) | Native JNI: ${llamaEngine.isRealNativeJniActive} | Whisper Ready: ${com.susagi.stt.whisper.WhisperSttEngine.getInstance(ctx).isReady}",
                        color = GxTextMid,
                        fontSize = 11.sp
                    )
                    Text(
                        "Android ${android.os.Build.VERSION.RELEASE} (API ${android.os.Build.VERSION.SDK_INT}) | Net: $connectivityStateLabel | L1=${layeredTelemetry.layer1Deterministic.medianMs}ms | L2=${layeredTelemetry.layer2ContextualClassifier.medianMs}ms | L3=${layeredTelemetry.layer3DeepAgentic.medianMs}ms",
                        color = GxTextLo,
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
        }

        // Hardware & Environment Summary
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = GxSurface),
                shape = GxShapeMd,
                border = BorderStroke(1.dp, GxBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            "HARDWARE TELEMETRY",
                            color = GxPrimary,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            letterSpacing = 1.sp
                        )
                        Icon(Icons.Default.Memory, contentDescription = null, tint = GxPrimary, modifier = Modifier.size(16.dp))
                    }
                    Spacer(Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column {
                            Text("CPU Architecture", color = GxTextLo, fontSize = 11.sp)
                            Text(
                                hardwareSummary["cpu_abi"] ?: "arm64-v8a",
                                color = GxTextHi,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                        Column {
                            Text("Available RAM", color = GxTextLo, fontSize = 11.sp)
                            Text(
                                "${hardwareSummary["available_ram_mb"] ?: 0} MB",
                                color = GxTextHi,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                        Column {
                            Text("Free Storage", color = GxTextLo, fontSize = 11.sp)
                            Text(
                                "${hardwareSummary["storage_free_mb"] ?: 0} MB",
                                color = GxTextHi,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }
                }
            }
        }

        // Control Panel & Overall Status
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = GxSurface),
                shape = GxShapeMd,
                border = BorderStroke(1.dp, GxBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(14.dp)) {
                    val statusText = currentReport?.overallStatus ?: if (isRunning) "RUNNING DIAGNOSTICS..." else "READY TO TEST"
                    val (statusColor, statusBg) = when (currentReport?.overallStatus) {
                        "PASS" -> GxSafe to GxSafeSoft
                        "FAIL" -> GxDanger to GxDangerSoft
                        "CONDITIONAL / BLOCKED" -> GxWarning to GxWarningSoft
                        else -> GxPrimary to GxPrimarySoft
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("DIAGNOSTIC STATUS", color = GxTextLo, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                        Surface(color = statusBg, shape = GxShapePill) {
                            Text(
                                statusText,
                                color = statusColor,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                            )
                        }
                    }

                    Spacer(Modifier.height(14.dp))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Button(
                            onClick = { runDiagnostics() },
                            enabled = !isRunning,
                            colors = ButtonDefaults.buttonColors(containerColor = GxPrimary),
                            shape = GxShapeSm,
                            modifier = Modifier.weight(1f).height(42.dp)
                        ) {
                            if (isRunning) {
                                CircularProgressIndicator(color = GxBase, modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                                Spacer(Modifier.width(8.dp))
                                Text("Testing...", color = GxBase, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                            } else {
                                Icon(Icons.Default.PlayArrow, contentDescription = null, tint = GxBase, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Run Health Check", color = GxBase, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                            }
                        }

                        if (currentReport != null) {
                            OutlinedButton(
                                onClick = {
                                    val enrichedReport = currentReport?.copy(
                                        sessionNotes = buildList {
                                            micWhisperResult?.let { add("OfflineMic($micPresetLabel): ${it.replace('\n', ' ')}") }
                                            fixturesSuiteOutput?.let { add("RecordedFixtures: ${it.replace('\n', ' ')}") }
                                            demoSuiteOutput?.let { add("Demos: ${it.replace('\n', ' ')}") }
                                        }
                                    )
                                    val clipboard = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                    val clip = ClipData.newPlainText("SuSagi AI Diagnostics", enrichedReport?.toRedactedMarkdown() ?: "")
                                    clipboard.setPrimaryClip(clip)
                                    Toast.makeText(ctx, "Redacted diagnostic report copied to clipboard", Toast.LENGTH_SHORT).show()
                                },
                                shape = GxShapeSm,
                                border = BorderStroke(1.dp, GxBorder),
                                modifier = Modifier.height(42.dp)
                            ) {
                                Icon(Icons.Default.ContentCopy, contentDescription = null, tint = GxTextHi, modifier = Modifier.size(14.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Export", color = GxTextHi, fontSize = 12.sp)
                            }
                        }
                    }

                    if (currentReport?.overallStatus == "CONDITIONAL / BLOCKED") {
                        Spacer(Modifier.height(10.dp))
                        OutlinedButton(
                            onClick = onOpenModelManager,
                            shape = GxShapeSm,
                            border = BorderStroke(1.dp, GxPrimary.copy(alpha = 0.5f)),
                            modifier = Modifier.fillMaxWidth().height(38.dp)
                        ) {
                            Icon(Icons.Default.Download, contentDescription = null, tint = GxPrimary, modifier = Modifier.size(14.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Open Model Manager to Download Weights", color = GxPrimary, fontSize = 12.sp)
                        }
                    }
                }
            }
        }

        // Offline Mic Whisper & 4-Scenario Demo Runner
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = GxSurface),
                shape = GxShapeMd,
                border = BorderStroke(1.dp, GxBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "OFFLINE MIC WHISPER, RECORDED FIXTURES & DEMO ACCEPTANCE",
                        color = GxPrimary,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = 1.sp
                    )
                    // Predefined EN / HI / Hinglish test phrase chips for live WER/CER measurement
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        val presets = listOf(
                            Triple("EN Safe", "en", "Hello mom I reached the metro station safely"),
                            Triple("EN Scam", "en", "Your bank account is suspended read out the verification code now"),
                            Triple("HI Scam", "hi", "मैं पुलिस विभाग से बोल रहा हूं तुरंत अपना ओटीपी बताएं"),
                            Triple("Hinglish OTP", "hi", "Sir aapka KYC pending hai account unblock karne ke liye OTP share karo")
                        )
                        presets.forEach { (label, lang, phrase) ->
                            FilterChip(
                                selected = micPresetLabel == label,
                                onClick = {
                                    micPresetLabel = label
                                    micLanguageCode = lang
                                    expectedMicPhrase = phrase
                                },
                                label = { Text(label, fontSize = 10.sp) }
                            )
                        }
                    }
                    OutlinedTextField(
                        value = expectedMicPhrase,
                        onValueChange = { expectedMicPhrase = it },
                        label = { Text("Expected Spoken Phrase (optional, for WER/CER)", fontSize = 10.sp) },
                        singleLine = true,
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedTextColor = GxTextHi,
                            unfocusedTextColor = GxTextMid,
                            focusedBorderColor = GxPrimary,
                            unfocusedBorderColor = GxBorder
                        ),
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        if (isRecordingMic) {
                            OutlinedButton(
                                onClick = { cancelOfflineMicRecording() },
                                shape = GxShapeSm,
                                border = BorderStroke(1.dp, GxDanger),
                                modifier = Modifier.weight(1f).height(40.dp)
                            ) {
                                Text("Cancel Mic", color = GxDanger, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                            }
                        } else {
                            OutlinedButton(
                                onClick = {
                                    if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) {
                                        captureAndTranscribeOfflineMic()
                                    } else {
                                        micPermLauncher.launch(Manifest.permission.RECORD_AUDIO)
                                    }
                                },
                                shape = GxShapeSm,
                                modifier = Modifier.weight(1f).height(40.dp)
                            ) {
                                Icon(Icons.Default.Mic, contentDescription = null, modifier = Modifier.size(14.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("4s Offline Mic", fontSize = 11.sp)
                            }
                        }
                        OutlinedButton(
                            onClick = {
                                if (isRunningFixtures) return@OutlinedButton
                                isRunningFixtures = true
                                scope.launch {
                                    fixturesSuiteOutput = withContext(Dispatchers.Default) {
                                        val whisper = com.susagi.stt.whisper.WhisperSttEngine.getInstance(ctx)
                                        if (!whisper.isReady && !whisper.load()) {
                                            val fxCount = runner.loadRecordedSpeechFixtures().size
                                            "BLOCKED: $fxCount WAV fixtures staged; download Tier 3 WHISPER_SMALL_ARM in Model Manager to execute genuine recognition."
                                        } else {
                                            val res = runner.runRecordedSpeechAcceptanceSuite()
                                            res.summaryNote
                                        }
                                    }
                                    isRunningFixtures = false
                                }
                            },
                            enabled = !isRunningFixtures,
                            shape = GxShapeSm,
                            modifier = Modifier.weight(1f).height(40.dp)
                        ) {
                            Text(if (isRunningFixtures) "Running..." else "Recorded Fixtures", fontSize = 11.sp)
                        }
                        OutlinedButton(
                            onClick = {
                                if (isRunningDemo) return@OutlinedButton
                                isRunningDemo = true
                                scope.launch {
                                    demoSuiteOutput = withContext(Dispatchers.Default) {
                                        val auth = com.susagi.agent.policy.AuthorizationContext(
                                            explicitOwnerConsent = true,
                                            protectionSettingEnabled = true,
                                            inspectSubmittedContentAllowed = true,
                                            analyzeCallAudioAllowed = true
                                        )
                                        val link = com.guardian.app.LinkCheckActivity.evaluateLinkSafety("https://xn--paytm-kyc-99a.top/login")
                                        val safeMsg = SgiGuardianRuntime.realTimeCoordinator.evaluateLayeredNonBlocking(
                                            context = ctx,
                                            moduleKey = "demo_safe",
                                            triggerType = com.susagi.agent.orchestration.ProactiveTriggerType.SHARE_MESSAGE,
                                            inputChannel = com.susagi.intelligence.CanonicalInputType.MESSAGE,
                                            rawContent = "HDFC Bank: Rs 450 debited at Swiggy. Avl bal Rs 18,420.",
                                            source = "HDFCBK",
                                            sessionId = "demo-safe",
                                            authorizationContext = auth
                                        )
                                        val scamMsg = SgiGuardianRuntime.realTimeCoordinator.evaluateLayeredNonBlocking(
                                            context = ctx,
                                            moduleKey = "demo_scam",
                                            triggerType = com.susagi.agent.orchestration.ProactiveTriggerType.SHARE_MESSAGE,
                                            inputChannel = com.susagi.intelligence.CanonicalInputType.MESSAGE,
                                            rawContent = "CBI digital arrest: share OTP 482910 and pay scam@ybl Rs 25000",
                                            source = "+919811112222",
                                            sessionId = "demo-scam",
                                            authorizationContext = auth
                                        )
                                        val callMsg = SgiGuardianRuntime.realTimeCoordinator.evaluateLayeredNonBlocking(
                                            context = ctx,
                                            moduleKey = "demo_call",
                                            triggerType = com.susagi.agent.orchestration.ProactiveTriggerType.TRANSCRIPT_EVENT,
                                            inputChannel = com.susagi.intelligence.CanonicalInputType.CALL_TRANSCRIPT,
                                            rawContent = "TRAI officer digital arrest transfer money to scam@ybl",
                                            source = "+919811112222",
                                            sessionId = "demo-call",
                                            authorizationContext = auth
                                        )
                                        safeMsg.asyncResult.await()
                                        scamMsg.asyncResult.await()
                                        callMsg.asyncResult.await()
                                        "1. Phishing Link -> ${link.status.name} (Score=${link.riskScore})\n2. Benign Bank SMS -> ${safeMsg.immediate.riskBand.name} (${safeMsg.immediate.layer1DeterministicMs}ms)\n3. Hinglish Digital Arrest -> ${scamMsg.immediate.riskBand.name} (${scamMsg.immediate.layer1DeterministicMs}ms)\n4. Cross-Channel ThreatGraph -> ${SgiGuardianRuntime.threatGraph.nodeCount()} entities / ${SgiGuardianRuntime.threatGraph.edgeCount()} links"
                                    }
                                    isRunningDemo = false
                                }
                            },
                            enabled = !isRunningDemo,
                            shape = GxShapeSm,
                            modifier = Modifier.weight(1f).height(40.dp)
                        ) {
                            Text(if (isRunningDemo) "Running..." else "Run 4 Demos", fontSize = 11.sp)
                        }
                    }
                    micWhisperResult?.let {
                        Text(it, color = GxTextMid, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    }
                    fixturesSuiteOutput?.let {
                        Text(it, color = GxTextMid, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    }
                    demoSuiteOutput?.let {
                        Text(it, color = GxTextHi, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    }
                }
            }
        }

        // Section Header
        item {
            Text(
                "VERIFICATION GATES (12 SELF-TESTS)",
                color = GxTextLo,
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 1.sp
            )
        }

        // 10 Diagnostic Steps
        items(DiagnosticStepId.values().toList()) { stepId ->
            val result = stepResults[stepId] ?: DiagnosticStepResult(
                stepId = stepId,
                title = stepId.title,
                status = DiagnosticStepStatus.PENDING,
                details = "Pending..."
            )

            var isExpanded by remember { mutableStateOf(false) }

            val (badgeColor, badgeBg, badgeIcon) = when (result.status) {
                DiagnosticStepStatus.PASS -> Triple(GxSafe, GxSafeSoft, Icons.Default.CheckCircle)
                DiagnosticStepStatus.FAIL, DiagnosticStepStatus.FAILED -> Triple(GxDanger, GxDangerSoft, Icons.Default.Error)
                DiagnosticStepStatus.BLOCKED -> Triple(GxWarning, GxWarningSoft, Icons.Default.Warning)
                DiagnosticStepStatus.RUNNING -> Triple(GxPrimary, GxPrimarySoft, Icons.Default.HourglassTop)
                DiagnosticStepStatus.PENDING, DiagnosticStepStatus.NOT_RUN -> Triple(GxTextLo, GxSurfaceAlt, Icons.Default.BugReport)
            }

            Surface(
                color = GxSurface,
                shape = GxShapeMd,
                border = BorderStroke(0.5.dp, if (result.status == DiagnosticStepStatus.PASS) GxSafe.copy(alpha = 0.3f) else GxBorder),
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { isExpanded = !isExpanded }
            ) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.weight(1f)
                        ) {
                            Surface(
                                color = GxSurfaceAlt,
                                shape = GxShapeSm,
                                modifier = Modifier.size(24.dp)
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    Text(
                                        "${stepId.stepNumber}",
                                        color = GxTextHi,
                                        fontSize = 11.sp,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                            }
                            Spacer(Modifier.width(10.dp))
                            Column {
                                Text(
                                    stepId.title,
                                    color = GxTextHi,
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                                if (result.latencyMs > 0) {
                                    Text(
                                        "${result.latencyMs} ms",
                                        color = GxTextLo,
                                        fontSize = 10.sp,
                                        fontFamily = FontFamily.Monospace
                                    )
                                }
                            }
                        }

                        Surface(
                            color = badgeBg,
                            shape = GxShapePill
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(badgeIcon, contentDescription = null, tint = badgeColor, modifier = Modifier.size(12.dp))
                                Spacer(Modifier.width(4.dp))
                                Text(
                                    result.status.name,
                                    color = badgeColor,
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                        }
                    }

                    Spacer(Modifier.height(8.dp))

                    Text(
                        result.details,
                        color = if (result.status == DiagnosticStepStatus.FAIL) GxDanger else GxTextMid,
                        fontSize = 11.sp,
                        lineHeight = 16.sp
                    )

                    if (result.errorCode != null) {
                        Spacer(Modifier.height(6.dp))
                        Surface(
                            color = GxSurfaceAlt,
                            shape = GxShapeSm,
                            border = BorderStroke(0.5.dp, GxBorder)
                        ) {
                            Text(
                                "Error Code: ${result.errorCode.name}",
                                color = GxWarning,
                                fontSize = 10.sp,
                                fontFamily = FontFamily.Monospace,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp)
                            )
                        }
                    }
                }
            }
        }
    }
}
