package com.susagi.trustledger

import android.os.Bundle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.KeyboardArrowUp
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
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
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.guardian.app.protect.advanced.TrustedContactAlertSender
import com.guardian.app.ui.theme.GuardianTheme
import com.guardian.app.ui.theme.GxBase
import com.guardian.app.ui.theme.GxBorder
import com.guardian.app.ui.theme.GxDanger
import com.guardian.app.ui.theme.GxDangerSoft
import com.guardian.app.ui.theme.GxPrimary
import com.guardian.app.ui.theme.GxPrimarySoft
import com.guardian.app.ui.theme.GxSafe
import com.guardian.app.ui.theme.GxSafeSoft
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
import com.susagi.agent.orchestration.AgentExecutionTrace
import com.susagi.agent.orchestration.FastGuardianStageResult
import com.susagi.agent.orchestration.SecurityObservation
import com.susagi.agent.orchestration.SgiGuardianRuntime
import com.susagi.call.VoipCallViewModel
import com.susagi.intelligence.CanonicalInputType
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID

class TrustLedgerActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            GuardianTheme {
                TrustLedgerDashboard(onBack = { finish() })
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun TrustLedgerDashboard(onBack: () -> Unit = {}) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val repo = remember { TrustLedgerRepository.getInstance(context) }
    val syncManager = remember {
        TrustLedgerSyncManager(
            context = context,
            backendBaseUrlProvider = { VoipCallViewModel.resolveBackendUrl(context) },
            bearerTokenProvider = {
                val base = VoipCallViewModel.resolveBackendUrl(context)
                val pid = VoipCallViewModel.resolveOrCreateParticipantId(context)
                VoipCallViewModel.resolveAuthBearerForActivity(context, pid, forceRefresh = false, backendBaseOverride = base)
            }
        )
    }

    val ledgerEnabled by TrustLedgerConfig.enabledFlow.collectAsState(initial = TrustLedgerConfig.isEnabled(context))
    val missedCount by TrustLedgerRecorder.missedEventsCount.collectAsState()
    val failedWriteCount by TrustLedgerRecorder.failedWritesCount.collectAsState()
    val syncSnapshot by syncManager.snapshot.collectAsState()
    val recentTraces by SgiGuardianRuntime.recentTraces.collectAsState()
    val runtimeStatus by SgiGuardianRuntime.runtimeStatus.collectAsState()

    var selectedTab by remember { mutableIntStateOf(0) } // 0=Overview, 1=Timeline, 2=Demo Sandbox
    var incidents by remember { mutableStateOf<List<TrustLedgerIncidentSummary>>(emptyList()) }
    var selectedIncidentId by remember { mutableStateOf<String?>(null) }
    var timelineEvents by remember { mutableStateOf<List<TrustLedgerEvent>>(emptyList()) }
    var activeCheckpoint by remember { mutableStateOf<TrustLedgerCheckpoint?>(null) }
    var verificationReport by remember { mutableStateOf<TrustLedgerVerificationReport?>(null) }
    var demoEvents by remember { mutableStateOf<List<TrustLedgerEvent>>(emptyList()) }
    var demoCheckpoint by remember { mutableStateOf<TrustLedgerCheckpoint?>(null) }
    var demoReport by remember { mutableStateOf<TrustLedgerVerificationReport?>(null) }
    var demoDelaySync by remember { mutableStateOf(TrustLedgerConfig.isDemoSyncDelayed(context)) }
    var smsFallbackStatus by remember { mutableStateOf<String?>(null) }
    var backendReachable by remember { mutableStateOf<Boolean?>(null) }
    var backendStatusText by remember { mutableStateOf("Checking backend...") }
    var clonedSourceIncidentId by remember { mutableStateOf<String?>(null) }

    // Live interactive scan state (Phase 2 & 4: progressive 5-stage tracker + cancellation)
    var scanInput by remember { mutableStateOf("") }
    var isAnalyzing by remember { mutableStateOf(false) }
    var activeScanJob by remember { mutableStateOf<Job?>(null) }
    var activeScanEpoch by remember { mutableIntStateOf(0) }
    var currentStageIndex by remember { mutableIntStateOf(0) }
    var stageTimingsText by remember { mutableStateOf<List<String>>(emptyList()) }
    var fastStageBanner by remember { mutableStateOf<String?>(null) }
    var scanError by remember { mutableStateOf<String?>(null) }

    // Local neural AI research server state (Phase 3: zero baked secrets)
    var stagedAiCfg by remember { mutableStateOf(SgiGuardianRuntime.readStagedLocalResearchAiConfig(context)) }
    var aiConnectionStatus by remember { mutableStateOf("Not checked") }
    var aiBusy by remember { mutableStateOf(false) }

    // Compact backend configuration drawer state (Phase 6: no secrets baked in APK)
    var showBackendConfig by remember { mutableStateOf(false) }
    var backendUrlInput by remember { mutableStateOf(VoipCallViewModel.resolveBackendUrl(context)) }
    var callingKeyInput by remember { mutableStateOf(VoipCallViewModel.resolveCallingAppKey(context)) }

    // Directive 023 Phase 2: Trusted-Contact Companion (scoped pairing code, zero admin key in browser)
    var companionEnrollment by remember { mutableStateOf<CompanionEnrollmentInfo?>(null) }
    var companionAlert by remember { mutableStateOf<CompanionAlertInfo?>(null) }
    var companionBusy by remember { mutableStateOf(false) }
    var companionNote by remember { mutableStateOf("LOCAL_COMPANION_ALERT_NOT_CARRIER_SMS") }
    var pendingAlertDialogTarget by remember { mutableStateOf<Triple<String, String, String>?>(null) }

    // Directive 023 Phase 4: Analyze Voice (actual WAV bytes -> faster-whisper CPU INT8 -> Guardian -> Qwen -> TrustLedger)
    var whisperModelLabel by remember { mutableStateOf<String?>(null) }
    var voiceBusy by remember { mutableStateOf(false) }
    var voiceSourceLabel by remember { mutableStateOf<String?>(null) }
    var voiceTranscriptPreview by remember { mutableStateOf<String?>(null) }
    var voiceMetricsText by remember { mutableStateOf<String?>(null) }
    var voiceError by remember { mutableStateOf<String?>(null) }
    var activeVoiceJob by remember { mutableStateOf<Job?>(null) }

    // Directive 023 Phase 7: Real Interactive On-Device Integrity Benchmark
    var benchCount by remember { mutableIntStateOf(100) }
    var benchBusy by remember { mutableStateOf(false) }
    var benchJob by remember { mutableStateOf<kotlinx.coroutines.Job?>(null) }
    var benchResult by remember { mutableStateOf<InteractiveBenchmarkResult?>(null) }

    // Directive 025 Phases 6 & 7: Authenticated Development Voice Call (Non-Agora) + Whisper Streaming
    val devCallState by DevVoiceCallBridge.state.collectAsState()
    var devCallRoomInput by remember { mutableStateOf("gx_demo01") }

    suspend fun getSenderBearer(): String? = withContext(Dispatchers.IO) {
        val base = VoipCallViewModel.resolveBackendUrl(context)
        val pid = VoipCallViewModel.resolveOrCreateParticipantId(context)
        VoipCallViewModel.resolveAuthBearerForActivity(context, pid, forceRefresh = false, backendBaseOverride = base)
    }

    fun transcribeAndPopulateVoice(wavBytes: ByteArray, sourceTag: String, language: String = "auto") {
        activeVoiceJob?.cancel()
        activeVoiceJob = scope.launch {
            voiceBusy = true
            voiceError = null
            voiceSourceLabel = sourceTag
            voiceTranscriptPreview = null
            voiceMetricsText = null
            try {
                val cfg = DevCompanionAndVoiceClient.loadWhisperConfig(context)
                if (cfg == null) {
                    voiceError = "Whisper STT server not staged. Run START_SUSAGI_DEMO.ps1 (port 8765)."
                    return@launch
                }
                val (wUrl, wTok) = cfg
                val t0 = System.currentTimeMillis()
                val res = DevCompanionAndVoiceClient.transcribeWavBytes(wUrl, wTok, wavBytes, language)
                val roundTripMs = System.currentTimeMillis() - t0
                if (!res.ok || res.transcript.isBlank()) {
                    voiceError = "Transcription failed: ${res.error ?: "EMPTY_TRANSCRIPT"}"
                    return@launch
                }
                whisperModelLabel = res.modelId
                voiceTranscriptPreview = res.transcript
                voiceMetricsText = "Audio: ${"%.2f".format(res.audioSeconds)}s · Whisper CPU: ${res.inferenceMs.toInt()} ms (RT: $roundTripMs ms) · Model: ${res.modelId}"
                scanInput = res.transcript
                scanError = null
            } finally {
                voiceBusy = false
                activeVoiceJob = null
            }
        }
    }

    val wavPickerLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            scope.launch(Dispatchers.IO) {
                val bytes = runCatching { context.contentResolver.openInputStream(uri)?.use { it.readBytes() } }.getOrNull()
                withContext(Dispatchers.Main) {
                    if (bytes == null || bytes.isEmpty()) {
                        voiceError = "Could not read selected audio file."
                    } else {
                        transcribeAndPopulateVoice(bytes, "Uploaded recording (WAV)")
                    }
                }
            }
        }
    }

    suspend fun probeBackend() = withContext(Dispatchers.IO) {
        val base = VoipCallViewModel.resolveBackendUrl(context)
        val ok = runCatching {
            HttpTrustLedgerApiClient(base, { null }).checkSpecAvailable()
        }.getOrDefault(false)
        withContext(Dispatchers.Main) {
            backendReachable = ok
            backendStatusText = when {
                demoDelaySync -> "OFFLINE SIMULATED (Delay Sync ON)"
                ok -> "REACHABLE ($base)"
                else -> "UNREACHABLE ($base) — local chain active"
            }
        }
    }

    suspend fun reloadAll(preferIncidentId: String? = null) = withContext(Dispatchers.IO) {
        val loadedInc = repo.listIncidentSummaries(isDemo = false)
        val activeInc = preferIncidentId?.takeIf { id -> loadedInc.any { it.incidentId == id } }
            ?: selectedIncidentId?.takeIf { id -> loadedInc.any { it.incidentId == id } }
            ?: loadedInc.firstOrNull()?.incidentId
        val tl = activeInc?.let { repo.getEventsForIncident(it, isDemo = false) } ?: emptyList()
        val ckpt = activeInc?.let { repo.getLatestCheckpoint(it) }
        val vr = activeInc?.let { repo.verifyIncident(it, isDemo = false) }

        var demo = repo.getEventsForIncident(TrustLedgerRepository.DEMO_INCIDENT_ID, isDemo = true)
        if (demo.isEmpty()) {
            demo = repo.ensureCleanDemoDataset()
        }
        val dCkpt = repo.getLatestCheckpoint(TrustLedgerRepository.DEMO_INCIDENT_ID)
        val dr = repo.verifyIncident(TrustLedgerRepository.DEMO_INCIDENT_ID, isDemo = true)
        withContext(Dispatchers.Main) {
            incidents = loadedInc
            selectedIncidentId = activeInc
            timelineEvents = tl
            activeCheckpoint = ckpt
            verificationReport = vr
            demoEvents = demo
            demoCheckpoint = dCkpt
            demoReport = dr
        }
    }

    LaunchedEffect(companionAlert?.alertId, companionAlert?.status) {
        val active = companionAlert ?: return@LaunchedEffect
        if (active.alertId.isBlank() || active.status == "RECIPIENT_ACKNOWLEDGED" || active.status == "DELIVERY_FAILED") return@LaunchedEffect
        while (true) {
            delay(2500L)
            val tok = getSenderBearer() ?: break
            val base = VoipCallViewModel.resolveBackendUrl(context)
            val updated = DevCompanionAndVoiceClient.pollAlertStatus(context, base, tok, active.alertId, active.status)
            if (updated != null) {
                companionAlert = updated
                if (updated.status == "RECIPIENT_ACKNOWLEDGED") {
                    reloadAll(preferIncidentId = updated.incidentId)
                    break
                }
            }
        }
    }

    LaunchedEffect(Unit) {
        TrustLedgerConfig.isEnabled(context)
        stagedAiCfg = SgiGuardianRuntime.readStagedLocalResearchAiConfig(context)
        reloadAll()
        probeBackend()
        // Restore companion enrollment + active alert status across force-stop
        scope.launch(Dispatchers.IO) {
            val base = VoipCallViewModel.resolveBackendUrl(context)
            val tok = getSenderBearer()
            if (tok != null) {
                val enr = DevCompanionAndVoiceClient.fetchEnrollmentStatus(base, tok)
                withContext(Dispatchers.Main) { companionEnrollment = enr }
                val saved = DevCompanionAndVoiceClient.loadLastAlertSnapshot(context)
                if (saved != null) {
                    val pol = DevCompanionAndVoiceClient.pollAlertStatus(context, base, tok, saved.first, saved.third)
                    withContext(Dispatchers.Main) {
                        companionAlert = pol ?: CompanionAlertInfo(saved.first, saved.second, "HIGH", "Recorded alert", saved.third)
                    }
                }
            }
            val wCfg = DevCompanionAndVoiceClient.loadWhisperConfig(context)
            if (wCfg != null) {
                val model = DevCompanionAndVoiceClient.checkWhisperHealth(wCfg.first, wCfg.second)
                withContext(Dispatchers.Main) { whisperModelLabel = model }
            }
        }
        if (stagedAiCfg != null) {
            if (SgiGuardianRuntime.hasPersistedResearchConsent(context)) {
                aiBusy = true
                val res = SgiGuardianRuntime.restoreAuthorizedResearchAiIfConsented(context)
                aiConnectionStatus = res.getOrElse { "AI unavailable: ${it.message}" }
                if (res.isFailure) {
                    SgiGuardianRuntime.ensureAutoRecoveryRunning(context)
                }
                aiBusy = false
            } else {
                aiConnectionStatus = "Staged local AI ready (${stagedAiCfg!!.modelLabel}) — tap Enable AI to authorize (Experimental)"
            }
        } else {
            aiConnectionStatus = SgiGuardianRuntime.runtimeStatus.value.neuralAiStateDetail
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(GxBase)
            .systemBarsPadding()
            .padding(horizontal = 16.dp, vertical = 12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(
                modifier = Modifier.weight(1f).padding(end = 8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                IconButton(onClick = onBack, modifier = Modifier.size(36.dp)) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back", tint = GxTextHi)
                }
                Spacer(Modifier.width(6.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text("SuSagi TrustLedger", color = GxTextHi, fontSize = 18.sp, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    val modeShort = syncSnapshot.lastCheckpoint?.checkpointKeyMode?.let {
                        if (it == "CONFIGURED_HMAC_SECRET") "HMAC" else it
                    }?.ifBlank { "HMAC" } ?: "HMAC"
                    val subtitle = when {
                        demoDelaySync -> "OFFLINE MODE · DELAY SYNC ACTIVE"
                        syncSnapshot.isProductionBackend -> "BACKEND CRYPTO LEDGER ($modeShort)"
                        backendReachable == true -> "BACKEND REACHABLE · TAP SYNC & VERIFY"
                        else -> "LOCAL HASH CHAIN · BACKEND OFFLINE"
                    }
                    val subColor = when {
                        demoDelaySync -> GxWarning
                        syncSnapshot.isProductionBackend || backendReachable == true -> GxSafe
                        else -> GxWarning
                    }
                    Text(
                        subtitle,
                        color = subColor,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = 0.6.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(if (ledgerEnabled) "ON" else "OFF", color = if (ledgerEnabled) GxSafe else GxTextLo, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.width(6.dp))
                Switch(
                    checked = ledgerEnabled,
                    onCheckedChange = {
                        TrustLedgerConfig.setEnabled(context, it)
                        scope.launch { reloadAll() }
                    }
                )
            }
        }

        Spacer(Modifier.height(10.dp))

        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf("Overview", "Timeline", "Demo Sandbox").forEachIndexed { idx, label ->
                FilterChip(
                    selected = selectedTab == idx,
                    onClick = { selectedTab = idx },
                    label = { Text(label, fontSize = 12.sp) }
                )
            }
        }

        // Phase 1: Always-visible accurate Neural AI lifecycle state banner
        val aiState = runtimeStatus.neuralAiConnectionState
        val (aiBg, aiFg) = when (aiState) {
            com.susagi.agent.orchestration.NeuralAiConnectionState.NEURAL_AI_CONNECTED -> GxSafeSoft to GxSafe
            com.susagi.agent.orchestration.NeuralAiConnectionState.AI_CONNECTING -> GxPrimarySoft to GxPrimary
            com.susagi.agent.orchestration.NeuralAiConnectionState.AI_CONNECTION_FAILED -> GxDangerSoft to GxDanger
            com.susagi.agent.orchestration.NeuralAiConnectionState.AI_UNAVAILABLE -> GxWarningSoft to GxWarning
            com.susagi.agent.orchestration.NeuralAiConnectionState.FAST_SCREENING_ONLY -> GxSurfaceAlt to GxTextMid
        }
        Spacer(Modifier.height(6.dp))
        Surface(color = aiBg, shape = GxShapeSm, border = BorderStroke(0.5.dp, aiFg.copy(alpha = 0.5f)), modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp).fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(aiState.label, color = aiFg, fontSize = 10.sp, fontWeight = FontWeight.ExtraBold, letterSpacing = 0.6.sp)
                    Text(runtimeStatus.neuralAiStateDetail, color = GxTextHi, fontSize = 10.sp, maxLines = 2)
                }
                if (stagedAiCfg != null && aiState != com.susagi.agent.orchestration.NeuralAiConnectionState.NEURAL_AI_CONNECTED) {
                    Spacer(Modifier.width(8.dp))
                    TextButton(
                        enabled = !aiBusy,
                        onClick = {
                            aiBusy = true
                            scope.launch {
                                val grant = !SgiGuardianRuntime.hasPersistedResearchConsent(context)
                                val res = SgiGuardianRuntime.connectStagedLocalResearchAi(context, grantConsentNow = grant)
                                aiConnectionStatus = res.getOrElse { "AI unavailable: ${it.message}" }
                                aiBusy = false
                            }
                        }
                    ) {
                        val btnLbl = if (SgiGuardianRuntime.hasPersistedResearchConsent(context)) "Retry AI" else "Enable AI"
                        Text(if (aiBusy) "…" else btnLbl, fontSize = 10.sp, color = aiFg, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }

        Spacer(Modifier.height(8.dp))

        when (selectedTab) {
            0 -> {
                val totalIncidents = incidents.size
                val backendVerifiedCount = incidents.count { it.integrityLevel == TrustLedgerIntegrityLevel.AUTHENTICATED_BACKEND_VERIFIED }
                val localChainCount = incidents.count { it.integrityLevel == TrustLedgerIntegrityLevel.LOCALLY_VERIFIED_HASH_CHAIN }
                val incompleteCount = incidents.count { it.integrityLevel == TrustLedgerIntegrityLevel.INCOMPLETE_AUDIT_HISTORY }
                val violationCount = incidents.sumOf { it.violationCount }
                val pendingSync = incidents.sumOf { it.pendingSyncCount }
                val totalLoss = missedCount + failedWriteCount + incidents.sumOf { it.missedOrFailedCount }

                LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxSize()) {
                    // Phase 5: Guided "Try TrustLedger" judge entry point
                    item {
                        Card(
                            colors = CardDefaults.cardColors(containerColor = GxPrimarySoft),
                            border = BorderStroke(1.dp, GxPrimary.copy(alpha = 0.4f)),
                            shape = GxShapeMd,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text("TRY TRUSTLEDGER (PS-27 JUDGE GUIDE)", color = GxPrimary, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.7.sp)
                                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    FilterChip(
                                        selected = false,
                                        onClick = { scanInput = "Aapka account block ho jayega, OTP bataiye."; scanError = null },
                                        label = { Text("Investigate Message", fontSize = 10.sp) }
                                    )
                                    FilterChip(
                                        selected = false,
                                        onClick = {
                                            val verified = incidents.firstOrNull { it.integrityLevel == TrustLedgerIntegrityLevel.AUTHENTICATED_BACKEND_VERIFIED }
                                                ?: incidents.firstOrNull()
                                            if (verified != null) {
                                                selectedIncidentId = verified.incidentId
                                                scope.launch { reloadAll(preferIncidentId = verified.incidentId); selectedTab = 1 }
                                            }
                                        },
                                        label = { Text("Open Verified Incident", fontSize = 10.sp) }
                                    )
                                    FilterChip(
                                        selected = false,
                                        onClick = { selectedTab = 2 },
                                        label = { Text("Tamper Sandbox & Benchmarks", fontSize = 10.sp) }
                                    )
                                }
                            }
                        }
                    }
                    // Directive 023 Phase 4: Analyze Voice (actual WAV bytes -> faster-whisper CPU INT8 -> scan input)
                    item {
                        Card(
                            colors = CardDefaults.cardColors(containerColor = GxSurface),
                            border = BorderStroke(1.dp, if (whisperModelLabel != null) GxSafe.copy(alpha = 0.5f) else GxBorder),
                            shape = GxShapeMd,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                    Text("ANALYZE VOICE (WHISPER CPU INT8)", color = GxPrimary, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.6.sp)
                                    Text(
                                        whisperModelLabel ?: "Whisper offline",
                                        color = if (whisperModelLabel != null) GxSafe else GxWarning,
                                        fontSize = 9.sp,
                                        fontWeight = FontWeight.Bold,
                                        maxLines = 1,
                                        softWrap = false
                                    )
                                }
                                Text(
                                    "Sends genuine 16kHz audio WAV bytes to local Whisper CPU INT8 (zero hardcoded transcripts). Recognized speech populates the investigation box above.",
                                    color = GxTextMid,
                                    fontSize = 10.5.sp
                                )
                                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    OutlinedButton(
                                        onClick = { wavPickerLauncher.launch(arrayOf("audio/*")) },
                                        enabled = !voiceBusy,
                                        shape = GxShapeSm
                                    ) { Text("Import WAV", fontSize = 10.sp) }
                                    listOf(
                                        "Voice: Bank OTP" to "B_bank_otp_impersonation.wav",
                                        "Voice: Refund Lure" to "D_refund_payment_lure.wav",
                                        "Voice: Hinglish" to "C_hinglish_impersonation.wav",
                                        "Voice: Casual" to "A_casual_harmless.wav",
                                        "Voice: Awareness" to "E_security_awareness.wav",
                                        "Voice: Greeting" to "F_ambiguous_greeting.wav",
                                        "Voice: Unseen PAN" to "G_unseen_kyc_pan_lure.wav"
                                    ).forEach { (label, assetName) ->
                                        FilterChip(
                                            selected = false,
                                            enabled = !voiceBusy,
                                            onClick = {
                                                scope.launch(Dispatchers.IO) {
                                                    val bytes = runCatching { context.assets.open("voice_demos/$assetName").use { it.readBytes() } }.getOrNull()
                                                    withContext(Dispatchers.Main) {
                                                        if (bytes == null) voiceError = "Asset missing: $assetName"
                                                        else transcribeAndPopulateVoice(bytes, "Synthetic demonstration audio (WAV): $assetName")
                                                    }
                                                }
                                            },
                                            label = { Text(label, fontSize = 10.sp) }
                                        )
                                    }
                                }
                                if (voiceBusy) {
                                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        LinearProgressIndicator(modifier = Modifier.weight(1f))
                                        TextButton(onClick = { activeVoiceJob?.cancel(); voiceBusy = false }) {
                                            Text("Cancel", color = GxDanger, fontSize = 10.sp)
                                        }
                                    }
                                }
                                voiceSourceLabel?.let { Text("Source: $it", color = GxTextLo, fontSize = 10.sp, fontWeight = FontWeight.SemiBold) }
                                voiceMetricsText?.let { Text(it, color = GxSafe, fontSize = 10.sp, fontFamily = FontFamily.Monospace) }
                                voiceTranscriptPreview?.let {
                                    Surface(color = GxSurfaceAlt, shape = GxShapeSm, modifier = Modifier.fillMaxWidth()) {
                                        Text("Transcript: \"$it\"", color = GxTextHi, fontSize = 11.sp, modifier = Modifier.padding(8.dp))
                                    }
                                }
                                voiceError?.let { Text(it, color = GxDanger, fontSize = 10.sp) }
                            }
                        }
                    }
                    // Directive 023 Phase 2: Trusted-Contact Companion Pairing Card
                    item {
                        Card(
                            colors = CardDefaults.cardColors(containerColor = GxSurface),
                            border = BorderStroke(1.dp, if (companionEnrollment?.paired == true) GxSafe.copy(alpha = 0.5f) else GxBorder),
                            shape = GxShapeMd,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                    Text("TRUSTED CONTACT COMPANION", color = GxPrimary, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.6.sp)
                                    Text(
                                        when {
                                            companionEnrollment?.paired == true -> "PAIRED"
                                            companionEnrollment?.status == "ENROLLED_ACTIVE" -> "ENROLLED"
                                            else -> "NOT ENROLLED"
                                        },
                                        color = if (companionEnrollment?.paired == true) GxSafe else GxWarning,
                                        fontSize = 9.sp,
                                        fontWeight = FontWeight.Bold,
                                        maxLines = 1,
                                        softWrap = false
                                    )
                                }
                                Text(
                                    "Local companion alert channel (NOT carrier SMS). Recipient pairs using a one-time scoped code — zero admin key shared.",
                                    color = GxTextMid,
                                    fontSize = 10.5.sp
                                )
                                companionEnrollment?.let { enr ->
                                    if (enr.status == "ENROLLED_ACTIVE") {
                                        Text("Contact: ${enr.contactLabel}" + (enr.pairedClientId?.let { " · Paired: $it" } ?: ""), color = GxTextHi, fontSize = 10.5.sp)
                                    }
                                    enr.pairingCode?.let { code ->
                                        Surface(color = GxPrimarySoft, shape = GxShapeSm, modifier = Modifier.fillMaxWidth()) {
                                            Text("Pairing Code: $code  (enter at /companion)", color = GxPrimary, fontSize = 12.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(8.dp))
                                        }
                                    }
                                }
                                companionAlert?.let { al ->
                                    Surface(color = if (al.status == "RECIPIENT_ACKNOWLEDGED") GxSafeSoft else GxWarningSoft, shape = GxShapeSm, modifier = Modifier.fillMaxWidth()) {
                                        Column(modifier = Modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                            Text(
                                                "Latest Alert (${al.incidentId}): ${al.status}",
                                                color = if (al.status == "RECIPIENT_ACKNOWLEDGED") GxSafe else GxWarning,
                                                fontSize = 10.5.sp,
                                                fontWeight = FontWeight.Bold
                                            )
                                            if (al.timeline.isNotEmpty()) {
                                                Text(al.timeline.joinToString(" → "), color = GxTextMid, fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                                            }
                                        }
                                    }
                                }
                                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Button(
                                        onClick = {
                                            scope.launch {
                                                companionBusy = true
                                                val base = VoipCallViewModel.resolveBackendUrl(context)
                                                val tok = getSenderBearer()
                                                if (tok == null) {
                                                    companionNote = "Backend auth unavailable — check Backend Config."
                                                } else {
                                                    val res = DevCompanionAndVoiceClient.enrollSyntheticContact(context, base, tok, "Priya (Synthetic Contact)")
                                                    companionEnrollment = res
                                                    companionNote = res.error ?: "Pairing code ready — open http://127.0.0.1:3001/companion"
                                                }
                                                companionBusy = false
                                            }
                                        },
                                        enabled = !companionBusy,
                                        shape = GxShapeSm
                                    ) { Text(if (companionBusy) "..." else "Enroll & Show Pairing Code", fontSize = 10.sp) }
                                    OutlinedButton(
                                        onClick = {
                                            scope.launch {
                                                val base = VoipCallViewModel.resolveBackendUrl(context)
                                                val tok = getSenderBearer() ?: return@launch
                                                companionEnrollment = DevCompanionAndVoiceClient.fetchEnrollmentStatus(base, tok)
                                            }
                                        },
                                        shape = GxShapeSm
                                    ) { Text("Refresh Status", fontSize = 10.sp) }
                                }
                                Text(companionNote, color = GxTextLo, fontSize = 9.sp)
                            }
                        }
                    }
                    // Directive 025 Phases 6 & 7: Authenticated Development Voice Call (Non-Agora) + Live Whisper Streaming
                    item {
                        Card(
                            colors = CardDefaults.cardColors(containerColor = GxSurface),
                            border = BorderStroke(
                                1.dp,
                                when (devCallState.status) {
                                    "CONNECTED" -> GxSafe.copy(alpha = 0.6f)
                                    "RINGING", "PAUSED" -> GxWarning.copy(alpha = 0.7f)
                                    else -> GxBorder
                                }
                            ),
                            shape = GxShapeMd,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                    Text("DEVELOPMENT VOICE CALL (NON-AGORA)", color = GxPrimary, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.5.sp)
                                    Text(
                                        devCallState.status,
                                        color = when (devCallState.status) {
                                            "CONNECTED" -> GxSafe
                                            "RINGING", "PAUSED" -> GxWarning
                                            "ERROR" -> GxDanger
                                            else -> GxTextMid
                                        },
                                        fontSize = 9.sp,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                                Text(
                                    "Inbound/lab PCM relay (`16kHz`) → live Whisper CPU streaming → instant shield + async Qwen AI → TrustLedger. NOT production Agora.",
                                    color = GxTextMid,
                                    fontSize = 10.sp
                                )
                                OutlinedTextField(
                                    value = devCallRoomInput,
                                    onValueChange = { devCallRoomInput = it },
                                    label = { Text("Room Code", fontSize = 10.sp) },
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth()
                                )
                                devCallState.incomingCall?.let { inc ->
                                    Surface(color = GxWarningSoft, shape = GxShapeSm, modifier = Modifier.fillMaxWidth()) {
                                        Column(modifier = Modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                            Text("Incoming Dev Call from ${inc.callerId} (room ${inc.channelName})", color = GxWarning, fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                                Button(
                                                    onClick = { DevVoiceCallBridge.acceptOrJoinCall(context, inc.channelName, sendAcceptAction = true) },
                                                    colors = ButtonDefaults.buttonColors(containerColor = GxSafe),
                                                    shape = GxShapeSm
                                                ) { Text("Accept Call", fontSize = 10.sp, color = GxBase, fontWeight = FontWeight.Bold) }
                                                OutlinedButton(
                                                    onClick = { DevVoiceCallBridge.declineIncomingCall(context) },
                                                    shape = GxShapeSm
                                                ) { Text("Decline", fontSize = 10.sp, color = GxDanger) }
                                            }
                                        }
                                    }
                                }
                                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    if (devCallState.status !in setOf("CONNECTED", "PAUSED", "CONNECTING")) {
                                        Button(
                                            onClick = { DevVoiceCallBridge.acceptOrJoinCall(context, devCallRoomInput, sendAcceptAction = false) },
                                            shape = GxShapeSm
                                        ) { Text("Join Dev Call", fontSize = 10.sp) }
                                        OutlinedButton(
                                            onClick = {
                                                if (devCallState.status == "LISTENING") DevVoiceCallBridge.stopListeningForCalls()
                                                else DevVoiceCallBridge.startListeningForCalls(context)
                                            },
                                            shape = GxShapeSm
                                        ) { Text(if (devCallState.status == "LISTENING") "Stop Listening" else "Listen for Calls", fontSize = 10.sp) }
                                    } else {
                                        OutlinedButton(
                                            onClick = { DevVoiceCallBridge.toggleMute() },
                                            shape = GxShapeSm
                                        ) { Text(if (devCallState.isMuted) "Unmute" else "Mute", fontSize = 10.sp) }
                                        Button(
                                            onClick = { DevVoiceCallBridge.togglePauseCall(context) },
                                            colors = ButtonDefaults.buttonColors(containerColor = GxWarning),
                                            shape = GxShapeSm
                                        ) { Text(if (devCallState.isPaused) "Resume Audio" else "Pause Audio", fontSize = 10.sp, color = GxBase, fontWeight = FontWeight.Bold) }
                                        Button(
                                            onClick = {
                                                DevVoiceCallBridge.endCall(notifyPeer = true)
                                                scope.launch { delay(500); reloadAll(preferIncidentId = devCallState.callIncidentId.ifBlank { null }) }
                                            },
                                            colors = ButtonDefaults.buttonColors(containerColor = GxDanger),
                                            shape = GxShapeSm
                                        ) { Text("End Call", fontSize = 10.sp) }
                                    }
                                }
                                if (devCallState.callIncidentId.isNotBlank()) {
                                    Text(
                                        "Incident: ${devCallState.callIncidentId} · RX: ${devCallState.rxBytes} B (${devCallState.rxChunks} ch) · Whisper WS: ${if (devCallState.whisperStreamingConnected) "LIVE" else "OFF"}",
                                        color = GxTextLo,
                                        fontSize = 9.sp,
                                        fontFamily = FontFamily.Monospace
                                    )
                                }
                                if (devCallState.partialTranscript.isNotBlank()) {
                                    Surface(color = GxSurfaceAlt, shape = GxShapeSm, modifier = Modifier.fillMaxWidth()) {
                                        Text("Live: ${devCallState.partialTranscript}", color = GxPrimary, fontSize = 10.5.sp, modifier = Modifier.padding(6.dp))
                                    }
                                }
                                if (devCallState.finalTranscripts.isNotEmpty()) {
                                    Surface(color = GxSurfaceAlt, shape = GxShapeSm, modifier = Modifier.fillMaxWidth()) {
                                        Text(devCallState.finalTranscripts.joinToString(" "), color = GxTextHi, fontSize = 10.5.sp, modifier = Modifier.padding(6.dp))
                                    }
                                }
                                devCallState.preliminaryWarning?.let { w ->
                                    Surface(color = GxWarningSoft, shape = GxShapeSm, modifier = Modifier.fillMaxWidth()) {
                                        Text("Stage A Call Warning: $w", color = GxWarning, fontSize = 10.5.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(6.dp))
                                    }
                                }
                                devCallState.neuralRiskBand?.let { band ->
                                    Surface(
                                        color = if (band == "HIGH" || band == "CRITICAL") GxDangerSoft else GxSafeSoft,
                                        shape = GxShapeSm,
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Column(modifier = Modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                            Text(
                                                "Stage B Neural Call Verdict: $band · ${devCallState.neuralCategory.orEmpty()}",
                                                color = if (band == "HIGH" || band == "CRITICAL") GxDanger else GxSafe,
                                                fontSize = 10.5.sp,
                                                fontWeight = FontWeight.Bold
                                            )
                                            devCallState.neuralExplanation?.let { Text(it, color = GxTextHi, fontSize = 10.sp) }
                                            devCallState.neuralModelIdentity?.let { Text("Source: $it", color = GxTextLo, fontSize = 8.5.sp, fontFamily = FontFamily.Monospace) }
                                            if (band == "HIGH" || band == "CRITICAL" || band == "REVIEW") {
                                                Button(
                                                    onClick = {
                                                        pendingAlertDialogTarget = Triple(
                                                            devCallState.callIncidentId,
                                                            band,
                                                            devCallState.neuralCategory ?: "SUSPICIOUS_CALL"
                                                        )
                                                    },
                                                    colors = ButtonDefaults.buttonColors(containerColor = GxDanger),
                                                    shape = GxShapeSm
                                                ) { Text("Alert Trusted Contact", fontSize = 10.sp) }
                                            }
                                        }
                                    }
                                }
                                devCallState.actionReceipt?.let { Text(it, color = GxSafe, fontSize = 9.sp, fontFamily = FontFamily.Monospace) }
                                devCallState.error?.let { Text(it, color = GxDanger, fontSize = 9.5.sp) }
                                if (devCallState.callIncidentId.isNotBlank() && devCallState.status == "ENDED") {
                                    TextButton(onClick = {
                                        scope.launch {
                                            reloadAll(preferIncidentId = devCallState.callIncidentId)
                                            selectedTab = 1
                                        }
                                    }) { Text("Open Call Incident Timeline →", fontSize = 10.5.sp) }
                                }
                            }
                        }
                    }
                    // Phase 2: Direct interactive incident creation from ANY unseen message or URL
                    item {
                        Card(
                            colors = CardDefaults.cardColors(containerColor = GxSurface),
                            border = BorderStroke(1.dp, GxPrimary.copy(alpha = 0.5f)),
                            shape = GxShapeMd,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("LIVE INCIDENT SCAN → TRUSTLEDGER", color = GxPrimary, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.7.sp)
                                Text(
                                    "Enter any unseen message or URL. Runs the live Guardian pipeline, records hash-chained events, syncs if connected, and opens the Timeline.",
                                    color = GxTextMid,
                                    fontSize = 11.sp
                                )
                                OutlinedTextField(
                                    value = scanInput,
                                    onValueChange = { scanInput = it; scanError = null },
                                    label = { Text("Suspicious or benign message / URL", fontSize = 11.sp) },
                                    placeholder = { Text("e.g. Urgent bank KYC alert: enter OTP at https://...", fontSize = 11.sp) },
                                    modifier = Modifier.fillMaxWidth(),
                                    minLines = 2,
                                    maxLines = 4
                                )
                                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    listOf(
                                        "Benign" to "Consumer awareness reminder: real bank staff never ask for OTP, UPI PIN, or APK downloads.",
                                        "Financial Scam" to "Urgent bank notice: verify PAN & share 6-digit OTP immediately at https://kyc-update-alert.example/verify or account blocked.",
                                        "Ambiguous" to "Hi, calling regarding your account verification from our office. Please confirm when you are free to discuss.",
                                        "Hinglish" to "Bhai aapka SBI account band hone wala hai, turant KYC link https://sbi-kyc-help.example/login par OTP bhejo.",
                                        "Unseen URL" to "https://secure-parcel-reattempt-fee.example/pay?ref=8821",
                                        "Normal Bank Chat" to "Thanks for transferring Rs 1,250 for dinner tonight. Received in my bank account, no OTP or link needed."
                                    ).forEach { (chipLabel, sampleText) ->
                                        FilterChip(
                                            selected = false,
                                            onClick = {
                                                scanInput = sampleText
                                                scanError = null
                                            },
                                            label = { Text(chipLabel, fontSize = 10.sp) }
                                        )
                                    }
                                }
                                if (isAnalyzing) {
                                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                                    val stageLabels = listOf(
                                        "1. Immediate deterministic risk screening",
                                        "2. Preliminary warning check",
                                        "3. Neural AI investigation (async)",
                                        "4. Authorized investigative tools",
                                        "5. Updated assessment & ledger persistence",
                                        "6. Backend sync & checkpoint verification"
                                    )
                                    val stageLabel = stageLabels.getOrNull(currentStageIndex - 1) ?: "Preparing investigation..."
                                    Text("Active stage: $stageLabel", color = GxPrimary, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                                }
                                if (stageTimingsText.isNotEmpty()) {
                                    Surface(color = GxSurfaceAlt, shape = GxShapeSm, modifier = Modifier.fillMaxWidth()) {
                                        Column(modifier = Modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                            Text("EXECUTION STAGES (ACTUAL TIMINGS)", color = GxTextLo, fontSize = 9.sp, fontWeight = FontWeight.Bold)
                                            stageTimingsText.forEach { line ->
                                                Text(line, color = GxTextHi, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                                            }
                                        }
                                    }
                                }
                                fastStageBanner?.let { banner ->
                                    Surface(color = GxPrimarySoft, shape = GxShapeSm, modifier = Modifier.fillMaxWidth()) {
                                        Text(banner, color = GxTextHi, fontSize = 11.sp, modifier = Modifier.padding(8.dp))
                                    }
                                }
                                scanError?.let { err ->
                                    Text(err, color = GxDanger, fontSize = 11.sp)
                                }
                                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Button(
                                        enabled = !isAnalyzing,
                                        onClick = {
                                            val cleanText = scanInput.trim()
                                            if (cleanText.isBlank()) {
                                                scanError = "Enter a message or URL first."
                                                return@Button
                                            }
                                            if (isAnalyzing || activeScanJob?.isActive == true) return@Button
                                            val myEpoch = ++activeScanEpoch
                                            isAnalyzing = true
                                            scanError = null
                                            currentStageIndex = 1
                                            stageTimingsText = emptyList()
                                            val stagedLines = mutableListOf<String>()
                                            fastStageBanner = "Preliminary Risk Assessment: screening input..."
                                            val tTotalStart = System.currentTimeMillis()
                                            activeScanJob = scope.launch {
                                                try {
                                                    TrustLedgerConfig.setEnabled(context, true)
                                                    val sid = "tl-live-" + UUID.randomUUID().toString().replace("-", "").take(8)
                                                    val looksLikeUrl = cleanText.startsWith("http://", ignoreCase = true) ||
                                                        cleanText.startsWith("https://", ignoreCase = true) ||
                                                        cleanText.startsWith("hxxp", ignoreCase = true)
                                                    val channel = if (looksLikeUrl && !cleanText.contains(" ")) {
                                                        CanonicalInputType.URL
                                                    } else {
                                                        CanonicalInputType.MESSAGE
                                                    }
                                                    val urlMatches = Regex("""(?:https?://|hxxps?://)[^\s<>"\)]+""", RegexOption.IGNORE_CASE)
                                                        .findAll(cleanText).map { it.value }.distinct().toList()
                                                    val digest = TrustLedgerCanonicalizer.sha256Prefix(cleanText, 12)
                                                    TrustLedgerRecorder.recordAsync(
                                                        context = context,
                                                        incidentId = sid,
                                                        sessionId = sid,
                                                        eventType = TrustLedgerEventType.TRANSCRIPT_CAPTURED,
                                                        actor = "TrustLedgerUI",
                                                        riskBand = "UNKNOWN",
                                                        summary = "stage=USER_SUBMITTED channel=${channel.name} digest=$digest urls=${urlMatches.size}"
                                                    )
                                                    val obs = SecurityObservation(
                                                        sessionId = sid,
                                                        inputChannel = channel,
                                                        source = "user_manual_scan",
                                                        language = if (Regex("""\b(bhai|aapka|turant|bhejo|mera|nahi|hai)\b""", RegexOption.IGNORE_CASE).containsMatchIn(cleanText)) "hi-Latn" else "en",
                                                        rawContent = cleanText.take(4096),
                                                        extractedUrls = urlMatches,
                                                        authorizationContext = SgiGuardianRuntime.resolveTrustedAuthorization(
                                                            context = context,
                                                            sessionId = sid,
                                                            isCallObservation = false,
                                                            explicitSubmissionByUser = true
                                                        )
                                                    )
                                                    // Auto-recover previously consented local Qwen AI if transiently down
                                                    val neuralActive = withContext(Dispatchers.IO) {
                                                        SgiGuardianRuntime.ensureResearchAiHealthyOrRecover(context)
                                                    } || SgiGuardianRuntime.runtimeStatus.value.nativeLifecycleState ==
                                                        com.susagi.edgeai.ModelManager.ModelLifecycleState.READY
                                                    val orch = SgiGuardianRuntime.getOrchestrator(context)
                                                    var stage1Ms = 0L
                                                    val tInvestStart = System.currentTimeMillis()
                                                    val trace = withContext(Dispatchers.IO) {
                                                        orch.investigate(
                                                            observation = obs,
                                                            onFastGuardianResult = { fast: FastGuardianStageResult ->
                                                                stage1Ms = fast.fastScreeningLatencyMs
                                                                // Stage A: Persist preliminary deterministic assessment separately in TrustLedger
                                                                TrustLedgerRecorder.recordAsync(
                                                                    context = context,
                                                                    incidentId = sid,
                                                                    sessionId = sid,
                                                                    eventType = TrustLedgerEventType.WARNING_PRESENTED,
                                                                    actor = "FastDeterministicScreen",
                                                                    modelIdentity = "OFFLINE_DETERMINISTIC",
                                                                    riskBand = fast.preliminaryRiskBand.name,
                                                                    summary = "stage=PRELIMINARY_ASSESSMENT risk=${fast.preliminaryRiskBand.name} category=${fast.preliminaryThreatCategory} latencyMs=${fast.fastScreeningLatencyMs}",
                                                                    evidenceRefs = fast.fastEvidenceIds
                                                                )
                                                                scope.launch(Dispatchers.Main) {
                                                                    if (myEpoch != activeScanEpoch) return@launch
                                                                    currentStageIndex = if (neuralActive) 3 else 4
                                                                    stagedLines.add("Stage A · Preliminary Risk Assessment: ${fast.fastScreeningLatencyMs} ms (${fast.preliminaryRiskBand}, deterministic)")
                                                                    stageTimingsText = stagedLines.toList()
                                                                    fastStageBanner = if (neuralActive) {
                                                                        "Preliminary Risk Assessment: ${fast.preliminaryRiskBand} (${fast.fastScreeningLatencyMs} ms, deterministic) · AI Investigation in Progress..."
                                                                    } else {
                                                                        "Preliminary Risk Assessment: ${fast.preliminaryRiskBand} (${fast.fastScreeningLatencyMs} ms, deterministic) · Neural AI unavailable — running tools..."
                                                                    }
                                                                }
                                                            }
                                                        )
                                                    }
                                                    if (myEpoch != activeScanEpoch) return@launch
                                                    val tInvestMs = System.currentTimeMillis() - tInvestStart
                                                    val execModel = SgiGuardianRuntime.resolveExecutedModelIdentity(
                                                        trace,
                                                        SgiGuardianRuntime.activeRemoteReferenceClientSnapshot()?.capability?.originClassification
                                                    )
                                                    val genuineNeural = trace.inferenceTelemetry?.isGenuineModelExecution == true
                                                    val neuralTel = trace.inferenceTelemetry
                                                    val neuralMs = if (neuralTel != null && neuralTel.generationStartedAtMs > 0L && neuralTel.generationCompletedAtMs >= neuralTel.generationStartedAtMs) {
                                                        neuralTel.generationCompletedAtMs - neuralTel.generationStartedAtMs
                                                    } else 0L
                                                    if (stage1Ms == 0L) {
                                                        stagedLines.add("Stage 1 · Fast screening: ${trace.fastGuardianPreliminary?.fastScreeningLatencyMs ?: 0L} ms (deterministic)")
                                                    }
                                                    stagedLines.add(
                                                        if (genuineNeural) "Stage 3 · Neural reasoning: $neuralMs ms (${trace.aiModelUsed})"
                                                        else "Stage 3 · Neural reasoning: unavailable/skipped"
                                                    )
                                                    stagedLines.add(
                                                        "Stage 4 · Tools executed (${trace.toolCallsExecuted.size}): ${trace.toolCallsExecuted.joinToString(",") { it.toolId }.ifBlank { "none" }}"
                                                    )
                                                    stagedLines.add(
                                                        "Stage 5 · Assessment persisted: ${trace.canonicalAssessment.riskBand} (${tInvestMs} ms) · ${SgiGuardianRuntime.formatHumanModelProvenance(execModel)}"
                                                    )
                                                    currentStageIndex = 6
                                                    stageTimingsText = stagedLines.toList()

                                                    val tSyncStart = System.currentTimeMillis()
                                                    SgiGuardianRuntime.recordDirectInvestigationTrace(trace)
                                                    withContext(Dispatchers.IO) {
                                                        TrustLedgerRecorder.drainPendingWrites(context, timeoutMs = 5_000L)
                                                        if (!TrustLedgerConfig.isDemoSyncDelayed(context)) {
                                                            syncManager.syncPendingEvents()
                                                        }
                                                    }
                                                    val tSyncMs = System.currentTimeMillis() - tSyncStart
                                                    reloadAll(preferIncidentId = sid)
                                                    val finalLevel = incidents.firstOrNull { it.incidentId == sid }?.integrityLevel?.name ?: "PENDING"
                                                    stagedLines.add("Stage 6 · Backend sync/verify: $tSyncMs ms ($finalLevel)")
                                                    stageTimingsText = stagedLines.toList()
                                                    val totalMs = System.currentTimeMillis() - tTotalStart
                                                    fastStageBanner = "Completed $sid in $totalMs ms · ${trace.canonicalAssessment.riskBand} · ${SgiGuardianRuntime.formatHumanModelProvenance(execModel)}"
                                                    selectedTab = 1
                                                } catch (_: CancellationException) {
                                                    fastStageBanner = "Analysis cancelled safely — no partial assessment finalized."
                                                } catch (t: Throwable) {
                                                    scanError = "Analysis failed: ${t.message ?: t.javaClass.simpleName}"
                                                } finally {
                                                    isAnalyzing = false
                                                    currentStageIndex = 0
                                                    activeScanJob = null
                                                }
                                            }
                                        },
                                        colors = ButtonDefaults.buttonColors(containerColor = GxPrimary),
                                        shape = GxShapeSm
                                    ) {
                                        Text(if (isAnalyzing) "Analyzing..." else "Analyze & Record Incident", fontSize = 12.sp)
                                    }
                                    if (isAnalyzing) {
                                        OutlinedButton(
                                            onClick = { activeScanJob?.cancel() },
                                            shape = GxShapeSm
                                        ) {
                                            Text("Cancel", color = GxDanger, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Phase 3: Overview Metrics, Connectivity, Sync & Retry
                    item {
                        Card(
                            colors = CardDefaults.cardColors(containerColor = GxSurface),
                            border = BorderStroke(1.dp, GxBorder),
                            shape = GxShapeMd,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("LEDGER INTEGRITY OVERVIEW", color = GxTextLo, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                FlowRow(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    MetricPill("Incidents", "$totalIncidents", GxPrimary)
                                    MetricPill("Backend Ver.", "$backendVerifiedCount", GxSafe)
                                    MetricPill("Local Chain", "$localChainCount", GxPrimary)
                                    MetricPill("Pending", "$pendingSync", GxWarning)
                                    MetricPill("Incomplete", "$incompleteCount", if (incompleteCount > 0) GxDanger else GxSafe)
                                    MetricPill("Violations", "$violationCount", if (violationCount > 0) GxDanger else GxSafe)
                                }
                                if (syncSnapshot.isSyncing) {
                                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                                    Text("Synchronizing with TrustLedger backend...", color = GxPrimary, fontSize = 11.sp)
                                }
                                Text("Connectivity: $backendStatusText", color = GxTextMid, fontSize = 11.sp)
                                if (totalLoss > 0) {
                                    Text(
                                        "Incomplete audit alert: queue/write losses=$totalLoss (incomplete incidents cannot verify)",
                                        color = GxDanger,
                                        fontSize = 11.sp,
                                        fontWeight = FontWeight.SemiBold
                                    )
                                }
                                val ckpt = syncSnapshot.lastCheckpoint ?: activeCheckpoint
                                Text(
                                    text = if (ckpt != null) {
                                        "Last Checkpoint: ${ckpt.checkpointId} (seq=${ckpt.lastSequenceNumber}, backend=${ckpt.isProductionBackend}, ${ckpt.providerLabel})"
                                    } else {
                                        "Last Checkpoint: UNAVAILABLE (pending sync)"
                                    },
                                    color = GxTextMid,
                                    fontSize = 11.sp
                                )
                                syncSnapshot.lastSyncError?.let { err ->
                                    Text("Last sync notice: $err", color = GxWarning, fontSize = 11.sp)
                                }
                                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Button(
                                        enabled = !syncSnapshot.isSyncing,
                                        onClick = {
                                            scope.launch {
                                                syncManager.syncPendingEvents()
                                                probeBackend()
                                                reloadAll()
                                            }
                                        },
                                        colors = ButtonDefaults.buttonColors(containerColor = GxPrimary),
                                        shape = GxShapeSm
                                    ) {
                                        Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(15.dp))
                                        Spacer(Modifier.width(6.dp))
                                        Text(if (syncSnapshot.lastSyncError != null) "Retry Sync" else "Sync & Verify", fontSize = 12.sp)
                                    }
                                    OutlinedButton(onClick = { scope.launch { probeBackend(); reloadAll() } }, shape = GxShapeSm) {
                                        Text("Refresh", fontSize = 12.sp, color = GxTextHi)
                                    }
                                    OutlinedButton(onClick = { showBackendConfig = !showBackendConfig }, shape = GxShapeSm) {
                                        Text(if (showBackendConfig) "Hide Config" else "Backend Config", fontSize = 12.sp, color = GxTextHi)
                                    }
                                }
                                if (showBackendConfig) {
                                    Surface(color = GxSurfaceAlt, shape = GxShapeSm, border = BorderStroke(1.dp, GxBorder), modifier = Modifier.fillMaxWidth()) {
                                        Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                            Text("Runtime Backend Configuration (not stored in APK)", color = GxTextLo, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                            OutlinedTextField(
                                                value = backendUrlInput,
                                                onValueChange = { backendUrlInput = it },
                                                label = { Text("Backend URL (http://10.0.2.2:3001 or HTTPS)", fontSize = 10.sp) },
                                                singleLine = true,
                                                modifier = Modifier.fillMaxWidth()
                                            )
                                            OutlinedTextField(
                                                value = callingKeyInput,
                                                onValueChange = { callingKeyInput = it },
                                                label = { Text("Optional Calling App Key (for signed session)", fontSize = 10.sp) },
                                                visualTransformation = PasswordVisualTransformation(),
                                                singleLine = true,
                                                modifier = Modifier.fillMaxWidth()
                                            )
                                            Button(
                                                onClick = {
                                                    VoipCallViewModel.saveBackendConfig(context, backendUrlInput, callingKeyInput)
                                                    scope.launch {
                                                        probeBackend()
                                                        reloadAll()
                                                    }
                                                },
                                                shape = GxShapeSm
                                            ) {
                                                Text("Save & Test Connection", fontSize = 11.sp)
                                            }
                                            Spacer(Modifier.height(6.dp))
                                            Text("Local Neural AI Research Server (Experimental · RESEARCH_REFERENCE)", color = GxTextLo, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                            Text(aiConnectionStatus, color = GxTextMid, fontSize = 10.sp)
                                            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                                if (stagedAiCfg != null) {
                                                    Button(
                                                        enabled = !aiBusy,
                                                        onClick = {
                                                            aiBusy = true
                                                            aiConnectionStatus = "Verifying pinned TLS & adapter SHA-256..."
                                                            scope.launch {
                                                                val res = SgiGuardianRuntime.connectStagedLocalResearchAi(context, grantConsentNow = true)
                                                                aiConnectionStatus = res.getOrElse { "Connect failed: ${it.message}" }
                                                                aiBusy = false
                                                            }
                                                        },
                                                        colors = ButtonDefaults.buttonColors(containerColor = GxWarning),
                                                        shape = GxShapeSm
                                                    ) {
                                                        Text(if (aiBusy) "Connecting..." else "Connect Local Qwen AI", fontSize = 11.sp, color = GxBase, fontWeight = FontWeight.Bold)
                                                    }
                                                }
                                                if (SgiGuardianRuntime.activeRemoteReferenceClientSnapshot() != null) {
                                                    OutlinedButton(
                                                        onClick = {
                                                            SgiGuardianRuntime.disconnectRemoteReferenceModel()
                                                            aiConnectionStatus = "Disconnected — reverted to Offline Deterministic Screening"
                                                        },
                                                        shape = GxShapeSm
                                                    ) {
                                                        Text("Disconnect AI", fontSize = 11.sp, color = GxDanger)
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                if (!showBackendConfig && stagedAiCfg != null &&
                                    runtimeStatus.capabilityTierLabel != com.susagi.agent.orchestration.CapabilityTierLabel.GENUINE_REMOTE_RESEARCH_INFERENCE
                                ) {
                                    Surface(color = GxWarningSoft, shape = GxShapeSm, border = BorderStroke(1.dp, GxWarning.copy(alpha = 0.4f)), modifier = Modifier.fillMaxWidth()) {
                                        Row(
                                            modifier = Modifier.padding(8.dp).fillMaxWidth(),
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.SpaceBetween
                                        ) {
                                            Text(
                                                "Local Qwen AI (${stagedAiCfg!!.modelLabel}) staged — Experimental",
                                                color = GxTextHi,
                                                fontSize = 10.sp,
                                                modifier = Modifier.weight(1f)
                                            )
                                            Spacer(Modifier.width(8.dp))
                                            Button(
                                                enabled = !aiBusy,
                                                onClick = {
                                                    aiBusy = true
                                                    aiConnectionStatus = "Connecting pinned TLS..."
                                                    scope.launch {
                                                        val res = SgiGuardianRuntime.connectStagedLocalResearchAi(context, grantConsentNow = true)
                                                        aiConnectionStatus = res.getOrElse { "Connect failed: ${it.message}" }
                                                        aiBusy = false
                                                    }
                                                },
                                                colors = ButtonDefaults.buttonColors(containerColor = GxWarning),
                                                shape = GxShapeSm
                                            ) {
                                                Text(if (aiBusy) "..." else "Enable AI", fontSize = 10.sp, color = GxBase, fontWeight = FontWeight.Bold)
                                            }
                                        }
                                    }
                                }
                                if (!showBackendConfig && runtimeStatus.capabilityTierLabel == com.susagi.agent.orchestration.CapabilityTierLabel.GENUINE_REMOTE_RESEARCH_INFERENCE) {
                                    Surface(color = GxSafeSoft, shape = GxShapeSm, border = BorderStroke(0.5.dp, GxSafe.copy(alpha = 0.4f)), modifier = Modifier.fillMaxWidth()) {
                                        Text(
                                            "Active AI: ${runtimeStatus.hostedStatusLabel} (Experimental — sensitive auto-actions disabled)",
                                            color = GxSafe,
                                            fontSize = 10.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            modifier = Modifier.padding(8.dp)
                                        )
                                    }
                                }
                            }
                        }
                    }

                    if (incidents.isEmpty()) {
                        item {
                            Surface(color = GxSurfaceAlt, shape = GxShapeMd, border = BorderStroke(1.dp, GxBorder), modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(16.dp)) {
                                    Text("No runtime incidents recorded yet.", color = GxTextHi, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                                    Spacer(Modifier.height(4.dp))
                                    Text(
                                        "Use Live Incident Scan above to analyze an unseen message or URL, start a Guardian call, or inspect Demo Sandbox.",
                                        color = GxTextMid,
                                        fontSize = 12.sp
                                    )
                                }
                            }
                        }
                    } else {
                        items(incidents, key = { it.incidentId }) { inc ->
                            Card(
                                colors = CardDefaults.cardColors(containerColor = GxSurface),
                                border = BorderStroke(1.dp, GxBorder),
                                shape = GxShapeMd,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        selectedIncidentId = inc.incidentId
                                        scope.launch {
                                            reloadAll(preferIncidentId = inc.incidentId)
                                            selectedTab = 1
                                        }
                                    }
                            ) {
                                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                        Text(inc.incidentId, color = GxTextHi, fontWeight = FontWeight.Bold, fontSize = 13.sp, fontFamily = FontFamily.Monospace)
                                        IntegrityBadge(inc.integrityLevel)
                                    }
                                    Text(
                                        "Risk: ${inc.latestRiskBand} · Events: ${inc.eventCount} · Pending: ${inc.pendingSyncCount} · Losses: ${inc.missedOrFailedCount}",
                                        color = GxTextMid,
                                        fontSize = 11.sp
                                    )
                                    Text(
                                        "Assessment Source: ${SgiGuardianRuntime.formatHumanModelProvenance(inc.modelIdentity)}",
                                        color = GxTextLo,
                                        fontSize = 11.sp
                                    )
                                }
                            }
                        }
                    }
                }
            }

            1 -> {
                val activeIncSummary = incidents.firstOrNull { it.incidentId == selectedIncidentId }
                val activeTrace = recentTraces.firstOrNull {
                    it.observation.sessionId == selectedIncidentId || it.incidentId == selectedIncidentId
                }
                LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxSize()) {
                    item {
                        IncidentIntelligenceCard(
                            incidentId = selectedIncidentId ?: "NONE",
                            summary = activeIncSummary,
                            trace = activeTrace,
                            events = timelineEvents,
                            checkpoint = activeCheckpoint,
                            syncSnapshot = syncSnapshot,
                            verificationDurationUs = verificationReport?.verificationDurationUs ?: 0L,
                            onCloneToSandbox = selectedIncidentId?.takeIf { timelineEvents.isNotEmpty() }?.let { incId ->
                                {
                                    scope.launch(Dispatchers.IO) {
                                        repo.demoCloneIncident(incId)
                                        withContext(Dispatchers.Main) { clonedSourceIncidentId = incId }
                                        reloadAll(preferIncidentId = incId)
                                        withContext(Dispatchers.Main) { selectedTab = 2 }
                                    }
                                }
                            },
                            onAlertTrustedContact = selectedIncidentId?.let { incId ->
                                {
                                    val rBand = activeIncSummary?.latestRiskBand ?: activeTrace?.canonicalAssessment?.riskBand?.name ?: "HIGH"
                                    val tCat = activeTrace?.canonicalAssessment?.threatCategory?.ifBlank { "Suspicious Activity" } ?: "Suspicious Activity"
                                    pendingAlertDialogTarget = Triple(incId, rBand, tCat)
                                }
                            },
                            activeCompanionAlert = companionAlert?.takeIf { it.incidentId == selectedIncidentId }
                        )
                    }
                    item {
                        VerificationCard(
                            title = "INCIDENT INTEGRITY VERIFICATION",
                            incidentId = selectedIncidentId ?: "NONE",
                            report = verificationReport,
                            isDemo = false,
                            onVerify = { scope.launch { reloadAll() } },
                            onSendSmsFallback = selectedIncidentId?.let { incId ->
                                {
                                    val riskBand = incidents.firstOrNull { it.incidentId == incId }?.latestRiskBand ?: "HIGH"
                                    val prepared = TrustedContactAlertSender.prepareNativeSmsAlert(
                                        context = context,
                                        incidentId = incId,
                                        riskBand = riskBand,
                                        threatCategory = "SuSagi Verified Threat"
                                    )
                                    val launchRes = TrustedContactAlertSender.launchNativeSmsComposer(context, prepared)
                                    smsFallbackStatus = "${launchRes.deliveryState.name} (${launchRes.reason})"
                                    scope.launch {
                                        TrustLedgerRecorder.drainPendingWrites(context)
                                        reloadAll()
                                    }
                                }
                            },
                            smsFallbackStatus = smsFallbackStatus
                        )
                    }
                    if (timelineEvents.isEmpty()) {
                        item {
                            Surface(color = GxSurfaceAlt, shape = GxShapeMd, modifier = Modifier.fillMaxWidth()) {
                                Text(
                                    "Select an incident in Overview or run Live Incident Scan to inspect its timeline.",
                                    color = GxTextMid,
                                    fontSize = 12.sp,
                                    modifier = Modifier.padding(14.dp)
                                )
                            }
                        }
                    } else {
                        items(timelineEvents, key = { it.eventId }) { ev ->
                            LedgerEventRow(
                                ev = ev,
                                checkpoint = activeCheckpoint,
                                verificationDurationUs = verificationReport?.verificationDurationUs ?: 0L,
                                providerLabel = activeCheckpoint?.providerLabel ?: syncSnapshot.lastSyncProvider
                            )
                        }
                    }
                }
            }

            else -> {
                LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxSize()) {
                    item {
                        Card(
                            colors = CardDefaults.cardColors(containerColor = GxWarningSoft),
                            border = BorderStroke(1.dp, GxWarning.copy(alpha = 0.5f)),
                            shape = GxShapeMd,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("ISOLATED HACKATHON DEMO SANDBOX", color = GxWarning, fontWeight = FontWeight.Bold, fontSize = 11.sp)
                                Text(
                                    "Operates strictly on synthetic/cloned copies (`trustledger_demo_events`). Genuine user incidents are never modified.",
                                    color = GxTextHi,
                                    fontSize = 11.sp
                                )
                                if (incidents.isNotEmpty()) {
                                    Text("Clone Real Incident into Sandbox:", color = GxTextMid, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                        incidents.take(3).forEach { inc ->
                                            FilterChip(
                                                selected = clonedSourceIncidentId == inc.incidentId,
                                                onClick = {
                                                    scope.launch(Dispatchers.IO) {
                                                        repo.demoCloneIncident(inc.incidentId)
                                                        withContext(Dispatchers.Main) { clonedSourceIncidentId = inc.incidentId }
                                                        reloadAll()
                                                    }
                                                },
                                                label = { Text("Clone ${inc.incidentId}", fontSize = 10.sp) }
                                            )
                                        }
                                    }
                                }
                                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    OutlinedButton(onClick = { scope.launch(Dispatchers.IO) { repo.demoModifyEvent(); reloadAll() } }) {
                                        Text("Modify Event", fontSize = 11.sp)
                                    }
                                    OutlinedButton(onClick = { scope.launch(Dispatchers.IO) { repo.demoDeleteMiddleEvent(); reloadAll() } }) {
                                        Text("Delete Middle", fontSize = 11.sp)
                                    }
                                    OutlinedButton(onClick = { scope.launch(Dispatchers.IO) { repo.demoTruncateTailEvent(); reloadAll() } }) {
                                        Text("Truncate Tail", fontSize = 11.sp)
                                    }
                                    OutlinedButton(onClick = { scope.launch(Dispatchers.IO) { repo.demoReorderEvents(); reloadAll() } }) {
                                        Text("Reorder Events", fontSize = 11.sp)
                                    }
                                    OutlinedButton(onClick = { scope.launch(Dispatchers.IO) { repo.demoReplayEvent(); reloadAll() } }) {
                                        Text("Replay Event", fontSize = 11.sp)
                                    }
                                    OutlinedButton(onClick = {
                                        demoDelaySync = !demoDelaySync
                                        TrustLedgerConfig.setDemoSyncDelayed(context, demoDelaySync)
                                        scope.launch { probeBackend() }
                                    }) {
                                        Text(if (demoDelaySync) "Resume Sync" else "Delay Sync", fontSize = 11.sp)
                                    }
                                    Button(
                                        onClick = {
                                            val srcId = clonedSourceIncidentId
                                            scope.launch(Dispatchers.IO) {
                                                if (srcId != null) repo.demoCloneIncident(srcId) else repo.ensureCleanDemoDataset()
                                                reloadAll()
                                            }
                                        },
                                        colors = ButtonDefaults.buttonColors(containerColor = GxSafe)
                                    ) {
                                        Text(if (clonedSourceIncidentId != null) "Restore Cloned Copy" else "Restore Clean Demo", fontSize = 11.sp)
                                    }
                                    if (clonedSourceIncidentId != null) {
                                        OutlinedButton(onClick = {
                                            scope.launch(Dispatchers.IO) {
                                                repo.ensureCleanDemoDataset()
                                                withContext(Dispatchers.Main) { clonedSourceIncidentId = null }
                                                reloadAll()
                                            }
                                        }) {
                                            Text("Reset Synthetic", fontSize = 11.sp)
                                        }
                                    }
                                }
                            }
                        }
                    }
                    item {
                        VerificationCard(
                            title = "DEMO SANDBOX VERIFIER RESULT",
                            incidentId = TrustLedgerRepository.DEMO_INCIDENT_ID,
                            report = demoReport,
                            isDemo = true,
                            onVerify = { scope.launch { reloadAll() } }
                        )
                    }
                    // Directive 023 Phase 7: Real Interactive On-Device Integrity Benchmark
                    item {
                        Card(
                            colors = CardDefaults.cardColors(containerColor = GxSurface),
                            border = BorderStroke(1.dp, GxPrimary.copy(alpha = 0.45f)),
                            shape = GxShapeMd,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text("INTERACTIVE INTEGRITY BENCHMARK (ON-DEVICE)", color = GxPrimary, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.6.sp)
                                Text(
                                    "Executes genuine TrustLedgerCanonicalizer & TrustLedgerVerifier checks on isolated synthetic chains. Never touches real user incidents.",
                                    color = GxTextMid,
                                    fontSize = 10.5.sp
                                )
                                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    listOf(100, 1_000, 10_000).forEach { cnt ->
                                        FilterChip(
                                            selected = benchCount == cnt,
                                            onClick = { benchCount = cnt },
                                            label = { Text("$cnt events", fontSize = 10.sp) }
                                        )
                                    }
                                    Button(
                                        onClick = {
                                            benchJob?.cancel()
                                            benchJob = scope.launch {
                                                benchBusy = true
                                                try {
                                                    benchResult = TrustLedgerBenchmarkRunner.run(benchCount, trialsPerAttack = 5)
                                                } catch (_: kotlinx.coroutines.CancellationException) {
                                                    // Cancelled cleanly
                                                } finally {
                                                    benchBusy = false
                                                }
                                            }
                                        },
                                        enabled = !benchBusy,
                                        shape = GxShapeSm
                                    ) {
                                        Text(if (benchBusy) "Running..." else "Run Integrity Benchmark", fontSize = 10.sp)
                                    }
                                    if (benchBusy) {
                                        OutlinedButton(
                                            onClick = { benchJob?.cancel() },
                                            shape = GxShapeSm
                                        ) {
                                            Text("Cancel", color = GxDanger, fontSize = 10.sp)
                                        }
                                    }
                                }
                                if (benchBusy) {
                                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                                }
                                benchResult?.let { br ->
                                    val tStr = remember(br.measuredAtMs) { SimpleDateFormat("HH:mm:ss", Locale.US).format(Date(br.measuredAtMs)) }
                                    Surface(color = GxSafeSoft, shape = GxShapeSm, modifier = Modifier.fillMaxWidth()) {
                                        Column(modifier = Modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                            Text("FRESH MEASUREMENT · ${br.eventCount} events (${br.trialsPerAttack} trials/attack) · clean verify ${br.verifyDurationMs} ms · total ${br.totalBenchmarkDurationMs} ms", color = GxSafe, fontSize = 9.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                                            Text("A. Mutable plain log: mod=${br.baselineModifiedDetected}/${br.trialsPerAttack}, miss=${br.baselineMissingDetected}/${br.trialsPerAttack}, reord=${br.baselineReorderDetected}/${br.trialsPerAttack}, replay=${br.baselineReplayDetected}/${br.trialsPerAttack}, trunc=${br.baselineTailTruncDetected}/${br.trialsPerAttack}, fp=${br.baselineFalseAlarms}/${br.trialsPerAttack}", color = GxDanger, fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                                            Text("B. Sequence-only log: mod=${br.seqOnlyModifiedDetected}/${br.trialsPerAttack}, miss=${br.seqOnlyMissingDetected}/${br.trialsPerAttack}, reord=${br.seqOnlyReorderDetected}/${br.trialsPerAttack}, replay=${br.seqOnlyReplayDetected}/${br.trialsPerAttack}, trunc=${br.seqOnlyTailTruncDetected}/${br.trialsPerAttack}, fp=${br.seqOnlyFalseAlarms}/${br.trialsPerAttack}", color = GxWarning, fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                                            Text("C. TrustLedger (hash+ckpt): mod=${br.protectedModifiedDetected}/${br.trialsPerAttack}, miss=${br.protectedMissingDetected}/${br.trialsPerAttack}, reord=${br.protectedReorderDetected}/${br.trialsPerAttack}, replay=${br.protectedReplayDetected}/${br.trialsPerAttack}, trunc=${br.protectedTailTruncDetected}/${br.trialsPerAttack}, fp=${br.protectedFalseAlarms}/${br.trialsPerAttack}", color = GxSafe, fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                                            Text("Storage: ${br.baselineBytesPerEvent} B/ev → ${br.protectedBytesPerEvent} B/ev (+${br.storageOverheadPct}%)", color = GxTextHi, fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                                            Text("Env: ${br.executionEnvironment} · At: $tStr (all baselines executed dynamically)", color = GxTextLo, fontSize = 8.5.sp)
                                        }
                                    }
                                }
                                Text("Previous Node Reference Measurement (trustledger_eval.js, 20 trials/attack): 0% mutable baseline vs 100% detected (100 ev: 1.42 ms, 1k ev: 7.63 ms, 10k ev: 52.34 ms, +144–147% storage).", color = GxTextLo, fontSize = 9.sp)
                            }
                        }
                    }
                    items(demoEvents, key = { it.eventId }) { ev ->
                        LedgerEventRow(
                            ev = ev,
                            checkpoint = demoCheckpoint,
                            verificationDurationUs = demoReport?.verificationDurationUs ?: 0L,
                            providerLabel = demoCheckpoint?.providerLabel ?: "DEMO_LOCAL_ANCHOR"
                        )
                    }
                }
            }
        }
    }

    // Directive 023 Phase 2: Explicit Authorization Dialog before dispatching alert to Trusted Contact Companion
    pendingAlertDialogTarget?.let { (incId, rBand, tCat) ->
        AlertDialog(
            onDismissRequest = { pendingAlertDialogTarget = null },
            title = { Text("Authorize Trusted-Contact Alert?", fontSize = 16.sp, fontWeight = FontWeight.Bold) },
            text = {
                Text(
                    "Sends a minimized, PII-redacted alert to your paired synthetic contact (LOCAL_COMPANION_ALERT_NOT_CARRIER_SMS — NO real SMS sent, NO raw transcript, OTP, or URL included).\n\n" +
                        "Incident Ref: $incId\nRisk Band: $rBand\nCategory: $tCat\n\n" +
                        "Authorization expires in 5 minutes.",
                    fontSize = 12.sp
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        pendingAlertDialogTarget = null
                        scope.launch {
                            companionBusy = true
                            val base = VoipCallViewModel.resolveBackendUrl(context)
                            val tok = getSenderBearer()
                            if (tok != null) {
                                val info = DevCompanionAndVoiceClient.dispatchAuthorizedAlert(
                                    context = context,
                                    backendUrl = base,
                                    bearerToken = tok,
                                    incidentId = incId,
                                    riskBand = rBand,
                                    threatCategory = tCat
                                )
                                companionAlert = info
                                companionNote = info.error ?: "Dispatched ${info.alertId} (${info.status}) — waiting for recipient"
                                TrustLedgerRecorder.drainPendingWrites(context, 3_000L)
                                reloadAll(preferIncidentId = incId)
                            } else {
                                companionNote = "Auth token unavailable — configure Backend Config first."
                            }
                            companionBusy = false
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = GxDanger)
                ) { Text("Authorize & Send") }
            },
            dismissButton = {
                TextButton(onClick = { pendingAlertDialogTarget = null }) { Text("Cancel") }
            }
        )
    }
}

@Composable
private fun MetricPill(label: String, value: String, color: Color) {
    Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.padding(end = 6.dp)) {
        Text(value, color = color, fontSize = 15.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace)
        Text(label, color = GxTextLo, fontSize = 10.sp)
    }
}

@Composable
private fun IntegrityBadge(level: TrustLedgerIntegrityLevel) {
    val (label, bg, fg) = when (level) {
        TrustLedgerIntegrityLevel.AUTHENTICATED_BACKEND_VERIFIED ->
            Triple("BACKEND VERIFIED", GxSafeSoft, GxSafe)
        TrustLedgerIntegrityLevel.LOCALLY_VERIFIED_HASH_CHAIN ->
            Triple("LOCAL CHAIN ONLY", GxPrimarySoft, GxPrimary)
        TrustLedgerIntegrityLevel.PENDING_BACKEND_VERIFICATION ->
            Triple("PENDING BACKEND VER.", GxWarningSoft, GxWarning)
        TrustLedgerIntegrityLevel.INCOMPLETE_AUDIT_HISTORY ->
            Triple("INCOMPLETE HISTORY", GxDangerSoft, GxDanger)
        TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION ->
            Triple("INTEGRITY VIOLATION", GxDangerSoft, GxDanger)
        TrustLedgerIntegrityLevel.VERIFICATION_UNAVAILABLE ->
            Triple("UNAVAILABLE", GxSurfaceAlt, GxTextLo)
    }
    Surface(color = bg, shape = GxShapePill, border = BorderStroke(0.5.dp, fg.copy(alpha = 0.6f))) {
        Text(label, color = fg, fontSize = 9.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp))
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun IncidentIntelligenceCard(
    incidentId: String,
    summary: TrustLedgerIncidentSummary?,
    trace: AgentExecutionTrace?,
    events: List<TrustLedgerEvent>,
    checkpoint: TrustLedgerCheckpoint?,
    syncSnapshot: TrustLedgerSyncSnapshot,
    verificationDurationUs: Long,
    onCloneToSandbox: (() -> Unit)? = null,
    onAlertTrustedContact: (() -> Unit)? = null,
    activeCompanionAlert: CompanionAlertInfo? = null
) {
    val sdfFull = remember { SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US) }
    val riskBand = summary?.latestRiskBand ?: trace?.canonicalAssessment?.riskBand?.name ?: "UNKNOWN"
    val incidentType = when {
        events.any { it.eventType == TrustLedgerEventType.CALL_STARTED } -> "CALL"
        trace?.observation?.inputChannel != null -> trace.observation.inputChannel.name
        else -> "MESSAGE_OR_URL"
    }
    val tsLabel = summary?.latestTimestampMs?.takeIf { it > 0L }?.let { sdfFull.format(Date(it)) } ?: "N/A"
    val threatCat = trace?.canonicalAssessment?.threatCategory?.ifBlank { "Unspecified" } ?: "Recorded Incident"
    val uncertainty = trace?.canonicalAssessment?.uncertainty?.ifBlank { "Verify independently" } ?: "Local metadata record"
    val recAction = trace?.canonicalAssessment?.recommendedProtectiveAction?.name ?: "MONITOR"
    val evidenceRefs = (trace?.registeredEvidence?.map { it.evidenceId }.orEmpty() + events.flatMap { it.evidenceRefs }).distinct()
    val explanation = trace?.finalExplanation?.takeIf { it.isNotBlank() }?.let {
        TrustLedgerCanonicalizer.redactSensitiveText(it, 180)
    } ?: events.lastOrNull { it.eventType == TrustLedgerEventType.AI_ASSESSMENT }?.summary
        ?: "Waiting for AI assessment summary."
    val actionOutcome = events.lastOrNull {
        it.eventType == TrustLedgerEventType.ACTION_EXECUTED
    }?.summary ?: "No protective intervention executed"
    val notifStatus = events.lastOrNull {
        it.eventType == TrustLedgerEventType.NOTIFICATION_DISPATCHED
    }?.summary ?: "No notification dispatched"
    val invHistory = events.map { it.eventType.name }.distinct().joinToString(" → ").ifBlank { "No events" }
    val rawProvenance = summary?.modelIdentity ?: trace?.let { SgiGuardianRuntime.resolveExecutedModelIdentity(it) } ?: "OFFLINE_DETERMINISTIC"
    val provenanceLabel = SgiGuardianRuntime.formatHumanModelProvenance(rawProvenance)
    val intactText = when (summary?.integrityLevel) {
        TrustLedgerIntegrityLevel.AUTHENTICATED_BACKEND_VERIFIED -> "Yes — record intact and backend-authenticated"
        TrustLedgerIntegrityLevel.LOCALLY_VERIFIED_HASH_CHAIN -> "Locally intact only — not yet authenticated by backend"
        TrustLedgerIntegrityLevel.PENDING_BACKEND_VERIFICATION -> "Locally intact — waiting to sync and verify with backend"
        TrustLedgerIntegrityLevel.INCOMPLETE_AUDIT_HISTORY -> "No — audit history has recorded loss/missing events"
        TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION -> "No — integrity violation detected"
        else -> "Verification pending"
    }
    val backendAuthText = if (checkpoint?.isProductionBackend == true) {
        "Yes — checkpoint ${checkpoint.checkpointId} (keyId=${checkpoint.checkpointKeyMode})"
    } else {
        "No — awaiting authenticated backend checkpoint"
    }
    var showTechDetails by remember { mutableStateOf(false) }

    Card(
        colors = CardDefaults.cardColors(containerColor = GxSurface),
        border = BorderStroke(1.dp, GxBorder),
        shape = GxShapeMd,
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text("SECURITY INCIDENT INTELLIGENCE", color = GxTextLo, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                summary?.let { IntegrityBadge(it.integrityLevel) }
            }
            Text("What happened: $incidentType incident ($incidentId) at $tsLabel", color = GxTextHi, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
            Text("Why flagged: $threatCat · Risk: $riskBand", color = if (riskBand == "HIGH" || riskBand == "CRITICAL") GxDanger else GxWarning, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
            Text("Assessment Source: $provenanceLabel", color = GxTextMid, fontSize = 11.sp)
            Text("Summary: $explanation", color = GxTextHi, fontSize = 11.sp)
            Text("Evidence recorded: ${evidenceRefs.size} reference(s)", color = GxTextMid, fontSize = 11.sp)
            Text("Actions authorized: $recAction · Outcome: $actionOutcome", color = GxTextMid, fontSize = 11.sp)
            Text("Record intact: $intactText", color = GxTextMid, fontSize = 11.sp)
            Text("Backend checkpoint: $backendAuthText", color = GxTextMid, fontSize = 11.sp)
            Text("Notification status: $notifStatus", color = GxTextLo, fontSize = 10.sp)
            TextButton(onClick = { showTechDetails = !showTechDetails }) {
                Text(if (showTechDetails) "Hide Technical Details" else "Show Technical Details", fontSize = 10.sp)
            }
            if (showTechDetails) {
                Surface(color = GxSurfaceAlt, shape = GxShapeSm, modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text("Raw modelIdentity: $rawProvenance", color = GxTextHi, fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                        Text("Investigation History: $invHistory", color = GxTextMid, fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                        Text("Uncertainty: $uncertainty", color = GxTextMid, fontSize = 9.sp)
                        Text("Evidence Refs: ${evidenceRefs.take(8).joinToString(", ").ifBlank { "none" }}", color = GxTextMid, fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                        Text(
                            "Sync: pending=${summary?.pendingSyncCount ?: 0} · verifyTime=${"%.2f".format(verificationDurationUs / 1000.0)} ms · provider=${checkpoint?.providerLabel ?: syncSnapshot.lastSyncProvider} · losses=${summary?.missedOrFailedCount ?: 0}",
                            color = GxTextLo,
                            fontSize = 9.sp,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                }
            }
            if (onCloneToSandbox != null || onAlertTrustedContact != null) {
                Spacer(Modifier.height(4.dp))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    if (onAlertTrustedContact != null) {
                        Button(
                            onClick = onAlertTrustedContact,
                            colors = ButtonDefaults.buttonColors(containerColor = if (riskBand == "HIGH" || riskBand == "CRITICAL") GxDanger else GxPrimary),
                            shape = GxShapeSm
                        ) {
                            Text("Alert Trusted Contact", fontSize = 11.sp)
                        }
                    }
                    if (onCloneToSandbox != null) {
                        OutlinedButton(onClick = onCloneToSandbox, shape = GxShapeSm) {
                            Text("Clone Copy to Demo Sandbox", fontSize = 11.sp)
                        }
                    }
                }
            }
            activeCompanionAlert?.let { al ->
                Surface(
                    color = if (al.status == "RECIPIENT_ACKNOWLEDGED") GxSafeSoft else GxWarningSoft,
                    shape = GxShapeSm,
                    modifier = Modifier.fillMaxWidth().padding(top = 4.dp)
                ) {
                    Column(modifier = Modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(
                            "Trusted Contact Status: ${al.status}" + (al.recipientClientId?.let { " ($it)" } ?: ""),
                            color = if (al.status == "RECIPIENT_ACKNOWLEDGED") GxSafe else GxWarning,
                            fontSize = 10.5.sp,
                            fontWeight = FontWeight.Bold
                        )
                        if (al.timeline.isNotEmpty()) {
                            Text(al.timeline.joinToString(" → "), color = GxTextMid, fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                        }
                        Text("Channel: ${al.provider} (NOT carrier SMS)", color = GxTextLo, fontSize = 8.5.sp)
                    }
                }
            }
        }
    }
}

@Composable
private fun VerificationCard(
    title: String,
    incidentId: String,
    report: TrustLedgerVerificationReport?,
    isDemo: Boolean,
    onVerify: () -> Unit,
    onSendSmsFallback: (() -> Unit)? = null,
    smsFallbackStatus: String? = null
) {
    val level = report?.integrityLevel ?: TrustLedgerIntegrityLevel.VERIFICATION_UNAVAILABLE
    val recoveryMsg = when (level) {
        TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION ->
            if (isDemo) "Recovery: Possible in Demo Sandbox — tap 'Restore Clean Demo' to reset synthetic copy."
            else "Recovery: Local chain tampered/truncated. Preserve evidence and reconcile against authenticated backend backup."
        TrustLedgerIntegrityLevel.INCOMPLETE_AUDIT_HISTORY ->
            "Recovery: Partial queue/write loss recorded; missing events cannot be reconstructed or marked VERIFIED."
        else -> null
    }
    Card(
        colors = CardDefaults.cardColors(containerColor = GxSurface),
        border = BorderStroke(
            1.dp,
            if (level == TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION || level == TrustLedgerIntegrityLevel.INCOMPLETE_AUDIT_HISTORY) GxDanger else GxBorder
        ),
        shape = GxShapeMd,
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text(title, color = GxTextLo, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                IntegrityBadge(level)
            }
            Text(
                "Incident: $incidentId · Duration: ${"%.2f".format((report?.verificationDurationUs ?: 0L) / 1000.0)} ms (${report?.checkedEvents ?: 0} events)",
                color = GxTextHi,
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace
            )
            Text(report?.summary ?: "No verification run yet.", color = GxTextMid, fontSize = 12.sp)
            val firstV = report?.violations?.firstOrNull()
            val plainMeaning = when (level) {
                TrustLedgerIntegrityLevel.AUTHENTICATED_BACKEND_VERIFIED ->
                    "All submitted events match the trusted checkpoint."
                TrustLedgerIntegrityLevel.LOCALLY_VERIFIED_HASH_CHAIN ->
                    "On-device records are consistent locally, but the backend has NOT authenticated a checkpoint yet."
                TrustLedgerIntegrityLevel.PENDING_BACKEND_VERIFICATION -> {
                    val waitCount = report?.checkedEvents ?: 0
                    "$waitCount event(s) are waiting for synchronization and backend verification."
                }
                TrustLedgerIntegrityLevel.INCOMPLETE_AUDIT_HISTORY ->
                    "Some events failed to write or were dropped; this record is incomplete and cannot be marked verified."
                TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION -> when (firstV?.code) {
                    "PAYLOAD_HASH_MISMATCH" -> "An event has changed since its integrity checkpoint was created (first affected: seq=${firstV.sequenceNumber})."
                    "ANCHORED_TAIL_TRUNCATED", "ANCHORED_CHAIN_MISSING" -> "An expected event is missing from the end of the record (first affected: seq=${firstV.sequenceNumber})."
                    "BROKEN_PREV_HASH" -> "An expected event is missing or the chain link broke (first affected: seq=${firstV.sequenceNumber})."
                    "SEQUENCE_GAP_OR_REORDER", "OUT_OF_ORDER_SEQUENCE" -> "These records arrived in an unexpected order or an event is missing (first affected: seq=${firstV.sequenceNumber})."
                    "REPLAYED_EVENT_HASH", "DUPLICATE_EVENT_ID", "CONFLICTING_EVENT_ID_REPLAY" -> "A duplicate or replayed event was detected (first affected: seq=${firstV.sequenceNumber})."
                    else -> "At least one record failed integrity verification (first affected: seq=${firstV?.sequenceNumber ?: 0})."
                }
                TrustLedgerIntegrityLevel.VERIFICATION_UNAVAILABLE ->
                    "Verification could not be completed yet."
            }
            Text(plainMeaning, color = if (level == TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION) GxDanger else GxTextMid, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
            report?.violations?.take(4)?.forEach { v ->
                Surface(color = GxDangerSoft, shape = GxShapeSm, modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text("• [seq=${v.sequenceNumber} ${v.code}] ${v.reason}", color = GxDanger, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                        Text("  Expected: ${v.expectedHash}", color = GxTextHi, fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                        Text("  Observed: ${v.actualHash}", color = GxDanger, fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                    }
                }
            }
            recoveryMsg?.let {
                Text(it, color = GxWarning, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
            }
            Text(
                "Trust assumption: A valid hash chain proves post-recording integrity relative to a retained checkpoint — not the truth of the original external input.",
                color = GxTextLo,
                fontSize = 10.sp
            )
            smsFallbackStatus?.let { st ->
                Text("Native SMS Fallback: $st", color = GxWarning, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = onVerify, shape = GxShapeSm) {
                    Icon(Icons.Default.Security, contentDescription = null, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Run Verifier", fontSize = 11.sp)
                }
                if (onSendSmsFallback != null) {
                    Button(
                        onClick = onSendSmsFallback,
                        colors = ButtonDefaults.buttonColors(containerColor = GxWarning),
                        shape = GxShapeSm
                    ) {
                        Text("Send SMS Alert", fontSize = 11.sp, color = GxBase, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }
    }
}

@Composable
private fun LedgerEventRow(
    ev: TrustLedgerEvent,
    checkpoint: TrustLedgerCheckpoint?,
    verificationDurationUs: Long,
    providerLabel: String
) {
    val sdf = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }
    var expanded by remember { mutableStateOf(false) }
    Card(
        colors = CardDefaults.cardColors(containerColor = GxSurface),
        border = BorderStroke(1.dp, GxBorder),
        shape = GxShapeSm,
        modifier = Modifier
            .fillMaxWidth()
            .clickable { expanded = !expanded }
    ) {
        Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text("#${ev.sequenceNumber} ${ev.eventType.name}", color = GxPrimary, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("${sdf.format(Date(ev.timestampMs))} · ${ev.syncState.name}", color = GxTextLo, fontSize = 10.sp)
                    Icon(
                        imageVector = if (expanded) Icons.Default.KeyboardArrowUp else Icons.Default.KeyboardArrowDown,
                        contentDescription = if (expanded) "Collapse" else "Expand",
                        tint = GxTextLo,
                        modifier = Modifier.size(16.dp)
                    )
                }
            }
            Text(ev.summary, color = GxTextHi, fontSize = 12.sp)
            Text(
                "Actor=${ev.actor} | Risk=${ev.riskBand} | Hash=${ev.eventHash.take(12)}… (tap for crypto details)",
                color = GxTextMid,
                fontSize = 10.sp,
                fontFamily = FontFamily.Monospace
            )
            if (expanded) {
                Surface(color = GxSurfaceAlt, shape = GxShapeSm, modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text("Event ID: ${ev.eventId} (seq=${ev.sequenceNumber})", color = GxTextHi, fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                        Text("Model Identity: ${ev.modelIdentity.ifBlank { "none" }}", color = GxTextMid, fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                        Text("Event Hash: ${ev.eventHash}", color = GxSafe, fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                        Text("Prev Hash:  ${ev.prevHash}", color = GxTextMid, fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                        Text(
                            "Checkpoint: ${checkpoint?.checkpointId ?: "NONE"} (seq=${checkpoint?.lastSequenceNumber ?: 0}, keyMode=${checkpoint?.checkpointKeyMode?.ifBlank { "NONE" } ?: "NONE"})",
                            color = GxTextMid,
                            fontSize = 9.sp,
                            fontFamily = FontFamily.Monospace
                        )
                        if (!checkpoint?.checkpointSignature.isNullOrBlank()) {
                            Text("Checkpoint Sig: ${checkpoint!!.checkpointSignature!!.take(24)}…", color = GxTextLo, fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                        }
                        Text(
                            "Provider: $providerLabel | Verify: ${"%.2f".format(verificationDurationUs / 1000.0)} ms | Refs: ${ev.evidenceRefs.joinToString(", ").ifBlank { "none" }}",
                            color = GxTextLo,
                            fontSize = 9.sp,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                }
            }
        }
    }
}
