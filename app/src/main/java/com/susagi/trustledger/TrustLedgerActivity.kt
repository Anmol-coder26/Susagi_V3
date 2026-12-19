package com.susagi.trustledger

import android.os.Bundle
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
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
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.guardian.app.protect.advanced.TrustedContactAlertSender
import com.guardian.app.ui.theme.GuardianTheme
import com.susagi.agent.orchestration.AgentExecutionTrace
import com.susagi.agent.orchestration.SgiGuardianRuntime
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
import com.susagi.call.VoipCallViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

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

    var selectedTab by remember { mutableIntStateOf(0) } // 0=Overview, 1=Timeline, 2=Demo Sandbox
    var incidents by remember { mutableStateOf<List<TrustLedgerIncidentSummary>>(emptyList()) }
    var selectedIncidentId by remember { mutableStateOf<String?>(null) }
    var timelineEvents by remember { mutableStateOf<List<TrustLedgerEvent>>(emptyList()) }
    var verificationReport by remember { mutableStateOf<TrustLedgerVerificationReport?>(null) }
    var demoEvents by remember { mutableStateOf<List<TrustLedgerEvent>>(emptyList()) }
    var demoReport by remember { mutableStateOf<TrustLedgerVerificationReport?>(null) }
    var demoDelaySync by remember { mutableStateOf(TrustLedgerConfig.isDemoSyncDelayed(context)) }
    var smsFallbackStatus by remember { mutableStateOf<String?>(null) }

    suspend fun reloadAll() = withContext(Dispatchers.IO) {
        val loadedInc = repo.listIncidentSummaries(isDemo = false)
        val activeInc = selectedIncidentId?.takeIf { id -> loadedInc.any { it.incidentId == id } }
            ?: loadedInc.firstOrNull()?.incidentId
        val tl = activeInc?.let { repo.getEventsForIncident(it, isDemo = false) } ?: emptyList()
        val vr = activeInc?.let { repo.verifyIncident(it, isDemo = false) }

        var demo = repo.getEventsForIncident(TrustLedgerRepository.DEMO_INCIDENT_ID, isDemo = true)
        if (demo.isEmpty()) {
            demo = repo.ensureCleanDemoDataset()
        }
        val dr = repo.verifyIncident(TrustLedgerRepository.DEMO_INCIDENT_ID, isDemo = true)
        withContext(Dispatchers.Main) {
            incidents = loadedInc
            selectedIncidentId = activeInc
            timelineEvents = tl
            verificationReport = vr
            demoEvents = demo
            demoReport = dr
        }
    }

    LaunchedEffect(Unit) {
        TrustLedgerConfig.isEnabled(context)
        reloadAll()
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(GxBase)
            .padding(horizontal = 16.dp, vertical = 12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onBack, modifier = Modifier.size(36.dp)) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back", tint = GxTextHi)
                }
                Spacer(Modifier.width(6.dp))
                Column {
                    Text("SuSagi TrustLedger", color = GxTextHi, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                    Text(
                        if (syncSnapshot.isProductionBackend) "HARSH CRYPTO LEDGER (${syncSnapshot.lastCheckpoint?.checkpointKeyMode ?: "HMAC"})"
                        else "DEV ADAPTER · LOCAL CHAIN ONLY",
                        color = if (syncSnapshot.isProductionBackend) GxSafe else GxWarning,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = 0.7.sp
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

        Spacer(Modifier.height(10.dp))

        when (selectedTab) {
            0 -> {
                val totalIncidents = incidents.size
                val backendVerifiedCount = incidents.count { it.integrityLevel == TrustLedgerIntegrityLevel.AUTHENTICATED_BACKEND_VERIFIED }
                val localChainCount = incidents.count { it.integrityLevel == TrustLedgerIntegrityLevel.LOCALLY_VERIFIED_HASH_CHAIN }
                val violationCount = incidents.sumOf { it.violationCount }
                val pendingSync = incidents.sumOf { it.pendingSyncCount }
                val totalLoss = missedCount + failedWriteCount + incidents.sumOf { it.missedOrFailedCount }

                LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxSize()) {
                    item {
                        Card(
                            colors = CardDefaults.cardColors(containerColor = GxSurface),
                            border = BorderStroke(1.dp, GxBorder),
                            shape = GxShapeMd,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("LEDGER INTEGRITY OVERVIEW", color = GxTextLo, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                    MetricPill("Incidents", "$totalIncidents", GxPrimary)
                                    MetricPill("Backend Ver.", "$backendVerifiedCount", GxSafe)
                                    MetricPill("Local Chain", "$localChainCount", GxPrimary)
                                    MetricPill("Pending", "$pendingSync", GxWarning)
                                    MetricPill("Violations", "$violationCount", if (violationCount > 0) GxDanger else GxSafe)
                                }
                                if (totalLoss > 0) {
                                    Text(
                                        "Incomplete audit alert: queue/write losses=$totalLoss (incomplete incidents cannot verify)",
                                        color = GxDanger,
                                        fontSize = 11.sp,
                                        fontWeight = FontWeight.SemiBold
                                    )
                                }
                                val ckpt = syncSnapshot.lastCheckpoint
                                Text(
                                    text = if (ckpt != null) {
                                        "Checkpoint ${ckpt.checkpointId} (seq=${ckpt.lastSequenceNumber}, backend=${ckpt.isProductionBackend}, ${ckpt.providerLabel})"
                                    } else {
                                        "Last Checkpoint: UNAVAILABLE (pending sync)"
                                    },
                                    color = GxTextMid,
                                    fontSize = 11.sp
                                )
                                syncSnapshot.lastSyncError?.let { err ->
                                    Text("Last sync notice: $err", color = GxWarning, fontSize = 11.sp)
                                }
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Button(
                                        onClick = {
                                            scope.launch {
                                                syncManager.syncPendingEvents()
                                                reloadAll()
                                            }
                                        },
                                        colors = ButtonDefaults.buttonColors(containerColor = GxPrimary),
                                        shape = GxShapeSm
                                    ) {
                                        Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(15.dp))
                                        Spacer(Modifier.width(6.dp))
                                        Text("Sync & Verify", fontSize = 12.sp)
                                    }
                                    OutlinedButton(onClick = { scope.launch { reloadAll() } }, shape = GxShapeSm) {
                                        Text("Refresh", fontSize = 12.sp, color = GxTextHi)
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
                                        if (ledgerEnabled) "Start a Guardian call to record hash-chained security events, or open Demo Sandbox."
                                        else "TrustLedger is disabled by default. Toggle ON above to observe genuine call and AI events.",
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
                                            reloadAll()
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
                                        "Risk: ${inc.latestRiskBand} · Events: ${inc.eventCount} · Pending Sync: ${inc.pendingSyncCount} · Losses: ${inc.missedOrFailedCount}",
                                        color = GxTextMid,
                                        fontSize = 11.sp
                                    )
                                    Text("Model Provenance: ${inc.modelIdentity}", color = GxTextLo, fontSize = 11.sp)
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
                            syncSnapshot = syncSnapshot
                        )
                    }
                    item {
                        VerificationCard(
                            title = "INCIDENT INTEGRITY VERIFICATION",
                            incidentId = selectedIncidentId ?: "NONE",
                            report = verificationReport,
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
                    items(timelineEvents, key = { it.eventId }) { ev ->
                        LedgerEventRow(ev)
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
                                    "Synthetic records only (`trustledger_demo_events`). Never modifies genuine user incidents.",
                                    color = GxTextHi,
                                    fontSize = 11.sp
                                )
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
                                    }) {
                                        Text(if (demoDelaySync) "Resume Sync" else "Delay Sync", fontSize = 11.sp)
                                    }
                                    Button(
                                        onClick = { scope.launch(Dispatchers.IO) { repo.ensureCleanDemoDataset(); reloadAll() } },
                                        colors = ButtonDefaults.buttonColors(containerColor = GxSafe)
                                    ) {
                                        Text("Restore Clean Demo", fontSize = 11.sp)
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
                            onVerify = { scope.launch { reloadAll() } }
                        )
                    }
                    items(demoEvents, key = { it.eventId }) { ev ->
                        LedgerEventRow(ev)
                    }
                }
            }
        }
    }
}

@Composable
private fun MetricPill(label: String, value: String, color: Color) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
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

@Composable
private fun IncidentIntelligenceCard(
    incidentId: String,
    summary: TrustLedgerIncidentSummary?,
    trace: AgentExecutionTrace?,
    events: List<TrustLedgerEvent>,
    syncSnapshot: TrustLedgerSyncSnapshot
) {
    val riskBand = summary?.latestRiskBand ?: trace?.canonicalAssessment?.riskBand?.name ?: "UNKNOWN"
    val threatCat = trace?.canonicalAssessment?.threatCategory?.ifBlank { "Unspecified" } ?: "Recorded Incident"
    val uncertainty = trace?.canonicalAssessment?.uncertainty?.ifBlank { "Verify independently" } ?: "Local metadata record"
    val recAction = trace?.canonicalAssessment?.recommendedProtectiveAction?.name ?: "MONITOR"
    val evidenceRefs = (trace?.registeredEvidence?.map { it.evidenceId }.orEmpty() + events.flatMap { it.evidenceRefs }).distinct()
    val explanation = trace?.finalExplanation?.takeIf { it.isNotBlank() }?.let {
        TrustLedgerCanonicalizer.redactSensitiveText(it, 180)
    } ?: events.lastOrNull { it.eventType == TrustLedgerEventType.AI_ASSESSMENT }?.summary
        ?: "Waiting for AI assessment summary."
    val actionOutcome = events.lastOrNull {
        it.eventType == TrustLedgerEventType.ACTION_EXECUTED || it.eventType == TrustLedgerEventType.NOTIFICATION_DISPATCHED
    }?.summary ?: "No protective intervention executed"
    val invStatus = when {
        events.any { it.eventType == TrustLedgerEventType.ACTION_EXECUTED } -> "Protective Action Executed"
        events.any { it.eventType == TrustLedgerEventType.AI_ASSESSMENT } -> "AI Assessment Recorded"
        events.isNotEmpty() -> "Active Observation"
        else -> "No Events"
    }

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
            Text("Incident: $incidentId · Status: $invStatus", color = GxTextHi, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, fontFamily = FontFamily.Monospace)
            Text("Threat Category: $threatCat · Risk: $riskBand", color = GxWarning, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
            Text("Uncertainty: $uncertainty", color = GxTextMid, fontSize = 11.sp)
            Text("Explanation: $explanation", color = GxTextHi, fontSize = 11.sp)
            Text(
                "Evidence (${evidenceRefs.size}): ${evidenceRefs.take(4).joinToString(", ").ifBlank { "none" }}",
                color = GxTextMid,
                fontSize = 10.sp,
                fontFamily = FontFamily.Monospace
            )
            Text("Recommended Action: $recAction · Outcome: $actionOutcome", color = GxTextMid, fontSize = 11.sp)
            Text(
                "Sync State: pending=${summary?.pendingSyncCount ?: 0} · provider=${syncSnapshot.lastCheckpoint?.providerLabel ?: if (syncSnapshot.isProductionBackend) "Harsh Backend" else "Dev Adapter"} · losses=${summary?.missedOrFailedCount ?: 0}",
                color = GxTextLo,
                fontSize = 10.sp
            )
        }
    }
}

@Composable
private fun VerificationCard(
    title: String,
    incidentId: String,
    report: TrustLedgerVerificationReport?,
    onVerify: () -> Unit,
    onSendSmsFallback: (() -> Unit)? = null,
    smsFallbackStatus: String? = null
) {
    val level = report?.integrityLevel ?: TrustLedgerIntegrityLevel.VERIFICATION_UNAVAILABLE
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
            Text("Incident: $incidentId", color = GxTextHi, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
            Text(report?.summary ?: "No verification run yet.", color = GxTextMid, fontSize = 12.sp)
            report?.violations?.take(4)?.forEach { v ->
                Text("• [seq=${v.sequenceNumber} ${v.code}] ${v.reason}", color = GxDanger, fontSize = 11.sp)
            }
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
private fun LedgerEventRow(ev: TrustLedgerEvent) {
    val sdf = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }
    Card(
        colors = CardDefaults.cardColors(containerColor = GxSurface),
        border = BorderStroke(1.dp, GxBorder),
        shape = GxShapeSm,
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text("#${ev.sequenceNumber} ${ev.eventType.name}", color = GxPrimary, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                Text("${sdf.format(Date(ev.timestampMs))} · ${ev.syncState.name}", color = GxTextLo, fontSize = 10.sp)
            }
            Text(ev.summary, color = GxTextHi, fontSize = 12.sp)
            Text(
                "Actor=${ev.actor} | Risk=${ev.riskBand} | Hash=${ev.eventHash.take(12)}…",
                color = GxTextMid,
                fontSize = 10.sp,
                fontFamily = FontFamily.Monospace
            )
        }
    }
}
