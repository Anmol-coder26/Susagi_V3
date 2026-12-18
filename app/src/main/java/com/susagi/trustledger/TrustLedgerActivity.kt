package com.susagi.trustledger

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.WarningAmber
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
    val syncManager = remember { TrustLedgerSyncManager(context) }

    val ledgerEnabled by TrustLedgerConfig.enabledFlow.collectAsState(initial = TrustLedgerConfig.isEnabled(context))
    val missedCount by TrustLedgerRecorder.missedEventsCount.collectAsState()
    val syncSnapshot by syncManager.snapshot.collectAsState()

    var selectedTab by remember { mutableIntStateOf(0) } // 0=Overview, 1=Timeline, 2=Demo Sandbox
    var incidents by remember { mutableStateOf<List<TrustLedgerIncidentSummary>>(emptyList()) }
    var selectedIncidentId by remember { mutableStateOf<String?>(null) }
    var timelineEvents by remember { mutableStateOf<List<TrustLedgerEvent>>(emptyList()) }
    var verificationReport by remember { mutableStateOf<TrustLedgerVerificationReport?>(null) }
    var demoEvents by remember { mutableStateOf<List<TrustLedgerEvent>>(emptyList()) }
    var demoReport by remember { mutableStateOf<TrustLedgerVerificationReport?>(null) }
    var demoDelaySync by remember { mutableStateOf(TrustLedgerConfig.isDemoSyncDelayed(context)) }

    suspend fun reloadAll() = withContext(Dispatchers.IO) {
        val loadedInc = repo.listIncidentSummaries(isDemo = false)
        val activeInc = selectedIncidentId?.takeIf { id -> loadedInc.any { it.incidentId == id } }
            ?: loadedInc.firstOrNull()?.incidentId
        val tl = activeInc?.let { repo.getEventsForIncident(it, isDemo = false) } ?: emptyList()
        val vr = if (tl.isNotEmpty()) TrustLedgerVerifier.verifyIncidentChain(tl) else null

        var demo = repo.getEventsForIncident(TrustLedgerRepository.DEMO_INCIDENT_ID, isDemo = true)
        if (demo.isEmpty()) {
            demo = repo.ensureCleanDemoDataset()
        }
        val dr = TrustLedgerVerifier.verifyIncidentChain(demo)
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
        // Header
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
                        if (syncSnapshot.isProductionBackend) "HARSH CRYPTO LEDGER" else "DEV ADAPTER (PS-27)",
                        color = GxPrimary,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = 0.8.sp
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

        // Navigation Tabs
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
                val verifiedCount = incidents.count { it.verificationStatus == TrustLedgerVerificationStatus.VERIFIED }
                val violationCount = incidents.sumOf { it.violationCount }
                val pendingSync = incidents.sumOf { it.pendingSyncCount }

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
                                    MetricPill("Verified", "$verifiedCount", GxSafe)
                                    MetricPill("Pending", "$pendingSync", GxWarning)
                                    MetricPill("Violations", "$violationCount", if (violationCount > 0) GxDanger else GxSafe)
                                }
                                if (missedCount > 0) {
                                    Text("Queue drops reported: $missedCount", color = GxWarning, fontSize = 11.sp)
                                }
                                val ckpt = syncSnapshot.lastCheckpoint
                                Text(
                                    text = if (ckpt != null) {
                                        "Checkpoint ${ckpt.checkpointId} (seq=${ckpt.lastSequenceNumber}, ${ckpt.providerLabel})"
                                    } else {
                                        "Last Checkpoint: UNAVAILABLE (pending sync)"
                                    },
                                    color = GxTextMid,
                                    fontSize = 11.sp
                                )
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
                                        StatusBadge(inc.verificationStatus)
                                    }
                                    Text("Risk: ${inc.latestRiskBand} · Events: ${inc.eventCount} · Pending Sync: ${inc.pendingSyncCount}", color = GxTextMid, fontSize = 11.sp)
                                    Text("Model: ${inc.modelIdentity}", color = GxTextLo, fontSize = 11.sp)
                                }
                            }
                        }
                    }
                }
            }

            1 -> {
                LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxSize()) {
                    item {
                        VerificationCard(
                            title = "INCIDENT INTEGRITY VERIFICATION",
                            incidentId = selectedIncidentId ?: "NONE",
                            report = verificationReport,
                            onVerify = { scope.launch { reloadAll() } }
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
                                        Text("Delete Event", fontSize = 11.sp)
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
        Text(value, color = color, fontSize = 16.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace)
        Text(label, color = GxTextLo, fontSize = 10.sp)
    }
}

@Composable
private fun StatusBadge(status: TrustLedgerVerificationStatus) {
    val (bg, fg) = when (status) {
        TrustLedgerVerificationStatus.VERIFIED -> GxSafeSoft to GxSafe
        TrustLedgerVerificationStatus.INTEGRITY_VIOLATION -> GxDangerSoft to GxDanger
        TrustLedgerVerificationStatus.PENDING_SYNC, TrustLedgerVerificationStatus.PENDING_VERIFICATION -> GxWarningSoft to GxWarning
        TrustLedgerVerificationStatus.UNAVAILABLE -> GxSurfaceAlt to GxTextLo
    }
    Surface(color = bg, shape = GxShapePill, border = BorderStroke(0.5.dp, fg.copy(alpha = 0.6f))) {
        Text(status.name, color = fg, fontSize = 9.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp))
    }
}

@Composable
private fun VerificationCard(
    title: String,
    incidentId: String,
    report: TrustLedgerVerificationReport?,
    onVerify: () -> Unit
) {
    val status = report?.status ?: TrustLedgerVerificationStatus.UNAVAILABLE
    Card(
        colors = CardDefaults.cardColors(containerColor = GxSurface),
        border = BorderStroke(1.dp, if (status == TrustLedgerVerificationStatus.INTEGRITY_VIOLATION) GxDanger else GxBorder),
        shape = GxShapeMd,
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text(title, color = GxTextLo, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                StatusBadge(status)
            }
            Text("Incident: $incidentId", color = GxTextHi, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
            Text(report?.summary ?: "No verification run yet.", color = GxTextMid, fontSize = 12.sp)
            report?.violations?.take(3)?.forEach { v ->
                Text("• [seq=${v.sequenceNumber}] ${v.reason}", color = GxDanger, fontSize = 11.sp)
            }
            OutlinedButton(onClick = onVerify, shape = GxShapeSm) {
                Icon(Icons.Default.Security, contentDescription = null, modifier = Modifier.size(14.dp))
                Spacer(Modifier.width(6.dp))
                Text("Run Verifier", fontSize = 11.sp)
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
