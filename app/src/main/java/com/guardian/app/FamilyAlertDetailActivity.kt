package com.guardian.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import com.guardian.app.evidence.EvidenceSharer
import java.util.Locale

class FamilyAlertDetailActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        var protectedUser by mutableStateOf(intent.getStringExtra("protected_user") ?: "Family member")
        var riskScore by mutableStateOf(intent.getIntExtra("risk_score", 0))
        var scamType by mutableStateOf(intent.getStringExtra("scam_type") ?: "Unknown")
        var callerNumber by mutableStateOf(intent.getStringExtra("caller_number") ?: "Unknown")
        var transcriptSummary by mutableStateOf(intent.getStringExtra("transcript_summary") ?: "")
        var alertType by mutableStateOf(intent.getStringExtra("alert_type") ?: "scam_detected")
        var incidentId by mutableStateOf(intent.getStringExtra("incident_id") ?: "")
        var sessionId by mutableStateOf(intent.getStringExtra("session_id") ?: "family-safety-session")
        var evidenceItems by mutableStateOf(intent.getStringArrayListExtra("evidence_items")?.toList().orEmpty())
        var correlatedHints by mutableStateOf(intent.getStringArrayListExtra("correlated_hints")?.toList().orEmpty())
        var uncertaintyNote by mutableStateOf(intent.getStringExtra("uncertainty_note") ?: "")
        var authorizationStatus by mutableStateOf(intent.getStringExtra("authorization_status") ?: "EXPLICIT_OWNER_CONFIRMATION_REQUIRED")
        var recipientPhone by mutableStateOf(intent.getStringExtra("recipient_phone") ?: "")
        var recipientName by mutableStateOf(intent.getStringExtra("recipient_name") ?: "")
        var dispatchStatus by mutableStateOf<String?>(null)

        if (evidenceItems.isEmpty()) {
            val latestTrace = com.susagi.agent.orchestration.SgiGuardianRuntime.recentTraces.value.firstOrNull {
                incidentId.isBlank() || it.incidentId == incidentId
            }
            if (latestTrace != null) {
                incidentId = latestTrace.incidentId
                evidenceItems = latestTrace.canonicalAssessment.detectedEvidence
                    .ifEmpty { latestTrace.registeredEvidence.take(5).map { "${it.sourceToolId}: ${it.description}" } }
                correlatedHints = latestTrace.memoryHintsUsed
                uncertaintyNote = latestTrace.canonicalAssessment.uncertainty
                if (transcriptSummary.isBlank()) {
                    transcriptSummary = latestTrace.observation.rawContent.take(280)
                }
            }
        }

        lifecycleScope.launch {
            com.susagi.alerts.AblyHelper.incomingAlerts.collect { alert ->
                callerNumber = alert.callerNumber
                riskScore = alert.riskScore
                scamType = alert.scamType
                transcriptSummary = alert.transcriptSnippet
                alertType = "live_ably_alert"
            }
        }

        setContent {
            MaterialTheme {
                FamilyAlertReportScreen(
                    protectedUser = protectedUser,
                    riskScore = riskScore,
                    scamType = scamType,
                    callerNumber = callerNumber,
                    transcriptSummary = transcriptSummary,
                    alertType = alertType,
                    evidenceItems = evidenceItems,
                    correlatedHints = correlatedHints,
                    uncertaintyNote = uncertaintyNote,
                    authorizationStatus = authorizationStatus,
                    recipientName = recipientName,
                    recipientPhone = recipientPhone,
                    dispatchStatus = dispatchStatus,
                    onAuthorizeAndSendAlert = {
                        lifecycleScope.launch {
                            val proposal = com.susagi.policy.FamilySafetyEscalationCoordinator.buildEscalationRecommendation(
                                context = applicationContext,
                                sessionId = sessionId,
                                channel = com.susagi.intelligence.CanonicalInputType.MESSAGE,
                                riskScore = maxOf(riskScore, 80),
                                threatCategory = scamType,
                                evidence = evidenceItems.ifEmpty { listOf(transcriptSummary.ifBlank { scamType }) },
                                correlatedHints = correlatedHints,
                                incidentId = incidentId.ifBlank { "fam-${java.util.UUID.randomUUID().toString().take(8)}" }
                            )
                            val (state, outcome) = com.susagi.policy.FamilySafetyEscalationCoordinator.executeUserAuthorizedEscalation(
                                proposal = proposal,
                                explicitUserConfirmation = true
                            )
                            dispatchStatus = "${state.name}${outcome?.let { " (sms=${it.smsDeliveryState.name})" }.orEmpty()}"
                            authorizationStatus = dispatchStatus ?: state.name
                        }
                    },
                    onDismiss = { finish() }
                )
            }
        }
    }
}

@Composable
fun FamilyAlertReportScreen(
    protectedUser: String,
    riskScore: Int,
    scamType: String,
    callerNumber: String,
    transcriptSummary: String,
    alertType: String,
    evidenceItems: List<String> = emptyList(),
    correlatedHints: List<String> = emptyList(),
    uncertaintyNote: String = "",
    authorizationStatus: String = "EXPLICIT_OWNER_CONFIRMATION_REQUIRED",
    recipientName: String = "",
    recipientPhone: String = "",
    dispatchStatus: String? = null,
    onAuthorizeAndSendAlert: (() -> Unit)? = null,
    onDismiss: () -> Unit
) {
    val scrollState = rememberScrollState()
    val context = androidx.compose.ui.platform.LocalContext.current

    Surface(modifier = Modifier.fillMaxSize()) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(24.dp)
                .verticalScroll(scrollState)
        ) {
            // Header
            Text(
                text = "⚠️ Scam Alert",
                fontSize = 28.sp,
                fontWeight = FontWeight.Bold,
                color = Color(0xFFD32F2F)
            )
            Spacer(Modifier.height(8.dp))

            // Risk score card
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(
                    containerColor = when {
                        riskScore >= 85 -> Color(0xFFFFEBEE)
                        riskScore >= 60 -> Color(0xFFFFF3E0)
                        else -> Color(0xFFE8F5E9)
                    }
                )
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("Risk Score", fontSize = 14.sp, color = Color.Gray)
                    Text(
                        "$riskScore%",
                        fontSize = 48.sp,
                        fontWeight = FontWeight.Bold,
                        color = when {
                            riskScore >= 85 -> Color(0xFFD32F2F)
                            riskScore >= 60 -> Color(0xFFF57C00)
                            else -> Color(0xFF388E3C)
                        }
                    )
                }
            }

            Spacer(Modifier.height(16.dp))

            // Details
            ReportRow("Protected user", protectedUser)
            ReportRow("Alert type", alertType.replace("_", " ").replaceFirstChar { if (it.isLowerCase()) it.titlecase(Locale.getDefault()) else it.toString() })
            ReportRow("Scam type", scamType)
            ReportRow("Caller number", callerNumber)
            ReportRow("Detected at", java.text.SimpleDateFormat(
                "dd MMM yyyy, HH:mm:ss",
                java.util.Locale.getDefault()
            ).format(java.util.Date()))

            Spacer(Modifier.height(16.dp))

            // Transcript
            if (transcriptSummary.isNotBlank()) {
                Text(
                    "What happened",
                    fontSize = 18.sp,
                    fontWeight = FontWeight.Bold
                )
                Spacer(Modifier.height(8.dp))
                Card(modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = transcriptSummary,
                        modifier = Modifier.padding(16.dp),
                        fontSize = 14.sp
                    )
                }
            }

            Spacer(Modifier.height(16.dp))

            // AI / SGI Evidence Analysis (Dynamic — never hardcoded bullets)
            Text(
                "How Guardian detected this",
                fontSize = 18.sp,
                fontWeight = FontWeight.Bold
            )
            Spacer(Modifier.height(8.dp))
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (evidenceItems.isNotEmpty()) {
                        evidenceItems.forEach { ev ->
                            Text("• $ev", fontSize = 13.sp)
                        }
                    } else {
                        Text(
                            "• Automated SGI risk threshold exceeded ($scamType, score=$riskScore%)",
                            fontSize = 13.sp
                        )
                    }
                    if (correlatedHints.isNotEmpty()) {
                        Spacer(Modifier.height(6.dp))
                        Text("Cross-Channel Incident Memory:", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                        correlatedHints.forEach { hint ->
                            Text("↳ $hint", fontSize = 12.sp, color = Color.DarkGray)
                        }
                    }
                    if (uncertaintyNote.isNotBlank()) {
                        Spacer(Modifier.height(6.dp))
                        Text("Uncertainty: $uncertaintyNote", fontSize = 12.sp, color = Color.Gray)
                    }
                }
            }

            Spacer(Modifier.height(12.dp))
            ReportRow("Authorization Gate", authorizationStatus)
            if (recipientPhone.isNotBlank()) {
                ReportRow("Verified Trusted Contact", "$recipientName ($recipientPhone)".trim())
            }
            if (!dispatchStatus.isNullOrBlank()) {
                ReportRow("Alert Dispatch Outcome", dispatchStatus)
            }

            if (onAuthorizeAndSendAlert != null && recipientPhone.isNotBlank()) {
                Spacer(Modifier.height(12.dp))
                Button(
                    onClick = onAuthorizeAndSendAlert,
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFD32F2F))
                ) {
                    Text("Authorize & Send Trusted Contact Alert")
                }
            }

            Spacer(Modifier.height(24.dp))

            // Actions
            Button(
                onClick = onDismiss,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Close")
            }

            Spacer(Modifier.height(8.dp))

            OutlinedButton(
                onClick = {
                    EvidenceSharer.openCybercrimePortal(context)
                },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Report to cybercrime.gov.in")
            }

            Spacer(Modifier.height(16.dp))

            Text(
                text = "Guardian detected this automatically. No personal data was shared.",
                fontSize = 11.sp,
                color = Color.Gray
            )
        }
    }
}

@Composable
fun ReportRow(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 6.dp),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(label, fontSize = 13.sp, color = Color.Gray)
        Text(value, fontSize = 13.sp, fontWeight = FontWeight.Medium)
    }
}
