package com.guardian.app.protect.advanced

import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Phone
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.guardian.app.ui.components.GxButton
import com.guardian.app.ui.components.GxCard
import com.guardian.app.ui.theme.GxBase
import com.guardian.app.ui.theme.GxBorder
import com.guardian.app.ui.theme.GxDanger
import com.guardian.app.ui.theme.GxPrimary
import com.guardian.app.ui.theme.GxSafe
import com.guardian.app.ui.theme.GxSurface
import com.guardian.app.ui.theme.GxSurfaceAlt
import com.guardian.app.ui.theme.GxTextHi
import com.guardian.app.ui.theme.GxTextLo
import com.guardian.app.ui.theme.GxTextMid
import com.guardian.app.ui.theme.GxType
import com.guardian.app.ui.theme.GxWarning

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TrustedContactSettingsScreen(
    onBack: () -> Unit
) {
    val context = LocalContext.current
    val saved = remember { TrustedContactManager.load(context) }

    var name by remember { mutableStateOf(saved?.name ?: "") }
    var phone by remember { mutableStateOf(saved?.phone ?: "") }
    var ownerOptIn by remember { mutableStateOf(saved?.ownerOptIn ?: false) }
    var consentStatus by remember { mutableStateOf(saved?.consentStatus ?: ConsentStatus.UNVERIFIED) }
    var protectiveCallingOptIn by remember { mutableStateOf(saved?.protectiveCallingOptIn ?: false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(GxBase)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth()
        ) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back", tint = GxTextHi)
            }
            Spacer(Modifier.width(8.dp))
            Column {
                Text("Trusted Contact Auto-Alert", style = GxType.title, color = GxTextHi)
                Text("Consented SMS & optional protective call escalation", style = GxType.caption, color = GxTextLo)
            }
        }

        GxCard(
            modifier = Modifier.fillMaxWidth(),
            backgroundColor = GxSurface
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Owner Auto-Alert Opt-In", style = GxType.title, color = GxTextHi)
                        Text("Allow SMS alert dispatch on corroborated high-risk scam calls", style = GxType.caption, color = GxTextMid)
                    }
                    Switch(
                        checked = ownerOptIn,
                        onCheckedChange = { ownerOptIn = it },
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = GxBase,
                            checkedTrackColor = GxSafe,
                            uncheckedThumbColor = GxTextLo,
                            uncheckedTrackColor = GxSurfaceAlt
                        )
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Protective Outbound Calling Opt-In", style = GxType.title, color = GxTextHi)
                        Text("Separate explicit consent to place an automated SuSagi escalation call", style = GxType.caption, color = GxTextMid)
                    }
                    Switch(
                        checked = protectiveCallingOptIn,
                        onCheckedChange = { protectiveCallingOptIn = it },
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = GxBase,
                            checkedTrackColor = GxSafe,
                            uncheckedThumbColor = GxTextLo,
                            uncheckedTrackColor = GxSurfaceAlt
                        )
                    )
                }

                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("Contact Name (e.g. Son, Daughter, Caregiver)") },
                    singleLine = true,
                    colors = TextFieldDefaults.colors(
                        focusedContainerColor = GxSurfaceAlt,
                        unfocusedContainerColor = GxSurfaceAlt,
                        focusedTextColor = GxTextHi,
                        unfocusedTextColor = GxTextHi,
                        focusedIndicatorColor = GxPrimary,
                        unfocusedIndicatorColor = GxBorder
                    ),
                    modifier = Modifier.fillMaxWidth()
                )

                OutlinedTextField(
                    value = phone,
                    onValueChange = {
                        phone = it
                        consentStatus = ConsentStatus.UNVERIFIED
                    },
                    label = { Text("Mobile Number (+91...)") },
                    placeholder = { Text("+91 98765 43210") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone),
                    leadingIcon = { Icon(Icons.Default.Phone, contentDescription = null, tint = GxPrimary) },
                    colors = TextFieldDefaults.colors(
                        focusedContainerColor = GxSurfaceAlt,
                        unfocusedContainerColor = GxSurfaceAlt,
                        focusedTextColor = GxTextHi,
                        unfocusedTextColor = GxTextHi,
                        focusedIndicatorColor = GxPrimary,
                        unfocusedIndicatorColor = GxBorder
                    ),
                    modifier = Modifier.fillMaxWidth()
                )

                val consentColor = when (consentStatus) {
                    ConsentStatus.VERIFIED -> GxSafe
                    ConsentStatus.REVOKED -> GxDanger
                    ConsentStatus.UNVERIFIED -> GxWarning
                }
                Text(
                    text = "Recipient Consent Status: ${consentStatus.name}",
                    style = GxType.caption,
                    color = consentColor
                )

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(
                        onClick = { consentStatus = ConsentStatus.VERIFIED },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Confirm Recipient Consent")
                    }
                    OutlinedButton(
                        onClick = {
                            consentStatus = ConsentStatus.REVOKED
                            ownerOptIn = false
                            protectiveCallingOptIn = false
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Revoke Consent")
                    }
                }

                Text(
                    text = "Minimal DLT-compliant alerts omit OTPs and private transcripts. Real SMS delivery requires verified recipient consent and server SMS provider configuration.",
                    style = GxType.caption,
                    color = GxTextLo
                )
            }
        }

        Spacer(modifier = Modifier.weight(1f))

        GxButton.Primary(
            text = "Save Trusted Contact",
            icon = Icons.Default.Check,
            modifier = Modifier.fillMaxWidth(),
            onClick = {
                val normalized = TrustedContactAlertSender.normalizePhoneOrNull(phone)
                if (normalized != null) {
                    TrustedContactManager.save(
                        context,
                        TrustedContactManager.TrustedContact(
                            name = name.ifBlank { "Trusted Contact" },
                            phone = normalized,
                            enabled = ownerOptIn && consentStatus == ConsentStatus.VERIFIED,
                            ownerOptIn = ownerOptIn,
                            consentStatus = consentStatus,
                            consentUpdatedAtMs = System.currentTimeMillis(),
                            protectiveCallingOptIn = protectiveCallingOptIn
                        )
                    )
                    Toast.makeText(context, "Trusted contact saved (${consentStatus.name})", Toast.LENGTH_SHORT).show()
                    onBack()
                } else {
                    Toast.makeText(context, "Enter a valid non-emergency phone number (+91...)", Toast.LENGTH_SHORT).show()
                }
            }
        )
    }
}
