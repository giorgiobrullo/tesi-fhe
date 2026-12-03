package it.tesifhe.varco.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.RadioButtonUnchecked
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import it.tesifhe.varco.BuildConfig

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(state: VarcoState, model: VarcoModel, onClose: () -> Unit) {
    var showingIntroduction by rememberSaveable { mutableStateOf(false) }
    OverlayBackHandler(onBack = onClose)
    LaunchedEffect(state.keysReady, state.activeSession?.id) { model.refreshKeyInfo() }
    if (showingIntroduction) {
        OverlayBackHandler { showingIntroduction = false }
        IntroScreen("Fine", onBack = { showingIntroduction = false }) { showingIntroduction = false }
        return
    }
    val copy = rememberCopy()
    Scaffold(Modifier.semantics { paneTitle = "Impostazioni" }, topBar = {
        TopAppBar(title = { Text("Impostazioni") },
            navigationIcon = { IconButton(onClose) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, "Indietro") } })
    }) { padding ->
        // Settings rows never stretch across a tablet (Android settings pattern).
        Box(Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
            LazyColumn(Modifier.widthIn(max = 640.dp).fillMaxWidth(), contentPadding = padding) {
                state.activeSession?.let { session ->
                    item { SectionHeader("Sessione") }
                    item { ListRow(headlineContent = { Text("Nome") }, supportingContent = { Text(session.name) }) }
                    item { ListRow(headlineContent = { Text("Server") }, supportingContent = { Text(hostOf(session.address)) }) }
                    // About the open session's device: without one there is nothing to connect or prepare.
                    item { SectionHeader("Dispositivo") }
                    // This device's key checked against the server; the room's own readiness also waits for faces.
                    item { StatusRow("Connessione", state.serverChecked && state.room?.currentMember?.keyReady == true, "Collegato", "Non collegato") }
                    item { StatusRow("Preparazione", state.keysReady && state.modelsReady, "Completata", "Da completare") }
                }
                if (state.technicalDetails) state.keyInfo?.let { info ->
                    item { SectionHeader("Chiavi TFHE") }
                    item { ListRow(headlineContent = { Text("Chiave privata") }, supportingContent = { Text(bytes(info.clientKeyBytes.toLong())) }) }
                    item { ListRow(headlineContent = { Text("Chiave di valutazione") }, supportingContent = { Text(bytes(info.evaluationKeyBytes.toLong())) }) }
                    item {
                        // Shortened with an ellipsis; copying gives the whole digest, as in Crittografia.
                        ListRow(
                            headlineContent = { Text("Impronta") },
                            supportingContent = { Text(info.evaluationKeySha256.take(16) + "…", fontFamily = FontFamily.Monospace) },
                            trailingContent = {
                                Tooltip("Copia impronta") {
                                    IconButton({ copy(info.evaluationKeySha256, "Impronta copiata") }) {
                                        Icon(Icons.Rounded.ContentCopy, "Copia impronta")
                                    }
                                }
                            },
                        )
                    }
                    item {
                        Column(Modifier.padding(horizontal = 16.dp)) {
                            Hint("La chiave privata resta su questo dispositivo e decifra gli esiti. Il server riceve solo la chiave di valutazione, riconosciuta da questa impronta SHA-256.")
                        }
                    }
                }
                item { SectionHeader("Prototipo") }
                item {
                    // One stop for TalkBack, announced as a switch.
                    ListRow(
                        headlineContent = { Text("Dettagli tecnici") },
                        supportingContent = { Text("Mostra cosa succede a ogni passaggio: chiavi, dimensioni dei dati cifrati e tempi.") },
                        leadingContent = { Icon(Icons.Rounded.Memory, null) },
                        trailingContent = { Switch(state.technicalDetails, onCheckedChange = null) },
                        modifier = Modifier.toggleable(state.technicalDetails, role = Role.Switch, onValueChange = model::setTechnicalDetails),
                    )
                }
                item {
                    ListRow(
                        headlineContent = { Text("Informazioni su Varco") },
                        supportingContent = { Text("Prototipo di ricerca · ${BuildConfig.VERSION_NAME}") },
                        leadingContent = { Icon(Icons.Rounded.Info, null) },
                        trailingContent = { Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, null) },
                        modifier = Modifier.clickableRow("aprire") { showingIntroduction = true },
                    )
                }
            }
        }
    }
}

@Composable
private fun StatusRow(title: String, ready: Boolean, readyText: String, pendingText: String) {
    ListRow(
        headlineContent = { Text(title) },
        trailingContent = {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(if (ready) readyText else pendingText, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Icon(if (ready) Icons.Rounded.CheckCircle else Icons.Rounded.RadioButtonUnchecked, null,
                    tint = if (ready) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant)
            }
        },
    )
}
