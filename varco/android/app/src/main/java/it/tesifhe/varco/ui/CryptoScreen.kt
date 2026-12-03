package it.tesifhe.varco.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.ArrowForward
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.PhoneAndroid
import androidx.compose.material.icons.rounded.Verified
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.TextButton
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import it.tesifhe.varco.core.ExchangeStats
import org.json.JSONObject
import uniffi.varco_client.protocolInfoJson
import java.text.NumberFormat

/**
 * What the cryptography of a session looks like on this device: the keys, how the evaluation key
 * reaches the server, the gallery it computes on and the last encrypted exchange. Every value is
 * read from this phone, the server or the protocol bundled with the app; nothing is illustrative.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CryptoScreen(state: VarcoState, model: VarcoModel, onClose: () -> Unit, showsBack: Boolean = true) {
    // Read again when keys or the server change, e.g. at the end of a preparation.
    val serverReady = state.room?.currentMember?.keyReady == true
    LaunchedEffect(state.activeSession?.id, state.keysReady, serverReady, state.preparing) { model.refreshCryptoDetails() }
    val copy = rememberCopy()
    val info = state.keyInfo
    val server = state.serverKeyStatus
    val protocol = ProtocolInfo.bundled
    Scaffold(Modifier.semantics { paneTitle = "Crittografia" }, topBar = {
        TopAppBar(title = { Text("Crittografia") },
            navigationIcon = { if (showsBack) IconButton(onClose) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, "Indietro") } },
            // Pull to refresh is a gesture; this is the same reading for TalkBack, a keyboard or a mouse.
            actions = {
                Tooltip("Aggiorna") {
                    IconButton(model::refreshCryptoDetails, enabled = !state.loadingCrypto) { Icon(Icons.Rounded.Refresh, "Aggiorna") }
                }
            })
    }) { padding ->
      PullToRefreshBox(state.loadingCrypto, model::refreshCryptoDetails, Modifier.padding(top = padding.calculateTopPadding()).fillMaxSize()
          .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal)),
          contentAlignment = Alignment.TopCenter) {
        LazyColumn(Modifier.widthIn(max = 720.dp).fillMaxWidth(),
            contentPadding = PaddingValues(bottom = padding.calculateBottomPadding())) {
            item { SectionHeader("Chiavi di questo dispositivo") }
            item {
                CryptoRow(Icons.Rounded.Lock, "Chiave privata",
                    "Cifra le richieste e decifra gli esiti, e non lascia mai questo dispositivo.",
                    info?.let { bytes(it.clientKeyBytes.toLong()) })
            }
            item {
                CryptoRow(Icons.Rounded.Key, "Chiave di valutazione",
                    "La riceve il server, che grazie a questa può fare i calcoli sui dati cifrati senza però riuscire a leggerli.",
                    info?.let { bytes(it.evaluationKeyBytes.toLong()) })
            }
            item { Footer("Il dispositivo le ha create apposta per questa sessione, e ogni altro dispositivo ha le sue.") }

            item { SectionHeader("Consegna della chiave") }
            item { HandOff(info?.let { bytes(it.evaluationKeyBytes.toLong()) }) }
            item { Fingerprint("Impronta calcolata sul dispositivo", info?.evaluationKeySha256, onCopy = copy) }
            item {
                Fingerprint("Impronta calcolata dal server", server?.fingerprint, when {
                    state.serverKeyError != null -> state.serverKeyError
                    server != null -> "Nessuna chiave sul server"
                    state.loadingCrypto -> "Lettura dal server…"
                    else -> "Non ancora letta dal server"
                }, onCopy = copy)
            }
            if (state.serverKeyError != null) item {
                TextButton(model::refreshCryptoDetails, Modifier.padding(horizontal = 8.dp), enabled = !state.loadingCrypto) {
                    Text("Riprova")
                }
            }
            val local = info?.evaluationKeySha256
            val remote = server?.fingerprint
            if (local != null && remote != null) item {
                val matches = local == remote
                Row(Modifier.padding(horizontal = 16.dp, vertical = 8.dp), horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    val color = if (matches) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error
                    Icon(if (matches) Icons.Rounded.Verified else Icons.Rounded.WarningAmber, null, tint = color)
                    Text(if (matches) "Le due impronte coincidono, quindi il server sta usando proprio la chiave di questo dispositivo."
                        else "Le impronte sono diverse, quindi il server ha una chiave che non viene da questo dispositivo.", color = color, fontWeight = FontWeight.SemiBold)
                }
            }
            item {
                Footer("Più che uno scambio è una consegna, perché la chiave viaggia in un solo verso e una volta sola per sessione. Il server calcola l’impronta SHA-256 di quello che ha ricevuto, e prima di mandare qualsiasi richiesta il dispositivo controlla che sia uguale alla sua.")
            }

            state.room?.let { room ->
                item { SectionHeader("Galleria sul server") }
                item { Value("Volti registrati", "${room.gallery.count { it.identityId !in state.hiddenIdentities }}") }
                item { Value("Versione della galleria", "${room.galleryVersion}") }
                server?.revision?.let { item { Value("Revisione usata dal server", "$it") } }
                item {
                    Footer("I volti registrati stanno sul server in chiaro, ognuno come ${protocol.dimension} numeri da ${protocol.bits} bit, perché la cifratura protegge la richiesta e non la galleria. A ogni modifica cambia anche la revisione, e un esito calcolato sulla versione precedente viene scartato.")
                }
            }

            item { SectionHeader("Ultimo riconoscimento") }
            val exchange = state.lastExchange?.takeIf { it.sessionId == state.activeSession?.id }
            val stats = exchange?.outcome?.exchange
            if (exchange != null && stats != null) item { Transcript(exchange.outcome, stats, protocol.outputCiphertexts) }
            else item { Footer("Dopo il prossimo riconoscimento qui vedrai cosa si sono scambiati dispositivo e server.") }

            item { SectionHeader("Parametri crittografici") }
            item { Value("Libreria", protocol.library) }
            item { Value("Dimensione LWE", protocol.lweDimension?.toString() ?: "—") }
            item { Value("Versione del protocollo", protocol.wireVersion?.toString() ?: "—") }
            item { Fingerprint("Parametri", protocol.parametersId, grouped = false) }
            item { Fingerprint("Circuito (SHA-256)", protocol.circuitSha256, onCopy = copy) }
            item { Footer("Sono valori inclusi nell’app. Il server li ripete in ogni risposta, e se non corrispondono il dispositivo la scarta.") }
        }
      }
    }
}

@Composable
private fun CryptoRow(icon: ImageVector, title: String, detail: String, value: String?) = ListRow(
    headlineContent = { Text(title) },
    supportingContent = { Text(detail) },
    leadingContent = { Icon(icon, null, tint = MaterialTheme.colorScheme.primary) },
    trailingContent = value?.let { { Text(it, color = MaterialTheme.colorScheme.onSurfaceVariant) } },
)

@Composable
private fun Value(title: String, value: String) = ListRow(
    headlineContent = { Text(title) },
    trailingContent = { Text(value, color = MaterialTheme.colorScheme.onSurfaceVariant) },
)

@Composable
private fun Footer(text: String) = Box(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) { Hint(text) }

/** Device → server, with what travels and what never does. */
@Composable
private fun HandOff(size: String?) {
    val description = "Il dispositivo invia al server solo la chiave di valutazione${size?.let { ", $it" } ?: ""}. La chiave privata resta sul dispositivo."
    Row(Modifier.fillMaxWidth().padding(16.dp).semantics(mergeDescendants = true) { contentDescription = description },
        verticalAlignment = Alignment.CenterVertically) {
        Node(Icons.Rounded.PhoneAndroid, "Dispositivo", "chiave privata + chiave di valutazione", Modifier.weight(1f))
        Column(Modifier.widthIn(min = 72.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Icon(Icons.AutoMirrored.Rounded.ArrowForward, null, tint = MaterialTheme.colorScheme.primary)
            Text(size ?: "—", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Node(Icons.Rounded.Dns, "Server", "solo la chiave di valutazione", Modifier.weight(1f))
    }
}

@Composable
private fun Node(icon: ImageVector, title: String, detail: String, modifier: Modifier) =
    Column(modifier, horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Box(Modifier.size(48.dp).background(MaterialTheme.colorScheme.surfaceContainerHighest, RoundedCornerShape(14.dp)),
            contentAlignment = Alignment.Center) {
            Icon(icon, null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Text(title, style = MaterialTheme.typography.titleSmall)
        Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center)
    }

/** A SHA-256 hex digest in groups of four; copying gives it whole, without the spaces. */
@Composable
private fun Fingerprint(title: String, value: String?, placeholder: String = "—", grouped: Boolean = true,
                        onCopy: ((String, String) -> Unit)? = null) = ListRow(
    headlineContent = { Text(title) },
    supportingContent = {
        // Monospace for the digest only; a sentence in its place reads as one.
        if (value != null) Text(if (grouped) value.chunked(4).joinToString(" ") else value,
            fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
        else Text(placeholder, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    },
    trailingContent = if (value == null || onCopy == null) null else ({
        Tooltip("Copia impronta") { IconButton({ onCopy(value, "Impronta copiata") }) { Icon(Icons.Rounded.ContentCopy, "Copia: $title") } }
    }),
)

/** The last recognition as a transcript of what each side saw. */
@Composable
private fun Transcript(outcome: Phase.Outcome, stats: ExchangeStats, outputs: Int?) {
    Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Step(Icons.Rounded.PhoneAndroid, "Sul dispositivo",
            "Il volto viene ridotto a dati numerici (numeri interi) e poi cifrato con la chiave privata, per ${bytes(stats.sentBytes.toLong())} in tutto.")
        Step(Icons.Rounded.VisibilityOff, "Cosa riceve il server",
            if (stats.ciphertextPrefix.isEmpty()) "Solo byte cifrati: è tutto ciò che il server vede del tuo volto."
            else "Ecco l’inizio della richiesta cifrata: il server riceve solo byte come questi, ed è tutto ciò che vede del tuo volto.")
        if (stats.ciphertextPrefix.isNotEmpty()) {
            SelectionContainer {
                Text(stats.ciphertextPrefix.chunked(8).joinToString("\n") { line -> line.joinToString(" ") { "%02x".format(it) } } + " …",
                    Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceContainerHighest, RoundedCornerShape(12.dp))
                        .padding(10.dp).semantics { contentDescription = "Byte cifrati, illeggibili senza la chiave privata" },
                    fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        val cost = buildList {
            stats.serverMilliseconds?.let { add("%.1f s".format(java.util.Locale.ITALIAN, it / 1000)) }
            stats.bootstraps?.let { add("${NumberFormat.getIntegerInstance(java.util.Locale.ITALIAN).format(it)} bootstrap (PBS)") }
        }
        val server = "Confronta la richiesta con tutta la galleria senza mai decifrarla." +
            if (cost.isEmpty()) "" else " Ci sono voluti ${cost.joinToString(" e ")}."
        Step(Icons.Rounded.Dns, "Sul server", server)
        Step(Icons.Rounded.Download, "Risposta",
            "Tornano indietro " + (outputs?.let { "$it testi cifrati LWE" } ?: "dei testi cifrati") + ", ${bytes(stats.receivedBytes.toLong())} in tutto, che il server non è in grado di leggere.")
        Step(Icons.Rounded.LockOpen, "Decifrato sul dispositivo",
            if (outcome.code == 0u) "Il dispositivo decifra l’esito e ottiene 0, cioè nessun volto sopra la soglia."
            else "Il dispositivo decifra l’esito e ottiene il codice ${outcome.code}, che nella revisione ${stats.galleryRevision} corrisponde ${outcome.identity?.let { "a $it" } ?: "alla posizione ${outcome.code} della galleria"}.")
    }
}

@Composable
private fun Step(icon: ImageVector, title: String, detail: String) =
    Row(Modifier.semantics(mergeDescendants = true) {}, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Icon(icon, null, tint = MaterialTheme.colorScheme.primary)
        Column {
            Text(title, style = MaterialTheme.typography.titleSmall)
            Text(detail, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }

/** The protocol constants bundled with the core (`protocolInfoJson`). */
private class ProtocolInfo(
    val parametersId: String,
    val lweDimension: Int?,
    val wireVersion: Int?,
    val circuitSha256: String?,
    val outputCiphertexts: Int?,
    val dimension: Int,
    val bits: Int,
) {
    /** «TFHE-rs 1.8.1» from «tfhe-rs-1.8.1-…». */
    val library: String get() {
        val parts = parametersId.split("-")
        return if (parts.size > 2 && parts[0] == "tfhe" && parts[1] == "rs") "TFHE-rs ${parts[2]}" else "TFHE-rs"
    }

    companion object {
        val bundled: ProtocolInfo by lazy {
            val root = runCatching { JSONObject(protocolInfoJson()) }.getOrDefault(JSONObject())
            val contract = root.optJSONObject("contratto") ?: JSONObject()
            fun JSONObject.int(key: String) = if (has(key)) optInt(key) else null
            ProtocolInfo(
                parametersId = contract.optString("params_id", "—"),
                lweDimension = contract.int("small_lwe_dimension"),
                wireVersion = contract.int("wire_version"),
                circuitSha256 = contract.optString("circuit_sha256").ifEmpty { null },
                outputCiphertexts = contract.int("output_lwes"),
                dimension = root.optInt("dim", 512),
                bits = root.optInt("bit", 3),
            )
        }
    }
}
