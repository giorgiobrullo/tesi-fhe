package it.tesifhe.varco.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material3.TextButton
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.AddCircleOutline
import androidx.compose.material.icons.rounded.Computer
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.QrCode
import androidx.compose.material.icons.rounded.Science
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Smartphone
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import it.tesifhe.varco.ui.theme.brandButtonColors
import kotlinx.coroutines.launch

/**
 * Product introduction; completing it does not start network or biometric operations. Back and
 * the on-screen arrow both go to the previous page; on the first one Back leaves through [onBack]
 * (the settings that opened it) or, at first launch, the system. «Salta» is always there.
 */
@Composable
fun IntroScreen(completionTitle: String = "Inizia", onBack: (() -> Unit)? = null, onComplete: () -> Unit) {
    val pager = rememberPagerState { 3 }
    val scope = rememberCoroutineScope()
    OverlayBackHandler(enabled = pager.currentPage > 0) { scope.launch { pager.animateScrollToPage(pager.currentPage - 1) } }
    val compactHeight = compactHeight()
    Box(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.surface).safeDrawingPadding()
        .semantics { paneTitle = "Informazioni su Varco" }) {
        HorizontalPager(pager, Modifier.fillMaxSize().padding(bottom = 120.dp)) { page ->
            // A readable width on large screens, the page still scrolling as a whole.
            Box(Modifier.fillMaxSize().verticalScroll(rememberScrollState()), contentAlignment = Alignment.TopCenter) { Column(
                Modifier.widthIn(max = 560.dp).fillMaxWidth()
                    .padding(start = 24.dp, end = 24.dp, top = if (compactHeight) 64.dp else 80.dp, bottom = 24.dp),
                verticalArrangement = Arrangement.spacedBy(28.dp),
            ) {
                when (page) {
                    0 -> {
                        VarcoAppIcon(84.dp)
                        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Title("Varco")
                            Text("Un prototipo di ricerca sul riconoscimento facciale con crittografia omomorfica.",
                                style = MaterialTheme.typography.titleLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        Feature(Icons.Rounded.Shield, "Una richiesta cifrata",
                            "Il server confronta il tuo volto con la galleria senza poter leggere la richiesta.")
                        Feature(Icons.Rounded.Science, "Un prototipo sperimentale",
                            "Il riconoscimento può sbagliare. Crea una sessione e provalo per vedere il sistema all’opera.")
                    }
                    1 -> {
                        Title("Il percorso di un riconoscimento")
                        VarcoPath(listOf(
                            PathStep(Icons.Rounded.Smartphone, "Sul dispositivo", "Le immagini vengono elaborate per preparare una richiesta cifrata."),
                            PathStep(Icons.Rounded.Dns, "Sul server", "Il sistema esegue il confronto senza decifrare la richiesta."),
                            PathStep(Icons.Rounded.VerifiedUser, "Di nuovo sul dispositivo", "L’app decifra l’esito e mostra il risultato."),
                        ))
                        Row(
                            Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceContainer, RoundedCornerShape(24.dp)).padding(16.dp),
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Icon(Icons.Rounded.Info, null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                            Column {
                                Text("La galleria", style = MaterialTheme.typography.titleSmall)
                                Text("Le rappresentazioni numeriche dei volti registrati (template) sono conservate in chiaro sul server. La cifratura riguarda la richiesta di riconoscimento.",
                                    style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                    else -> {
                        Title("Una galleria, più dispositivi")
                        Feature(Icons.Rounded.AddCircleOutline, "Crea una sessione",
                            "Scegli una galleria di partenza oppure registra i volti nella sessione.")
                        Feature(Icons.Rounded.QrCode, "Unisciti con un invito",
                            "Scansiona il QR di una sessione. L’host approva l’accesso.")
                        Feature(Icons.Rounded.Key, "Prepara il dispositivo",
                            "Ogni dispositivo usa chiavi proprie, preparate automaticamente.")
                        Feature(Icons.Rounded.Computer, "Segui dal computer", "La demo web mostra l’elaborazione lato server.")
                    }
                }
            } }
        }
        // Opaque, so a page scrolled under it does not show through the buttons.
        Row(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surface).padding(horizontal = 16.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically) {
            when {
                pager.currentPage > 0 -> FilledTonalIconButton(
                    onClick = { scope.launch { pager.animateScrollToPage(pager.currentPage - 1) } },
                    modifier = Modifier.size(48.dp),
                ) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, "Indietro") }
                onBack != null -> FilledTonalIconButton(onBack, Modifier.size(48.dp)) {
                    Icon(Icons.AutoMirrored.Rounded.ArrowBack, "Indietro")
                }
            }
            Spacer(Modifier.weight(1f))
            // A clear and persistent way out of the walkthrough.
            if (pager.currentPage < 2) TextButton(onComplete) { Text(if (onBack != null) "Chiudi" else "Salta") }
        }
        Column(
            Modifier.align(Alignment.BottomCenter).fillMaxWidth().padding(horizontal = 24.dp, vertical = 16.dp),
            horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(18.dp),
        ) {
            PageDots(3, pager.currentPage)
            val last = pager.currentPage == 2
            Button(
                onClick = { if (last) onComplete() else scope.launch { pager.animateScrollToPage(pager.currentPage + 1) } },
                colors = brandButtonColors(),
                modifier = Modifier.widthIn(max = 520.dp).fillMaxWidth().heightIn(min = 56.dp),
            ) { Text(if (last) completionTitle else "Continua", style = MaterialTheme.typography.titleMedium) }
        }
    }
}

@Composable
private fun Title(text: String) {
    Text(text, style = MaterialTheme.typography.displaySmall, fontWeight = FontWeight.Bold,
        modifier = Modifier.semantics { heading() })
}

@Composable
private fun Feature(icon: ImageVector, title: String, detail: String) {
    Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
        Icon(icon, null, Modifier.size(28.dp), tint = MaterialTheme.colorScheme.primary)
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            Text(detail, style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
