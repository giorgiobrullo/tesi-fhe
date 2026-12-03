package it.tesifhe.varco.ui

import android.app.Activity
import android.content.pm.ActivityInfo
import android.view.WindowManager
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Cancel
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.NoPhotography
import androidx.compose.material.icons.rounded.PhonelinkLock
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.LinearWavyProgressIndicator
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.keepScreenOn
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.core.view.WindowCompat
import it.tesifhe.varco.camera.CameraPermissionGate
import it.tesifhe.varco.camera.CameraPreview
import it.tesifhe.varco.camera.FaceCapture
import it.tesifhe.varco.camera.FaceGuidance
import it.tesifhe.varco.ui.theme.Varco
import it.tesifhe.varco.ui.theme.brandButtonColors
import kotlinx.coroutines.delay
import java.util.Locale
import kotlin.math.min

/** Light system bar icons over the black camera screens, put back when they close. */
@Composable
fun DarkSystemBars() {
    val view = LocalView.current
    DisposableEffect(view) {
        val window = (view.context as? Activity)?.window ?: return@DisposableEffect onDispose { }
        val controller = WindowCompat.getInsetsController(window, view)
        val status = controller.isAppearanceLightStatusBars
        val navigation = controller.isAppearanceLightNavigationBars
        controller.isAppearanceLightStatusBars = false
        controller.isAppearanceLightNavigationBars = false
        // Android 8–9 keep a light scrim behind the navigation bar: white buttons on it would vanish.
        val legacy = android.os.Build.VERSION.SDK_INT < 29
        @Suppress("DEPRECATION") val barColor = window.navigationBarColor
        @Suppress("DEPRECATION") if (legacy) window.navigationBarColor = android.graphics.Color.BLACK
        onDispose {
            controller.isAppearanceLightStatusBars = status
            controller.isAppearanceLightNavigationBars = navigation
            @Suppress("DEPRECATION") if (legacy) window.navigationBarColor = barColor
        }
    }
}

/**
 * Faces and outcomes stay out of screenshots of the app switcher. Android 13+ does it for the
 * whole app (`setRecentsScreenshotEnabled`); before, only the secure flag hides them, and it also
 * blocks screenshots, so it is limited to these screens.
 */
@Composable
internal fun HiddenFromRecentsBeforeAndroid13(active: Boolean) {
    val view = LocalView.current
    DisposableEffect(view, active) {
        val window = (view.context as? Activity)?.window
        val secure = active && android.os.Build.VERSION.SDK_INT < 33
        if (secure) window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        onDispose { if (secure) window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE) }
    }
}

/** On a phone the guidance is laid out for portrait, so the capture stays upright there. */
@Composable
internal fun PortraitOnPhones() {
    val context = LocalContext.current
    val phone = LocalConfiguration.current.smallestScreenWidthDp < 600
    // Kept across the recreation that the switch to portrait itself causes, so portrait is never
    // taken for the orientation to restore.
    val previous = rememberSaveable { (context as? Activity)?.requestedOrientation ?: ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED }
    // Whether this screen locked it: unfolding (no longer a phone) must still give the orientation back.
    var locked by rememberSaveable { mutableStateOf(false) }
    DisposableEffect(phone) {
        val activity = context as? Activity
        if (phone) { activity?.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_PORTRAIT; locked = true }
        else if (locked) { activity?.requestedOrientation = previous; locked = false }
        onDispose {
            // Restoring during that recreation would rotate back and start it over.
            if (locked && activity != null && !activity.isChangingConfigurations) activity.requestedOrientation = previous
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun CaptureScreen(state: VarcoState, phase: Phase, model: VarcoModel) {
    // While the gallery is written, leaving would leave a registration done but unconfirmed.
    OverlayBackHandler { if (!state.updatingGallery) model.returnToSession() }
    DarkSystemBars()
    PortraitOnPhones()
    val haptics = LocalHapticFeedback.current
    // The phase this screen shows, not the model's latest: while it fades out after processing, the
    // camera must not come back for those few frames.
    val processing = phase as? Phase.Processing
    // The last start time, kept while this screen fades out (the model clears it as it switches).
    var startedAt by remember { mutableStateOf(state.processingStartedAt) }
    LaunchedEffect(state.processingStartedAt) { state.processingStartedAt?.let { startedAt = it } }
    // What this screen was opened for: the model clears it as the screen fades out after an enrollment.
    val enrollment = remember { state.enrollmentName to state.isReenrolling }
    val density = LocalDensity.current
    var titleHeight by remember { mutableStateOf(72.dp) }
    val guidance = state.progress.guidance
    val guideColor by animateColorAsState(when {
        guidance == FaceGuidance.SEARCHING || guidance == FaceGuidance.CAMERA_PAUSED -> Color.White
        guidance.isAligned -> Varco.Mint
        else -> Varco.GuideCorrection
    }, label = "guide")
    // A face was captured: felt, like the start of the encrypted path on iOS.
    var felt by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(processing != null) {
        if (processing == null) felt = false
        else if (!felt) { felt = true; haptics.performHapticFeedback(HapticFeedbackType.Confirm) }
    }

    Box(Modifier.fillMaxSize().background(Color.Black)
        // A registration sends a plaintext template: only a recognition is «Elaborazione cifrata».
        .semantics { paneTitle = if (processing == null || enrollment.first != null) title(enrollment, processing != null) else "Elaborazione cifrata" }) {
        if (processing == null) {
            CameraPermissionGate("Varco usa la fotocamera frontale per calcolare sul dispositivo i dati numerici del volto. Nessuna foto lascia il dispositivo.",
                clearTop = titleHeight + 16.dp) {
                // The person is not touching the screen while the guidance runs, so it must not lock; the
                // permission page, where nothing happens, lets it.
                Box(Modifier.fillMaxSize().keepScreenOn()) {
                    CameraPreview(Modifier.fillMaxSize(), state.capture, model::cameraError)
                    FaceGuide(guidance, state.progress.fraction, guideColor)
                    Guidance(state, titleHeight)
                }
            }
        } else {
            // The camera is off during the encrypted path: nothing to show, nothing to record.
            Box(Modifier.fillMaxSize().background(Color(0xFF0B100D)).keepScreenOn())
        }

        Row(Modifier.fillMaxWidth().windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Top + WindowInsetsSides.Horizontal))
            // The instruction goes right below, however tall large text makes this row.
            .onSizeChanged { titleHeight = with(density) { it.height.toDp() } }
            .padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
            FilledTonalIconButton(model::returnToSession, enabled = !state.updatingGallery,
                colors = IconButtonDefaults.filledTonalIconButtonColors(containerColor = Color.Black.copy(alpha = 0.45f),
                    contentColor = Color.White, disabledContainerColor = Color.White.copy(alpha = 0.08f),
                    disabledContentColor = Color.White.copy(alpha = 0.38f))) { Icon(Icons.Rounded.Close, "Chiudi") }
            // On a dark pill, like the instruction: in front of a bright wall the video alone is not enough.
            Box(Modifier.weight(1f), Alignment.Center) {
                Column(Modifier.background(Color.Black.copy(alpha = 0.55f), RoundedCornerShape(22.dp))
                    .padding(horizontal = 16.dp, vertical = 6.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(title(enrollment, processing != null), color = Color.White, style = MaterialTheme.typography.titleMedium,
                        modifier = Modifier.semantics { heading() })
                    enrollment.first?.let { Text(it, color = Color.White.copy(alpha = 0.85f), style = MaterialTheme.typography.bodySmall) }
                }
            }
            Spacer(Modifier.size(48.dp))
        }

        if (processing != null) {
            Column(Modifier.align(Alignment.BottomCenter)
                .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Bottom + WindowInsetsSides.Horizontal))
                .padding(16.dp).widthIn(max = 480.dp).fillMaxWidth()
                .background(Color(0xE6151C18), RoundedCornerShape(32.dp))
                // Below the title row at the largest text sizes, scrolling instead of growing under it.
                .heightIn(max = (LocalConfiguration.current.screenHeightDp * 0.62f).dp)
                .verticalScroll(rememberScrollState()).padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)) {
                if (processing.stage != null) {
                    // One line per stage, announced: the path below is not.
                    val index = processing.stage.ordinal
                    Text("Passo ${index + 1} di ${recognitionSteps.size}: ${recognitionSteps[index].title}",
                        Modifier.semantics { liveRegion = LiveRegionMode.Polite }, color = Color.White.copy(alpha = 0.7f),
                        style = MaterialTheme.typography.labelLarge)
                    Box(Modifier.clearAndSetSemantics { }) {
                        VarcoPath(recognitionSteps, index,
                            durations = if (state.technicalDetails) state.timeline.durations.mapKeys { it.key.ordinal } else emptyMap(),
                            secondary = Color.White.copy(alpha = 0.55f), primary = Color.White, showDetails = true)
                    }
                    Elapsed(startedAt)
                } else {
                    Row(Modifier.semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite },
                        horizontalArrangement = Arrangement.spacedBy(14.dp), verticalAlignment = Alignment.CenterVertically) {
                        LoadingIndicator(Modifier.size(36.dp), color = Varco.Mint)
                        Text(processing.message, color = Color.White, style = MaterialTheme.typography.titleMedium)
                    }
                    Elapsed(startedAt)
                }
            }
        }
    }
}

/** The instruction at the top, and the panel with the hold's progress and a hint. */
@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun Guidance(state: VarcoState, below: Dp) {
    val guidance = state.progress.guidance
    // The same colours as the oval: a paused camera is not a position to fix.
    val guideColor = if (guidance.isAligned) Varco.Mint
        else if (guidance == FaceGuidance.SEARCHING || guidance == FaceGuidance.CAMERA_PAUSED) Color.White else Varco.GuideCorrection
    var since by remember { mutableLongStateOf(System.currentTimeMillis()) }
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(guidance) { since = System.currentTimeMillis() }
    LaunchedEffect(Unit) { while (true) { delay(1_000); now = System.currentTimeMillis() } }
    // TalkBack hears the instruction at most once a second, and always the last one.
    var spoken by remember { mutableStateOf(guidance.message) }
    LaunchedEffect(guidance) { delay(1_000); spoken = guidance.message }

    Column(Modifier.fillMaxWidth().windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Top + WindowInsetsSides.Horizontal))
        .padding(top = below, start = 16.dp, end = 16.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Text(guidance.message, color = Color.White, style = MaterialTheme.typography.titleMedium, textAlign = TextAlign.Center,
            modifier = Modifier.widthIn(max = 360.dp).background(Color.Black.copy(alpha = 0.45f), RoundedCornerShape(26.dp))
                .padding(horizontal = 20.dp, vertical = 12.dp).clearAndSetSemantics { })
        Box(Modifier.size(1.dp).semantics { contentDescription = spoken; liveRegion = LiveRegionMode.Polite })
    }

    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.BottomCenter) {
        Column(Modifier.windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Bottom + WindowInsetsSides.Horizontal))
            .padding(16.dp).widthIn(max = 480.dp).fillMaxWidth()
            .background(Color(0xE6151C18), RoundedCornerShape(32.dp)).padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(Modifier.semantics(mergeDescendants = true) { }) {
                Text("Acquisizione automatica", color = Color.White, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                state.progress.secondsRemaining?.let { Text("$it s", color = Color.White) }
            }
            LinearWavyProgressIndicator(progress = { state.progress.fraction },
                Modifier.fillMaxWidth().semantics { contentDescription = "Acquisizione del volto" }, color = guideColor,
                trackColor = Color.White.copy(alpha = 0.2f))
            hint(state, now - since)?.let { Text(it, color = Color.White.copy(alpha = 0.75f), style = MaterialTheme.typography.bodySmall) }
        }
    }
}

/**
 * What blocks the capture first (an interruption, a paused or blank camera), then low light, then
 * a tip for guidance that has not changed for a while, otherwise the usual instructions. As on iOS.
 */
private fun hint(state: VarcoState, sameGuidanceMillis: Long): String? {
    val progress = state.progress
    val guidance = progress.guidance
    return when {
        state.captureInterrupted -> "L’acquisizione si è interrotta quando Varco è passato in secondo piano. Riporta il volto nell’ovale per ricominciare."
        guidance == FaceGuidance.CAMERA_PAUSED -> guidance.tip
        progress.blankFeed -> "L’anteprima è nera. Controlla che l’obiettivo non sia coperto e che l’accesso alla fotocamera sia attivo nelle Impostazioni rapide."
        progress.lowLight -> "Poca luce sul volto. Avvicinati a una finestra o accendi una luce: al buio il riconoscimento sbaglia più spesso."
        guidance.tip != null && sameGuidanceMillis >= 8_000 -> guidance.tip
        else -> "Cerca una luce uniforme sul volto. Quando compare «${FaceGuidance.HOLD_STILL.message}», mantieni la posizione per ${FaceCapture.STABILITY_SECONDS.toInt()} secondi."
    }
}

/** [enrollment]: the name being enrolled (null for a recognition) and whether it replaces a face. */
private fun title(enrollment: Pair<String?, Boolean>, processing: Boolean) = when {
    enrollment.first == null -> "Riconoscimento"
    processing -> "Registrazione"
    enrollment.second -> "Aggiorna volto"
    else -> "Nuovo volto"
}

@Composable
private fun Elapsed(started: Long?) {
    started ?: return
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(started) { while (true) { delay(250); now = System.currentTimeMillis() } }
    val seconds = (now - started) / 1000
    Row(Modifier.clearAndSetSemantics { }) {
        Text("Tempo trascorso", color = Color.White.copy(alpha = 0.6f), style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
        Text("%d:%02d".format(Locale.ITALY, seconds / 60, seconds % 60), color = Color.White.copy(alpha = 0.6f), style = MaterialTheme.typography.bodySmall)
    }
}

/** Dims the frame outside the oval and draws the guide with its capture progress, as on iOS. */
@Composable
private fun FaceGuide(guidance: FaceGuidance, fraction: Float, color: Color) {
    val progress by animateFloatAsState(fraction, label = "progress")
    BoxWithConstraints(Modifier.fillMaxSize()) {
        // Room for the instruction above and the panel below, so the oval never runs under them.
        val reserved = 360.dp
        Canvas(Modifier.fillMaxSize().clearAndSetSemantics { }) {
            val available = (size.height - reserved.toPx()).coerceAtLeast(size.height * 0.4f)
            val width = min(min(size.width * 0.64f, 300.dp.toPx()), available / 1.32f)
            val oval = Rect(Offset((size.width - width) / 2f, (size.height - width * 1.32f) / 2f), Size(width, width * 1.32f))
            drawPath(Path().apply {
                fillType = PathFillType.EvenOdd
                addRect(Rect(Offset.Zero, size))
                addOval(oval)
            }, Color.Black.copy(alpha = 0.42f))
            drawOval(Color.Black.copy(alpha = 0.55f), oval.topLeft, oval.size, style = Stroke(7.dp.toPx()))
            drawOval(color, oval.topLeft, oval.size, style = Stroke(if (guidance.isAligned) 3.dp.toPx() else 2.dp.toPx()))
            // Progress from the top, clockwise.
            drawArc(color, -90f, 360f * progress, false, oval.topLeft, oval.size, style = Stroke(5.dp.toPx(), cap = StrokeCap.Round))
        }
    }
}

@Composable
fun OutcomeScreen(state: VarcoState, outcome: Phase.Outcome, model: VarcoModel) {
    OverlayBackHandler(onBack = model::returnToSession)
    val haptics = LocalHapticFeedback.current
    // Felt and animated once per outcome, not again after a rotation.
    var revealed by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        if (revealed) return@LaunchedEffect
        revealed = true
        haptics.performHapticFeedback(if (outcome.authorized) HapticFeedbackType.Confirm else HapticFeedbackType.Reject)
    }
    val scale by animateFloatAsState(if (revealed) 1f else 0.86f, spring(dampingRatio = 0.6f), label = "reveal")
    val room = state.room
    val identity = room?.gallery?.getOrNull(outcome.code.toInt() - 1)?.takeIf { outcome.authorized && it.name == outcome.identity }
    val result = if (outcome.authorized) "Accesso consentito" else "Accesso non consentito"
    // The result scrolls above the actions, never behind them (the technical details can be long).
    Column(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.surface).semantics { paneTitle = "Esito" }) {
        Column(Modifier.weight(1f).fillMaxWidth().windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Top + WindowInsetsSides.Horizontal))
            .verticalScroll(rememberScrollState()).padding(24.dp).padding(top = 40.dp),
            horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(20.dp)) {
            Box(Modifier.size(132.dp).clearAndSetSemantics { }) {
                if (identity != null && room != null) {
                    Box(Modifier.align(Alignment.Center).size(132.dp * scale)) {
                        IdentityAvatar(identity, room.presetId, room.roomId, 132.dp * scale, model.portraitStore)
                    }
                    Icon(Icons.Rounded.CheckCircle, null, Modifier.align(Alignment.BottomEnd).offset(10.dp, 10.dp).size(40.dp)
                        .background(MaterialTheme.colorScheme.surface, CircleShape), tint = MaterialTheme.colorScheme.primary)
                } else {
                    Icon(if (outcome.authorized) Icons.Rounded.CheckCircle else Icons.Rounded.Cancel, null,
                        Modifier.align(Alignment.Center).size(96.dp * scale),
                        tint = if (outcome.authorized) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            // Announced as soon as it appears, with the name when there is one.
            Column(Modifier.semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite },
                horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(result, style = MaterialTheme.typography.headlineLarge, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center,
                    modifier = Modifier.semantics { heading() })
                if (outcome.authorized && outcome.identity != null) Text(outcome.identity, style = MaterialTheme.typography.titleLarge)
                else Text("Il volto non corrisponde a nessuno nella galleria, oppure luce e inquadratura non bastavano. Il riconoscimento può sbagliare: puoi riprovare.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Rounded.PhonelinkLock, null, Modifier.size(16.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                Text("Esito decifrato su questo dispositivo", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            if (state.technicalDetails && outcome.exchange != null) TechnicalDetails(state, outcome)
        }
        Column(Modifier.align(Alignment.CenterHorizontally)
            .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Bottom + WindowInsetsSides.Horizontal))
            .padding(horizontal = 24.dp, vertical = 16.dp).widthIn(max = 480.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)) {
            if (outcome.authorized) {
                Button(model::returnToSession, Modifier.fillMaxWidth().heightIn(min = 56.dp), colors = brandButtonColors()) {
                    Text("Torna alla sessione", style = MaterialTheme.typography.titleMedium)
                }
                // A match can be wrong too, and a wrong match is the serious mistake here, so
                // correcting it is one tap away.
                OutlinedButton(model::retryCapture, Modifier.fillMaxWidth().heightIn(min = 56.dp)) {
                    Text("Non sei tu? Riprova", style = MaterialTheme.typography.titleMedium)
                }
            } else {
                Button(model::retryCapture, Modifier.fillMaxWidth().heightIn(min = 56.dp), colors = brandButtonColors()) {
                    Text("Riprova", style = MaterialTheme.typography.titleMedium)
                }
                OutlinedButton(model::returnToSession, Modifier.fillMaxWidth().heightIn(min = 56.dp)) {
                    Text("Torna alla sessione", style = MaterialTheme.typography.titleMedium)
                }
            }
        }
    }
}

@Composable
private fun TechnicalDetails(state: VarcoState, outcome: Phase.Outcome) {
    val exchange = outcome.exchange ?: return
    Column(Modifier.widthIn(max = 480.dp).fillMaxWidth().background(MaterialTheme.colorScheme.surfaceContainer, RoundedCornerShape(24.dp)).padding(18.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text("Dettagli tecnici", style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() })
        Detail("Codice decifrato", if (outcome.code == 0u) "0 · nessuna corrispondenza" else "ID ${outcome.code}")
        Detail("Richiesta cifrata inviata", bytes(exchange.sentBytes))
        Detail("Risposta cifrata ricevuta", bytes(exchange.receivedBytes))
        Detail("Revisione usata dal server", exchange.galleryRevision.toString())
        // Without a front depth camera nothing is read: say so, so no one assumes a liveness check took place.
        Detail("Controllo profondità", state.lastDepth?.let { depth ->
            String.format(Locale.ITALY, "superato · rilievo %.1f cm, naso %.1f cm, %d/%d letture",
                depth.relief * 100, depth.noseBump * 100, depth.passed, depth.samples)
        } ?: "non disponibile su questo dispositivo")
        state.timeline.durations.forEach { (stage, millis) -> Detail(recognitionSteps[stage.ordinal].title, seconds(millis)) }
        state.timeline.total?.let { Detail("Totale", seconds(it), bold = true) }
        Text("Il server ha calcolato sulla richiesta cifrata e restituito un codice cifrato 0/ID; solo la chiave privata di questo dispositivo lo decifra.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
fun Detail(label: String, value: String, bold: Boolean = false) {
    Row(Modifier.semantics(mergeDescendants = true) { }) {
        Text(label, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium, fontWeight = if (bold) FontWeight.SemiBold else null)
        Text(value, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
            fontWeight = if (bold) FontWeight.SemiBold else null)
    }
}

private fun seconds(millis: Long) = String.format(Locale.ITALY, "%.1f s", millis / 1000.0)

fun bytes(count: Number): String {
    val value = count.toDouble()
    return when {
        value >= 1_000_000_000 -> String.format(Locale.ITALY, "%.1f GB", value / 1e9)
        value >= 1_000_000 -> String.format(Locale.ITALY, "%.1f MB", value / 1e6)
        value >= 1_000 -> String.format(Locale.ITALY, "%.0f kB", value / 1e3)
        else -> "${count} byte"
    }
}

/**
 * A capture that failed, announced and felt like an outcome. A camera turned off by a device
 * policy offers no Retry, which could not help.
 */
@Composable
fun FailureScreen(failure: Phase.Failure, isEnrollment: Boolean, hasSession: Boolean, model: VarcoModel) {
    OverlayBackHandler(onBack = model::returnToSession)
    val haptics = LocalHapticFeedback.current
    var felt by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        if (!felt && !failure.permanent) haptics.performHapticFeedback(HapticFeedbackType.Reject)
        felt = true
    }
    val title = when {
        failure.permanent -> "Fotocamera non disponibile"
        isEnrollment -> "Registrazione non riuscita"
        else -> "Riconoscimento non riuscito"
    }
    Box(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.surface).semantics { paneTitle = title }
        .windowInsetsPadding(WindowInsets.safeDrawing)) {
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(32.dp), Arrangement.Center, Alignment.CenterHorizontally) {
            Column(Modifier.semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite },
                horizontalAlignment = Alignment.CenterHorizontally) {
                Icon(if (failure.permanent) Icons.Rounded.NoPhotography else Icons.Rounded.ErrorOutline, null, Modifier.size(56.dp),
                    tint = MaterialTheme.colorScheme.onSurfaceVariant)
                VSpace(16.dp)
                Text(title, style = MaterialTheme.typography.titleLarge, textAlign = TextAlign.Center, modifier = Modifier.semantics { heading() })
                VSpace(8.dp)
                Text(failure.message, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
            }
            VSpace(24.dp)
            if (!failure.permanent) {
                Button(model::retryCapture, Modifier.heightIn(min = 48.dp), colors = brandButtonColors()) { Text("Riprova") }
                VSpace(8.dp)
            }
            OutlinedButton(model::returnToSession, Modifier.heightIn(min = 48.dp)) {
                Text(if (hasSession) "Torna alla sessione" else "Chiudi")
            }
        }
    }
}
