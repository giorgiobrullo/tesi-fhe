package it.tesifhe.varco

import android.content.pm.ActivityInfo
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.EnterExitState
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.focusGroup
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.plus
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DoorFront
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.adaptive.ExperimentalMaterial3AdaptiveApi
import androidx.compose.material3.adaptive.currentWindowAdaptiveInfo
import androidx.compose.material3.adaptive.layout.calculatePaneScaffoldDirective
import androidx.compose.material3.adaptive.layout.AnimatedPane
import androidx.compose.material3.adaptive.layout.ListDetailPaneScaffoldRole
import androidx.compose.material3.adaptive.layout.PaneAdaptedValue
import androidx.compose.material3.adaptive.layout.ThreePaneScaffoldRole
import androidx.compose.material3.adaptive.navigation.BackNavigationBehavior
import androidx.compose.material3.adaptive.navigation.NavigableListDetailPaneScaffold
import androidx.compose.material3.adaptive.navigation.rememberListDetailPaneScaffoldNavigator
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.key
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.focusProperties
import androidx.compose.ui.input.InputMode
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalInputModeManager
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import it.tesifhe.varco.ui.CaptureScreen
import it.tesifhe.varco.ui.CreateSessionScreen
import it.tesifhe.varco.ui.CryptoScreen
import it.tesifhe.varco.ui.FailureScreen
import it.tesifhe.varco.ui.HiddenFromRecentsBeforeAndroid13
import it.tesifhe.varco.ui.IntroScreen
import it.tesifhe.varco.ui.JoinSessionScreen
import it.tesifhe.varco.ui.LocalOverlayActive
import it.tesifhe.varco.ui.OutcomeScreen
import it.tesifhe.varco.ui.Phase
import it.tesifhe.varco.ui.SessionScreen
import it.tesifhe.varco.ui.SessionsList
import it.tesifhe.varco.ui.SettingsScreen
import it.tesifhe.varco.ui.StartFlow
import it.tesifhe.varco.ui.VSpace
import it.tesifhe.varco.ui.VarcoModel
import it.tesifhe.varco.ui.VarcoState
import it.tesifhe.varco.ui.Welcome
import it.tesifhe.varco.ui.theme.VarcoTheme
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    /** The UI is Italian whatever the system language, Material's own labels (Dismiss, Collapse) included. */
    override fun attachBaseContext(base: android.content.Context) {
        val italian = android.content.res.Configuration(base.resources.configuration).apply { setLocale(java.util.Locale.ITALIAN) }
        super.attachBaseContext(base.createConfigurationContext(italian))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        // The app switcher never shows faces or the session on Android 13+, like the iOS privacy
        // cover; before, the capture screens set the secure flag themselves.
        if (android.os.Build.VERSION.SDK_INT >= 33) setRecentsScreenshotEnabled(false)
        // Restored in a new process: a capture screen's portrait lock outlived it, and the capture is not
        // restored to release it. A restored QR step locks again by itself.
        if (savedInstanceState != null && firstInProcess) requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED
        firstInProcess = false
        val model = (application as VarcoApplication).model
        setContent { VarcoTheme { VarcoApp(model) } }
    }

    private companion object {
        var firstInProcess = true
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun VarcoApp(model: VarcoModel) {
    val state by model.state.collectAsStateWithLifecycle()
    var settings by rememberSaveable { mutableStateOf(false) }
    var flow by rememberSaveable { mutableStateOf<StartFlow?>(null) }
    val context = LocalContext.current
    var deviceName by rememberSaveable { mutableStateOf(VarcoModel.defaultDeviceName(context)) }
    // A session created or joined closes the form that started it. Counted, not keyed on the open
    // session, so a rotation or a session reopening on its own never closes a form being filled in.
    var admissionsSeen by rememberSaveable { mutableIntStateOf(state.admissions) }
    LaunchedEffect(state.admissions) {
        if (state.admissions > admissionsSeen) flow = null
        admissionsSeen = state.admissions
    }
    // A form or Settings that closes takes its focus with it: otherwise it lands on the first field
    // underneath (the gallery search) and opens the keyboard there.
    val focusManager = LocalFocusManager.current
    LaunchedEffect(flow == null, settings) { if (flow == null && !settings) focusManager.clearFocus(force = true) }
    // A form's error goes with the form.
    LaunchedEffect(flow == null) { if (flow == null) model.dismissFormError() }
    val capture = state.phase.takeIf { it.isCapture }
    // Once for the whole capture overlay (camera, processing, outcome): per screen, the one fading out
    // would clear the flag the next one had just set.
    HiddenFromRecentsBeforeAndroid13(capture != null)
    // What lies under a full-screen overlay is neither touchable nor read by TalkBack.
    // Forms and Settings restored after the process ended wait for Starting: until then they cover nothing.
    val covered = (state.phase != Phase.Starting && (flow != null || settings)) || capture != null
    // Nor does focus, or the keyboard, stay on what an overlay covers (a gallery search, for example).
    LaunchedEffect(covered) { if (covered) focusManager.clearFocus(force = true) }

    Surface(Modifier.fillMaxSize()) {
        Box(Modifier.fillMaxSize()) {
            // Covered: hidden from TalkBack, and keyboard focus (Tab, arrows) cannot move into it.
            Box(if (covered) Modifier.fillMaxSize().clearAndSetSemantics { }
                .focusProperties { onEnter = { cancelFocusChange() } }.focusGroup() else Modifier.fillMaxSize()) { when {
                !state.introductionSeen -> IntroScreen(onComplete = model::completeIntroduction)
                state.phase == Phase.Starting -> Box(Modifier.fillMaxSize(), Alignment.Center) { LoadingIndicator() }
                state.savedSessions.isEmpty() && state.activeSession == null && state.openingSession == null ->
                    Welcome(state, onFlow = { flow = it }, onSettings = { settings = true })
                else -> Sessions(state, model, onFlow = { flow = it }, onSettings = { settings = true }, covered = covered)
            } }
            // While the saved session reopens after the process was ended, the forms and Settings wait
            // (their state is kept): composed after the panes, their Back comes first.
            if (state.phase != Phase.Starting) {
                // The forms that start a session, over the sessions.
                // Full size, no size animation: from the empty state it would grow out of the top-left corner.
                AnimatedContent(flow, Modifier.fillMaxSize(),
                    transitionSpec = { (slideInVertically { it / 6 } + fadeIn() togetherWith fadeOut()) using null },
                    label = "flow") { current ->
                    // Only the form in front takes Back; one fading out leaves it to what is now shown.
                    CompositionLocalProvider(LocalOverlayActive provides (transition.targetState == EnterExitState.Visible)) {
                    when (current) {
                        StartFlow.CREATE -> Surface(Modifier.fillMaxSize()) {
                            CreateSessionScreen(state, model, deviceName, { deviceName = it }) { flow = null }
                        }
                        StartFlow.SCAN, StartFlow.MANUAL -> Surface(Modifier.fillMaxSize()) {
                            JoinSessionScreen(state, model, current == StartFlow.SCAN, deviceName, { deviceName = it }) { flow = null }
                        }
                        null -> Unit
                    }
                    }
                }
                AnimatedVisibility(settings, enter = slideInVertically { it / 6 } + fadeIn(), exit = fadeOut()) {
                    CompositionLocalProvider(LocalOverlayActive provides (transition.targetState == EnterExitState.Visible)) {
                        Surface(Modifier.fillMaxSize()) { SettingsScreen(state, model) { settings = false } }
                    }
                }
            }
            // The camera and its outcome cover everything, like a full-screen modal. Positioning
            // and processing are one screen, so the change between them does not rebind the camera.
            AnimatedContent(capture, Modifier.fillMaxSize(), contentKey = { phase ->
                when (phase) {
                    Phase.Positioning, is Phase.Processing -> "capture"
                    is Phase.Outcome -> "outcome"
                    is Phase.Failure -> "failure"
                    else -> "none"
                }
            }, transitionSpec = { (fadeIn() togetherWith fadeOut()) using null }, label = "capture") { phase ->
                // Like the other overlays' Surface: taps never reach the session underneath.
                if (phase != null) Box(Modifier.fillMaxSize().pointerInput(Unit) { })
                CompositionLocalProvider(LocalOverlayActive provides (transition.targetState == EnterExitState.Visible)) {
                when (phase) {
                    Phase.Positioning, is Phase.Processing -> CaptureScreen(state, phase, model)
                    is Phase.Outcome -> OutcomeScreen(state, phase, model)
                    // Fixed when it appears: returning to the session clears the enrollment during the fade.
                    is Phase.Failure -> FailureScreen(phase, remember { state.enrollmentName != null }, state.activeSession != null, model)
                    else -> Unit
                }
                }
            }
        }
    }
}

/**
 * The sessions and the open one (Material list-detail): side by side on a wide window, on a phone
 * the session over the list with Back between them (and the predictive back animation).
 * Cryptography is a third pane beside the session.
 */
@OptIn(ExperimentalMaterial3AdaptiveApi::class)
@Composable
private fun Sessions(state: VarcoState, model: VarcoModel, onFlow: (StartFlow) -> Unit, onSettings: () -> Unit, covered: Boolean) {
    // At most the list and one pane beside it: Cryptography takes the session's place when opened,
    // instead of a third column that would be there before anyone asked for it.
    val directive = calculatePaneScaffoldDirective(currentWindowAdaptiveInfo())
    val navigator = rememberListDetailPaneScaffoldNavigator<String>(
        scaffoldDirective = directive.copy(maxHorizontalPartitions = minOf(2, directive.maxHorizontalPartitions)))
    val scope = rememberCoroutineScope()
    val showsSession = state.activeSession != null || state.openingSession != null
    // A session opened, created or joined comes forward; with none, the list. Only on a change: after a
    // rotation the navigator restores itself, and a session the person went Back from stays behind.
    val sessionKey = state.activeSession?.id ?: state.openingSession?.id
    var shownKey by rememberSaveable { mutableStateOf<String?>(null) }
    LaunchedEffect(sessionKey) {
        if (sessionKey == shownKey) return@LaunchedEffect
        shownKey = sessionKey
        if (showsSession) navigator.navigateTo(ListDetailPaneScaffoldRole.Detail, "session")
        // Back to the list itself: side by side, list and session have the same layout, so the default
        // back (until the layout changes) would leave the session as the destination for a later resize.
        else while (navigator.currentDestination?.pane != ListDetailPaneScaffoldRole.List &&
            navigator.canNavigateBack(BackNavigationBehavior.PopLatest)) navigator.navigateBack(BackNavigationBehavior.PopLatest)
    }
    val listBeside = navigator.scaffoldValue[ListDetailPaneScaffoldRole.List] == PaneAdaptedValue.Expanded
    // With Cryptography beside the session, the list is hidden but an arrow labelled «Sessioni» would
    // only close Cryptography, which has its own button.
    val cryptoBeside = navigator.scaffoldValue[ListDetailPaneScaffoldRole.Extra] == PaneAdaptedValue.Expanded &&
        navigator.scaffoldValue[ListDetailPaneScaffoldRole.Detail] == PaneAdaptedValue.Expanded
    // Side by side for real: on a phone the list is already «expanded» while the session slides out, and
    // the arrow must stay until it has gone.
    val sideBySide = listBeside && navigator.scaffoldValue[ListDetailPaneScaffoldRole.Detail] == PaneAdaptedValue.Expanded
    val back: (() -> Unit)? = if (sideBySide || cryptoBeside) null else ({ scope.launch { navigator.navigateBack() } })
    // The cryptography of a session that is no longer open closes with it.
    LaunchedEffect(state.room == null) {
        if (state.room == null && navigator.currentDestination?.pane == ListDetailPaneScaffoldRole.Extra) navigator.navigateBack()
    }
    var forgettingId by rememberSaveable { mutableStateOf<String?>(null) }
    // The dialog shows only while its session is listed and the list is on screen: pruned meanwhile, or
    // the list hidden by a resize, it is gone, and so is what it held.
    val forgetting = forgettingId != null && listBeside && state.savedSessions.any { it.id == forgettingId }
    LaunchedEffect(forgetting) { if (!forgetting) forgettingId = null }
    // Side by side, each pane leaves the system insets of the side facing the other to the window's
    // edge: a cutout or navigation bar on one side would otherwise leave a gap at the seam.
    val safeDrawing = WindowInsets.safeDrawing
    val panes = listOf(ListDetailPaneScaffoldRole.List, ListDetailPaneScaffoldRole.Detail, ListDetailPaneScaffoldRole.Extra)
    fun seams(role: ThreePaneScaffoldRole): Modifier {
        // A pane on its way out keeps its insets for the slide: the layout here is already the next one.
        if (navigator.scaffoldValue[role] != PaneAdaptedValue.Expanded) return Modifier
        val shown = panes.map { navigator.scaffoldValue[it] == PaneAdaptedValue.Expanded }
        val index = panes.indexOf(role)
        val sides = listOfNotNull(WindowInsetsSides.Start.takeIf { shown.take(index).any { it } },
            WindowInsetsSides.End.takeIf { shown.drop(index + 1).any { it } }).reduceOrNull { a, b -> a + b }
        return if (sides == null) Modifier else Modifier.consumeWindowInsets(safeDrawing.only(sides))
    }
    NavigableListDetailPaneScaffold(
        navigator = navigator,
        listPane = {
            AnimatedPane(seams(ListDetailPaneScaffoldRole.List)) {
                SessionsList(state, model, onShowActive = {
                    scope.launch { navigator.navigateTo(ListDetailPaneScaffoldRole.Detail, "session") }
                }, onFlow = onFlow, onSettings = onSettings, forgettingId = forgettingId, onForgetting = { forgettingId = it })
            }
        },
        detailPane = {
            AnimatedPane(seams(ListDetailPaneScaffoldRole.Detail)) {
                if (showsSession) {
                    // The pane keeps its saved state by role: keyed, another session never inherits the
                    // search, scroll or collapsed bar of the previous one.
                    key((state.activeSession ?: state.openingSession)?.id) {
                        // The scaffold asks for focus on the pane it shows, as soon as it becomes current; by touch
                        // that lands on the first field (the gallery search) and opens the keyboard. Only that
                        // request is turned away: a tap or TalkBack later, or a keyboard, still focuses.
                        val input = LocalInputModeManager.current
                        val arriving = remember(navigator.currentDestination) { mutableStateOf(true) }
                        LaunchedEffect(navigator.currentDestination) { withFrameNanos { }; withFrameNanos { }; arriving.value = false }
                        Box(Modifier.fillMaxSize().focusProperties {
                            onEnter = { if (arriving.value && input.inputMode == InputMode.Touch) cancelFocusChange() }
                        }.focusGroup()) {
                            SessionScreen(state, model, onBack = back, covered = covered || forgetting, onCrypto = {
                                scope.launch { navigator.navigateTo(ListDetailPaneScaffoldRole.Extra, "crypto") }
                            }, onSettings = onSettings.takeUnless { sideBySide })
                        }
                    }
                } else if (listBeside && navigator.scaffoldValue[ListDetailPaneScaffoldRole.Detail] == PaneAdaptedValue.Expanded) {
                    // Only beside the list: the value is already the next layout while a pane slides out.
                    NoSession()
                }
                // On a phone, a session that just closed slides away empty rather than as the placeholder.
            }
        },
        extraPane = {
            AnimatedPane(seams(ListDetailPaneScaffoldRole.Extra)) {
                if (state.room != null) CryptoScreen(state, model, onClose = { scope.launch { navigator.navigateBack() } })
            }
        },
    )
}

/** Beside the list on a wide window, before any session is open. */
@Composable
private fun NoSession() {
    // Clear of a bar or cutout on the far side (the side facing the list is consumed by the seam).
    androidx.compose.foundation.layout.Column(Modifier.fillMaxSize()
        .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal)).padding(horizontal = 24.dp),
        androidx.compose.foundation.layout.Arrangement.Center,
        Alignment.CenterHorizontally) {
        Icon(Icons.Rounded.DoorFront, null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
        VSpace(12.dp)
        Text("Nessuna sessione aperta", style = MaterialTheme.typography.titleMedium)
        VSpace(4.dp)
        Text("Scegli una sessione dall’elenco, oppure creane una nuova.", color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center)
    }
}
