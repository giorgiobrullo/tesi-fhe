package it.tesifhe.varco.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.union
import androidx.compose.foundation.layout.systemBars
import androidx.compose.foundation.layout.displayCutout
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.setTextAndPlaceCursorAtEnd
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.DoorFront
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Keyboard
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.ExposedDropdownMenuAnchorType
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LargeFlexibleTopAppBar
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedSecureTextField
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LifecycleResumeEffect
import it.tesifhe.varco.camera.CameraPermissionGate
import it.tesifhe.varco.camera.QrScanner
import it.tesifhe.varco.network.Gateway
import it.tesifhe.varco.camera.cameraDisabled
import it.tesifhe.varco.session.ParsedRoomInvite
import it.tesifhe.varco.session.SessionRules
import it.tesifhe.varco.ui.theme.brandButtonColors
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.drop

/** The forms that start a session, shown over the sessions. */
enum class StartFlow { CREATE, SCAN, MANUAL }

/** First launch, before any session: what Varco does and the two ways in. */
@Composable
fun Welcome(state: VarcoState, onFlow: (StartFlow) -> Unit, onSettings: () -> Unit) {
    // Scrolls in landscape and at the largest text, so the last actions stay reachable.
    Box(Modifier.fillMaxSize().safeDrawingPadding()) {
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally) {
            VSpace(48.dp)
            VarcoAppIcon(96.dp)
            VSpace(20.dp)
            Text("Varco", style = MaterialTheme.typography.displaySmall, fontWeight = FontWeight.Bold,
                modifier = Modifier.semantics { heading() })
            VSpace(8.dp)
            Text("Crea una sessione o unisciti con l’invito di un host.", textAlign = TextAlign.Center,
                style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
            state.visibleMessage?.let { VSpace(20.dp); MessageCard(it) }
            VSpace(40.dp)
            StartActions({ onFlow(StartFlow.CREATE) }, scanner(onFlow))
            TextButton({ onFlow(StartFlow.MANUAL) }, Modifier.heightIn(min = 48.dp)) { Text("Inserisci un invito") }
        }
        Box(Modifier.align(Alignment.TopEnd).padding(4.dp)) {
            Tooltip("Impostazioni") { IconButton(onSettings) { Icon(Icons.Rounded.Settings, "Impostazioni") } }
        }
    }
}

/**
 * The saved sessions: the list beside the open session on a wide window, the screen under it on a
 * phone. The open one is marked and goes back to it; another one opens instead.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun SessionsList(
    state: VarcoState,
    model: VarcoModel,
    onShowActive: () -> Unit,
    onFlow: (StartFlow) -> Unit,
    onSettings: () -> Unit,
    /** Hoisted: the session beside the list holds its notices while this dialog is open. */
    forgettingId: String?,
    onForgetting: (String?) -> Unit,
) {
    val scroll = TopAppBarDefaults.exitUntilCollapsedScrollBehavior()
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(Unit) {
        // The servers are asked once per visit; expiry is then checked locally.
        model.pruneRecentSessions(checkingServer = true)
        while (true) {
            delay(30_000)
            now = System.currentTimeMillis()
            model.pruneRecentSessions(checkingServer = false)
        }
    }
    state.savedSessions.firstOrNull { it.id == forgettingId }?.let { session ->
        AlertDialog(
            onDismissRequest = { onForgetting(null) },
            title = { Text("Rimuovere la sessione da questo dispositivo?") },
            text = { Text("Chiavi e credenziali di «${session.name}» vengono eliminate da questo dispositivo. La sessione resta sul server.") },
            confirmButton = { TextButton({ onForgetting(null); model.forgetSession(session) }) {
                Text("Rimuovi", color = MaterialTheme.colorScheme.error) } },
            dismissButton = { TextButton({ onForgetting(null) }) { Text("Annulla") } },
        )
    }
    // Switching waits while the open session prepares or a request runs (its keys are being written).
    val switchingBlocked = state.preparing || state.busy
    val compactHeight = compactHeight()
    Scaffold(
        // Only with the large bar that uses it: on its own the connection would swallow every scroll.
        if (compactHeight) Modifier else Modifier.nestedScroll(scroll.nestedScrollConnection),
        topBar = {
            if (compactHeight) TopAppBar(title = { Text("Sessioni") }, actions = { SettingsButton(onSettings) })
            else LargeFlexibleTopAppBar(title = { Text("Sessioni") }, scrollBehavior = scroll, actions = { SettingsButton(onSettings) })
        },
        bottomBar = {
            // Bottom and sides: a landscape cutout or navigation bar beside the pane, like the rows above.
            Box(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surface)
                .windowInsetsPadding(WindowInsets.systemBars.union(WindowInsets.displayCutout).only(WindowInsetsSides.Horizontal + WindowInsetsSides.Bottom))
                .padding(horizontal = 24.dp, vertical = 12.dp), Alignment.Center) {
                StartActions({ onFlow(StartFlow.CREATE) }, scanner(onFlow), sideBySide = compactHeight,
                    enabled = !switchingBlocked)
            }
        },
    ) { padding ->
        LazyColumn(contentPadding = padding) {
            if (state.activeSession == null) state.visibleMessage?.let { item { Box(Modifier.padding(16.dp)) { MessageCard(it) } } }
            item { SectionHeader("Sessioni recenti") }
            items(state.savedSessions, key = { it.id }) { session ->
                val open = session.id == state.activeSession?.id || session.id == state.openingSession?.id
                ListRow(
                    headlineContent = { Text(session.name) },
                    supportingContent = {
                        Column {
                            Text(hostOf(session.address))
                            (if (open) "Aperta" else session.expiresAt?.let { expiry((it * 1000).toLong(), now) })?.let { Text(it) }
                        }
                    },
                    leadingContent = { Icon(Icons.Rounded.DoorFront, null, tint = MaterialTheme.colorScheme.primary) },
                    trailingContent = if (open) null else ({
                        // Not while an invite or approval is awaited: its sheet or dialog would open over this one.
                        Tooltip("Rimuovi da questo dispositivo") {
                            IconButton({ onForgetting(session.id) }, enabled = !switchingBlocked && !state.inviteAwaited &&
                                state.approving.isEmpty() && state.hiddenMembers.isEmpty() && state.hiddenIdentities.isEmpty()) { Icon(Icons.Rounded.Delete, "Rimuovi ${session.name} da questo dispositivo") }
                        }
                    }),
                    selected = open,
                    // Dimmed like a disabled item while switching waits (the hint below says why).
                    modifier = Modifier.alpha(if (open || !switchingBlocked) 1f else 0.38f)
                        .clickableRow("aprire", enabled = open || !switchingBlocked) {
                        if (open) onShowActive() else model.reopen(session)
                    },
                )
            }
            item {
                Box(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
                    Hint(if (state.preparation?.stopping == true) "La preparazione si sta fermando: attendi qualche istante per aprire o creare un’altra sessione."
                        else if (state.preparing) "Per aprire o creare un’altra sessione, o per unirti a una, attendi la fine della preparazione o interrompila."
                        else if (state.busy) "Per aprire o creare un’altra sessione, o per unirti a una, attendi che l’operazione in corso finisca."
                        else "Le sessioni scadute o chiuse vengono rimosse automaticamente da questo dispositivo.")
                }
            }
            item {
                ListRow(
                    headlineContent = { Text("Inserisci un invito") },
                    leadingContent = { Icon(Icons.Rounded.Link, null, tint = MaterialTheme.colorScheme.primary) },
                    modifier = Modifier.alpha(if (switchingBlocked) 0.38f else 1f)
                        .clickableRow("aprire", enabled = !switchingBlocked) { onFlow(StartFlow.MANUAL) },
                )
            }
        }
    }
}

@Composable
private fun SettingsButton(onSettings: () -> Unit) = Tooltip("Impostazioni") {
    IconButton(onSettings) { Icon(Icons.Rounded.Settings, "Impostazioni") }
}

/**
 * «Unisciti con QR», only with a back camera: it is optional in the manifest, and without one the
 * invite link is pasted instead («Inserisci un invito» stays offered either way).
 */
@Composable
private fun scanner(onFlow: (StartFlow) -> Unit): (() -> Unit)? {
    val context = LocalContext.current
    val backCamera = remember { context.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA) }
    return if (backCamera) ({ onFlow(StartFlow.SCAN) }) else null
}

@Composable
private fun StartActions(onCreate: () -> Unit, onScan: (() -> Unit)?, sideBySide: Boolean = false, enabled: Boolean = true) =
    BoxWithConstraints(contentAlignment = Alignment.Center) {
        // Side by side in a narrow pane (the list beside a session, in landscape): short labels on one line.
        val short = sideBySide && maxWidth < 480.dp
        val create: @Composable (Modifier) -> Unit = { modifier ->
            Button(onCreate, modifier.heightIn(min = 56.dp), enabled = enabled, colors = brandButtonColors()) {
                Icon(Icons.Rounded.Add, null); Spacer(Modifier.size(8.dp))
                Text(if (short) "Crea" else "Crea sessione", style = MaterialTheme.typography.titleMedium, maxLines = 1)
            }
        }
        val scan: @Composable (Modifier) -> Unit = { modifier ->
            if (onScan != null) FilledTonalButton(onScan, modifier.heightIn(min = 56.dp), enabled = enabled) {
                Icon(Icons.Rounded.QrCodeScanner, null); Spacer(Modifier.size(8.dp))
                Text(if (short) "Unisciti" else "Unisciti con QR", style = MaterialTheme.typography.titleMedium, maxLines = 1)
            }
        }
        if (sideBySide) Row(Modifier.widthIn(max = 640.dp).fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            create(Modifier.weight(1f)); scan(Modifier.weight(1f))
        } else Column(Modifier.widthIn(max = 440.dp).fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            create(Modifier.fillMaxWidth()); scan(Modifier.fillMaxWidth())
        }
    }

/** A form's column: readable width on large screens, centred. */
@Composable
private fun FormColumn(padding: PaddingValues, content: @Composable () -> Unit) {
    Box(Modifier.fillMaxSize().padding(padding).consumeWindowInsets(padding).imePadding(), contentAlignment = Alignment.TopCenter) {
        Column(Modifier.widthIn(max = 640.dp).fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)) { content() }
    }
}

// MARK: Create

private const val PREPARING_ELSEWHERE = "La sessione aperta sta preparando questo dispositivo: attendi che finisca o interrompila, poi continua qui."
/** What the network layer would refuse in this address, before asking the server; null if it is acceptable. */
private fun addressProblemOf(address: String) = runCatching { Gateway.validatedBase(address) }.exceptionOrNull()?.message

private const val EMPTY_NAME = "Inserisci un nome."
private const val LOADING_ELSEWHERE = "La sessione aperta si sta caricando: attendi qualche istante, poi continua qui."

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CreateSessionScreen(
    state: VarcoState,
    model: VarcoModel,
    deviceName: String,
    onDeviceName: (String) -> Unit,
    onClose: () -> Unit,
) {
    val context = LocalContext.current
    // Saved: after midnight a new default would count as a change nobody made.
    val initialName = rememberSaveable { defaultRoomName() }
    // What the form opened with: only changes made here ask before discarding.
    val initialDevice = rememberSaveable { deviceName }
    val initialServer = rememberSaveable { state.serverAddress.trim() }
    // The saved code arrives on its own shortly after opening: only typing one counts as a change. The
    // code itself stays out of the saved state (a secret); discarding reloads the one stored for the server.
    var codeTyped by rememberSaveable { mutableStateOf(false) }
    // Created: the form only fades out from here, so the preparation that starts at once is not this form's to explain.
    val admissionsAtOpen = remember { state.admissions } // The counter lives with the process, so this does too.
    val created = state.admissions > admissionsAtOpen
    val preparingElsewhere = state.preparing && !created
    var roomName by rememberSaveable { mutableStateOf(initialName) }
    var preset by rememberSaveable { mutableStateOf("") }
    var presetAddress by rememberSaveable { mutableStateOf(state.serverAddress.trim()) }
    var serverExpanded by rememberSaveable { mutableStateOf(false) }
    var confirmingDiscard by rememberSaveable { mutableStateOf(false) }
    // Errors of the open session (its preparation, for example) are not this form's.
    var submitted by rememberSaveable { mutableStateOf(false) }
    // The address lives in the model, which starts afresh in a new process: the form keeps its own copy
    // and puts it back first, so a restored form never creates on the default server.
    var formServer by rememberSaveable { mutableStateOf(state.serverAddress) }
    var serverRestored by remember { mutableStateOf(false) }
    // Checked once by this form: a rotation does not ask the server again (and disable «Crea» meanwhile).
    var addressChecked by rememberSaveable { mutableStateOf(false) }
    val localNetwork = rememberLocalNetworkAccess()
    LaunchedEffect(state.serverAddress) {
        val recreated = !serverRestored
        if (!serverRestored) {
            serverRestored = true
            if (state.serverAddress != formServer) { model.setServerAddress(formServer); return@LaunchedEffect }
        }
        formServer = state.serverAddress
        // Another server has other galleries.
        if (state.serverAddress.trim() != presetAddress) { preset = ""; presetAddress = state.serverAddress.trim() }
        if (recreated && addressChecked && state.capabilities != null) return@LaunchedEffect
        // Check the server once typing pauses, not on every keystroke.
        delay(600)
        localNetwork(state.serverAddress) { model.loadCapabilities() }
        addressChecked = true
    }
    LaunchedEffect(state.capabilities?.publicCreation) {
        if (state.capabilities?.publicCreation == false && state.creationCode.isEmpty()) serverExpanded = true
    }
    val edited = roomName != initialName || deviceName != initialDevice || preset.isNotEmpty() ||
        state.serverAddress.trim() != initialServer || codeTyped
    val close = { if (edited) confirmingDiscard = true else onClose() }
    // Back and the close button do the same thing; while the request runs, both wait.
    // Only this form's own request holds it: a form restored while the session reopens can still close.
    val requesting = state.formBusy
    OverlayBackHandler { if (!requesting) close() }
    if (confirmingDiscard) AlertDialog(
        onDismissRequest = { confirmingDiscard = false },
        title = { Text("Annullare la nuova sessione?") },
        confirmButton = { TextButton({
            confirmingDiscard = false
            // Name and server live outside the form: put back what it opened with.
            onDeviceName(initialDevice)
            if (state.serverAddress.trim() != initialServer || codeTyped) model.setServerAddress(initialServer)
            onClose()
        }) { Text("Elimina modifiche", color = MaterialTheme.colorScheme.error) } },
        dismissButton = { TextButton({ confirmingDiscard = false }) { Text("Continua a modificare") } },
    )
    val capabilities = state.capabilities
    val roomProblem = SessionRules.labelProblem(roomName) ?: EMPTY_NAME.takeIf { roomName.isBlank() }
    val deviceProblem = SessionRules.labelProblem(deviceName) ?: EMPTY_NAME.takeIf { deviceName.isBlank() }
    val canCreate = capabilities != null && !state.loadingCapabilities && roomProblem == null && deviceProblem == null &&
        (capabilities.publicCreation || state.creationCode.isNotEmpty()) && !preparingElsewhere && !state.busy
    val keyboard = LocalSoftwareKeyboardController.current
    val create = {
        // The keyboard goes away, so an error shown at the end of the form is in view.
        if (canCreate && !state.busy) { keyboard?.hide(); submitted = true; model.createRoom(roomName, deviceName, preset.ifEmpty { null }) }
    }

    Scaffold(
        Modifier.semantics { paneTitle = "Nuova sessione" },
        topBar = {
            TopAppBar(
                title = { Text("Nuova sessione") },
                navigationIcon = { IconButton(close, enabled = !requesting) { Icon(Icons.Rounded.Close, "Annulla") } },
                actions = {
                    if (requesting || created) CircularProgressIndicator(Modifier.padding(end = 16.dp).size(24.dp)
                        .semantics { contentDescription = "Creazione in corso" })
                    else Button(create, enabled = canCreate, colors = brandButtonColors(), modifier = Modifier.padding(end = 8.dp)) { Text("Crea") }
                },
            )
        },
    ) { padding ->
        FormColumn(padding) {
            LabeledField("Nome della sessione", roomName, { roomName = it }, ImeAction.Next, problem = roomProblem,
                capitalization = KeyboardCapitalization.Sentences)
            LabeledField("Questo dispositivo", deviceName, onDeviceName, ImeAction.Done, problem = deviceProblem,
                supporting = "Il dispositivo verrà preparato automaticamente.", onDone = create)

            SectionHeader("Galleria di partenza", Modifier.padding(top = 8.dp), inset = false)
            PresetMenu(capabilities?.presets.orEmpty().map { it.id to it.name }, preset, enabled = capabilities != null) { preset = it }
            val selected = capabilities?.presets?.firstOrNull { it.id == preset }
            Hint(if (selected == null) "Inizia senza volti. Potrai registrarli nella sessione."
                else selected.description ?: "${selected.count} volti già disponibili nella galleria.")
            selected?.creditsUrl(state.serverAddress.trim())?.let { url -> CreditsLink(url) }

            SectionHeader("Server", Modifier.padding(top = 8.dp), inset = false)
            Box(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceContainerLow, RoundedCornerShape(20.dp))) {
                ListRow(
                    headlineContent = { Text(hostOf(state.serverAddress)) },
                    leadingContent = {
                        when {
                            // Not asked yet (the check waits for typing to pause): about to connect, not failed.
                            state.loadingCapabilities || (capabilities == null && state.capabilitiesError == null) -> CircularProgressIndicator(Modifier.size(20.dp)
                                .semantics { contentDescription = "Collegamento in corso" }, strokeWidth = 2.dp)
                            capabilities != null -> Icon(Icons.Rounded.CheckCircle, "Collegato", tint = MaterialTheme.colorScheme.primary)
                            else -> Icon(Icons.Rounded.ErrorOutline, "Non collegato", tint = MaterialTheme.colorScheme.error)
                        }
                    },
                    trailingContent = {
                        IconButton({ serverExpanded = !serverExpanded },
                            Modifier.semantics { stateDescription = if (serverExpanded) "Aperte" else "Chiuse" }) {
                            Icon(if (serverExpanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore, "Opzioni del server")
                        }
                    },
                )
            }
            // An address that cannot work is explained by its field, once; retrying it would not help.
            val addressProblem = addressProblemOf(state.serverAddress)
            state.capabilitiesError?.takeIf { addressProblem == null || !serverExpanded }?.let {
                MessageCard(it)
                if (addressProblem == null) TextButton({ localNetwork(state.serverAddress) { model.loadCapabilities() } }) { Text("Riprova") }
            }
            // Opens downwards, like the row it belongs to (the generic default grows from a corner).
            AnimatedVisibility(serverExpanded, enter = expandVertically() + fadeIn(), exit = shrinkVertically() + fadeOut()) {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    LabeledField("Indirizzo HTTPS", state.serverAddress, model::setServerAddress, ImeAction.Next, KeyboardType.Uri,
                        problem = addressProblem)
                    CreationCodeField(state.creationCode) { codeTyped = true; model.setCreationCode(it) }
                    if (capabilities?.publicCreation == false && state.creationCode.isEmpty()) {
                        Hint("Questo server richiede un codice di creazione.")
                    }
                }
            }
            if (preparingElsewhere) Hint(PREPARING_ELSEWHERE)
            else if (state.busy && !state.formBusy) Hint(LOADING_ELSEWHERE)
            if (!state.busy && submitted) state.formError?.let { MessageCard(it, reveal = true) }
            VSpace(32.dp)
        }
    }
}

/** A secure field: hidden by default, no copy, kept out of the keyboard's suggestions. */
@Composable
private fun CreationCodeField(value: String, onValue: (String) -> Unit) {
    // Not saved either (rememberTextFieldState would put the secret in the saved state).
    val field = remember { TextFieldState(value) }
    val currentOnValue by rememberUpdatedState(onValue)
    val currentValue by rememberUpdatedState(value)
    // Typing goes to the model; a code the model changes (another server's saved one) comes back, and
    // is not reported as typed.
    LaunchedEffect(field) { snapshotFlow { field.text.toString() }.drop(1).collect { if (it != currentValue) currentOnValue(it) } }
    LaunchedEffect(value) { if (field.text.toString() != value) field.setTextAndPlaceCursorAtEnd(value) }
    OutlinedSecureTextField(field, Modifier.fillMaxWidth(), label = { Text("Codice di creazione, se richiesto") },
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Done))
}

@Composable
fun CreditsLink(url: String) {
    val uri = LocalUriHandler.current
    TextButton({ runCatching { uri.openUri(url) } }) { Text("Fonti e licenze dei ritratti") }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun PresetMenu(options: List<Pair<String, String>>, selected: String, enabled: Boolean, onSelect: (String) -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    val all = listOf("" to "Galleria vuota") + options
    ExposedDropdownMenuBox(expanded = expanded, onExpandedChange = { if (enabled) expanded = it }) {
        OutlinedTextField(
            all.firstOrNull { it.first == selected }?.second ?: "Galleria vuota", {},
            Modifier.menuAnchor(ExposedDropdownMenuAnchorType.PrimaryNotEditable, enabled).fillMaxWidth(),
            readOnly = true, enabled = enabled, label = { Text("Galleria") },
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded) },
        )
        androidx.compose.material3.DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false },
            modifier = Modifier.exposedDropdownSize()) {
            all.forEach { (id, name) ->
                DropdownMenuItem({ Text(name) }, { onSelect(id); expanded = false },
                    trailingIcon = if (id == selected) ({ Icon(Icons.Rounded.Check, "Selezionata") }) else null)
            }
        }
    }
}

// MARK: Join

private enum class JoinStep { SCAN, MANUAL, CONFIRM }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun JoinSessionScreen(
    state: VarcoState,
    model: VarcoModel,
    startsWithScanner: Boolean,
    deviceName: String,
    onDeviceName: (String) -> Unit,
    onClose: () -> Unit,
) {
    var step by rememberSaveable { mutableStateOf(if (startsWithScanner) JoinStep.SCAN else JoinStep.MANUAL) }
    var inviteText by rememberSaveable { mutableStateOf("") }
    // The raw invite survives rotation; the parsed one is derived from it.
    var acceptedInvite by rememberSaveable { mutableStateOf<String?>(null) }
    val invite = remember(acceptedInvite) { acceptedInvite?.let { runCatching { ParsedRoomInvite.parse(it) }.getOrNull() } }
    var problem by rememberSaveable { mutableStateOf<String?>(null) }
    var rejections by rememberSaveable { mutableIntStateOf(0) }
    var submitted by rememberSaveable { mutableStateOf(false) }
    // Joined: the form only fades out from here; its button must not send the request again.
    val admissionsAtOpen = remember { state.admissions } // The counter lives with the process, so this does too.
    val joined = state.admissions > admissionsAtOpen
    val localNetwork = rememberLocalNetworkAccess()
    // Sent once the answer comes; a request lost to a rotation meanwhile is sent by the next tap.
    val join = { found: ParsedRoomInvite -> localNetwork(found.address) { submitted = true; model.joinRoom(found, deviceName) } }
    var confirmFrom by rememberSaveable { mutableStateOf(if (startsWithScanner) JoinStep.SCAN else JoinStep.MANUAL) }
    LaunchedEffect(step, invite) { if (step == JoinStep.CONFIRM && invite == null) step = if (startsWithScanner) JoinStep.SCAN else JoinStep.MANUAL }
    val back = {
        when (step) {
            // Back to where the invite came from: the link field if it was typed or pasted there.
            JoinStep.CONFIRM -> step = confirmFrom
            // The link's problem stays with the link: the scanner would read it as a rejected QR.
            JoinStep.MANUAL -> if (startsWithScanner) { problem = null; step = JoinStep.SCAN } else onClose()
            JoinStep.SCAN -> onClose()
        }
    }
    // Back and the arrow do the same thing; while the request runs, both wait.
    val requesting = state.formBusy
    OverlayBackHandler { if (!requesting) back() }
    fun accept(text: String): Boolean = runCatching { ParsedRoomInvite.parse(text) }.fold(
        // A new invite starts clean: the error of a previous request is not about it.
        { acceptedInvite = text; problem = null; submitted = false; model.dismissFormError(); confirmFrom = step; step = JoinStep.CONFIRM; true },
        { problem = it.message; rejections++; false },
    )

    when (step) {
        // Back from the confirm step, the invite just read is usually still in frame: it is skipped until it leaves.
        JoinStep.SCAN -> QrStep(onCode = ::accept, ignored = acceptedInvite, problem = problem, rejections = rejections, onClearProblem = { problem = null },
            onClose = onClose, onManual = { problem = null; step = JoinStep.MANUAL })
        JoinStep.MANUAL -> Scaffold(
            Modifier.semantics { paneTitle = "Invito" },
            topBar = {
                TopAppBar(title = { Text("Invito") },
                    navigationIcon = { IconButton(back) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, "Indietro") } },
                    actions = {
                        Button({ accept(inviteText) }, enabled = inviteText.isNotBlank(), colors = brandButtonColors(),
                            modifier = Modifier.padding(end = 8.dp)) { Text("Avanti") }
                    })
            },
        ) { padding ->
            val context = LocalContext.current
            // The keyboard is there at once: typing or pasting the link is the whole step.
            val focus = remember { androidx.compose.ui.focus.FocusRequester() }
            LaunchedEffect(Unit) { focus.requestFocus() }
            FormColumn(padding) {
                OutlinedTextField(inviteText, { inviteText = it; problem = null },
                    Modifier.fillMaxWidth().focusRequester(focus),
                    label = { Text("Link") }, placeholder = { Text("Incolla il link di invito") }, minLines = 2, maxLines = 5,
                    isError = problem != null,
                    supportingText = { Text(problem ?: "L’host può condividere il link dal foglio di invito.") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false, imeAction = ImeAction.Go),
                    keyboardActions = KeyboardActions(onGo = { if (inviteText.isNotBlank()) accept(inviteText) }))
                TextButton({
                    val clipboard = context.getSystemService(android.content.ClipboardManager::class.java)
                    val text = clipboard?.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(context)?.toString()
                    // Pasting is the whole step: a valid link goes on at once.
                    if (!text.isNullOrBlank()) { inviteText = text.trim(); accept(inviteText) }
                    else problem = "Negli appunti non c’è un link. Copia il link di invito e riprova."
                }) {
                    Icon(Icons.Rounded.ContentPaste, null); Spacer(Modifier.size(8.dp)); Text("Incolla")
                }
            }
        }
        JoinStep.CONFIRM -> Scaffold(
            Modifier.semantics { paneTitle = "Richiedi accesso" },
            topBar = {
                TopAppBar(title = { Text("Richiedi accesso") },
                    navigationIcon = { IconButton(back, enabled = !requesting) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, "Indietro") } },
                    actions = {
                        if (requesting || joined) CircularProgressIndicator(Modifier.padding(end = 16.dp).size(24.dp)
                            .semantics { contentDescription = "Richiesta in corso" })
                        else Button({ invite?.let(join) },
                            enabled = invite != null && SessionRules.isValidLabel(deviceName) && !state.preparing && !state.busy,
                            colors = brandButtonColors(), modifier = Modifier.padding(end = 8.dp)) { Text("Richiedi") }
                    })
            },
        ) { padding ->
            FormColumn(padding) {
                ListRow(headlineContent = { Text("Server") }, supportingContent = { Text(invite?.let { hostOf(it.address) } ?: "") })
                Hint("Continua solo se riconosci questo server. L’host dovrà approvare il tuo accesso.")
                val deviceProblem = SessionRules.labelProblem(deviceName) ?: EMPTY_NAME.takeIf { deviceName.isBlank() }
                LabeledField("Questo dispositivo", deviceName, onDeviceName, ImeAction.Done, problem = deviceProblem,
                    supporting = "L’host vedrà questo nome nella richiesta di accesso.",
                    onDone = { if (invite != null && deviceProblem == null && !state.busy && !state.preparing) join(invite) })
                if (state.preparing) Hint(PREPARING_ELSEWHERE)
                else if (state.busy && !state.formBusy) Hint(LOADING_ELSEWHERE)
                if (!state.busy && submitted) state.formError?.let { MessageCard(it, reveal = true) }
            }
        }
    }
}

/** The back camera on an invite QR; a code that is not an invite says so, then scanning goes on. */
@Composable
private fun QrStep(onCode: (String) -> Boolean, ignored: String?, problem: String?, rejections: Int, onClearProblem: () -> Unit, onClose: () -> Unit,
                   onManual: () -> Unit) {
    DarkSystemBars()
    // The frame and the instruction need the height of portrait on a phone.
    PortraitOnPhones()
    val haptics = LocalHapticFeedback.current
    var cameraProblem by remember { mutableStateOf(false) }
    val context = LocalContext.current
    fun allowed() = ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
    // Allowed and not turned off by a device policy: only then is there a camera to frame with.
    var cameraAllowed by remember { mutableStateOf(allowed() && !cameraDisabled(context)) }
    LifecycleResumeEffect(Unit) { cameraAllowed = allowed() && !cameraDisabled(context); onPauseOrDispose { } }
    // Every rejected code, even with the same text as the previous one: felt, and shown for its own 5 s.
    // Saved, so a rotation does not play the same rejection again.
    var felt by rememberSaveable { mutableIntStateOf(rejections) }
    LaunchedEffect(problem, rejections) {
        if (problem != null) {
            if (rejections > felt) { felt = rejections; haptics.performHapticFeedback(HapticFeedbackType.Reject) }
            // The usual instruction comes back after a while.
            delay(5_000)
            onClearProblem()
        }
    }
    Box(Modifier.fillMaxSize().background(Color.Black).semantics { paneTitle = "Scansiona QR" }) {
        CameraPermissionGate("Varco usa la fotocamera posteriore per leggere il QR di invito mostrato dall’host. Puoi anche incollare il link.") {
            Box(Modifier.fillMaxSize()) {
                QrScanner(Modifier.fillMaxSize(), ignored = ignored, onCode = { code ->
                    onCode(code).also { if (it) haptics.performHapticFeedback(HapticFeedbackType.Confirm) }
                }, onError = { cameraProblem = true }, onRecovered = { cameraProblem = false })
                Box(Modifier.fillMaxSize(), Alignment.Center) {
                    Box(Modifier.size(260.dp).border(4.dp, Color.White, RoundedCornerShape(32.dp)))
                }
            }
        }
        Column(Modifier.fillMaxWidth().safeDrawingPadding().padding(16.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            // On a dimmed pill like the instruction: the camera often shows a white page or screen.
            Row(Modifier.background(Color.Black.copy(alpha = 0.55f), RoundedCornerShape(26.dp)).padding(end = 18.dp),
                verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClose) { Icon(Icons.Rounded.Close, "Annulla", tint = Color.White) }
                Text("Scansiona QR", color = Color.White, style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() })
            }
            VSpace(12.dp)
            // Only over a working camera: without permission, the gate's explanation says what to do.
            if (cameraAllowed) Text(when {
                cameraProblem -> "La fotocamera posteriore non è disponibile. Usa «Inserisci un invito» e incolla il link."
                problem != null -> "Questo QR non è un invito Varco. Inquadra il QR nel foglio di invito dell’host."
                else -> "Inquadra il QR mostrato dall’host"
            }, color = Color.White, textAlign = TextAlign.Center,
                modifier = Modifier.background(Color.Black.copy(alpha = 0.55f), RoundedCornerShape(26.dp))
                    .padding(horizontal = 18.dp, vertical = 10.dp).semantics { liveRegion = LiveRegionMode.Polite })
        }
        FilledTonalButton(onManual, Modifier.align(Alignment.BottomCenter).safeDrawingPadding()
            .padding(24.dp).widthIn(max = 440.dp).fillMaxWidth().heightIn(min = 56.dp)) {
            Icon(Icons.Rounded.Keyboard, null); Spacer(Modifier.size(8.dp)); Text("Inserisci un invito")
        }
    }
}

// MARK: Shared pieces

@Composable
fun SectionHeader(text: String, modifier: Modifier = Modifier, inset: Boolean = true) {
    Text(text, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary,
        modifier = modifier.padding(horizontal = if (inset) 16.dp else 4.dp, vertical = 8.dp).semantics { heading() })
}

/** An error at the place it concerns, announced when it appears. */
@Composable
fun MessageCard(text: String, reveal: Boolean = false) {
    // At the end of a form taller than the screen, an error is scrolled into view.
    val requester = remember { BringIntoViewRequester() }
    if (reveal) LaunchedEffect(text) { requester.bringIntoView() }
    Row(Modifier.bringIntoViewRequester(requester).fillMaxWidth().background(MaterialTheme.colorScheme.errorContainer, RoundedCornerShape(20.dp)).padding(16.dp)
        .semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite },
        horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Icon(Icons.Rounded.WarningAmber, null, tint = MaterialTheme.colorScheme.onErrorContainer)
        Text(text, color = MaterialTheme.colorScheme.onErrorContainer, style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
fun Hint(text: String, textAlign: TextAlign? = null) = Text(text, style = MaterialTheme.typography.bodySmall,
    color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = textAlign,
    // About 75 characters a line in a wide pane (Core app quality, line length).
    modifier = Modifier.widthIn(max = 520.dp).padding(horizontal = 4.dp))

/**
 * Android 17: a server on the local network needs ACCESS_LOCAL_NETWORK, asked in context when this
 * screen first uses such an address, and only once: either answer goes on, and a refusal then
 * reaches the person as the request's own error, which says where to allow it. The action waiting
 * for the answer is not kept across a rotation; the screen's next attempt goes ahead without asking.
 */
@Composable
internal fun rememberLocalNetworkAccess(): (address: String, then: () -> Unit) -> Unit {
    val context = LocalContext.current
    var asked by rememberSaveable { mutableStateOf(false) }
    var waiting by remember { mutableStateOf<(() -> Unit)?>(null) }
    val request = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        waiting?.invoke()
        waiting = null
    }
    return remember(context, request) {
        { address, then ->
            val host = runCatching { java.net.URI(address.trim()).host }.getOrNull()?.lowercase()
            // The device itself is not the local network.
            val loopback = host == "localhost" || host == "[::1]" || host == "::1" || host?.startsWith("127.") == true
            if (Build.VERSION.SDK_INT < 37 || asked || host == null || loopback || !Gateway.isPrivateHost(host) ||
                ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_LOCAL_NETWORK) == PackageManager.PERMISSION_GRANTED) then()
            else { asked = true; waiting = then; request.launch(Manifest.permission.ACCESS_LOCAL_NETWORK) }
        }
    }
}

/** A single-line field whose problem is its own supporting text, so TalkBack reads it with the field. */
@Composable
fun LabeledField(
    label: String,
    value: String,
    onValue: (String) -> Unit,
    ime: ImeAction,
    keyboard: KeyboardType = KeyboardType.Text,
    problem: String? = null,
    supporting: String? = null,
    capitalization: KeyboardCapitalization = KeyboardCapitalization.None,
    onDone: (() -> Unit)? = null,
) = OutlinedTextField(value, onValue, Modifier.fillMaxWidth(), label = { Text(label) }, singleLine = true,
    isError = problem != null,
    supportingText = (problem ?: supporting)?.let { text -> { Text(text) } },
    keyboardOptions = KeyboardOptions(keyboardType = keyboard, imeAction = ime, capitalization = capitalization,
        autoCorrectEnabled = keyboard == KeyboardType.Text),
    keyboardActions = KeyboardActions(onDone = onDone?.let { action -> { action() } }))

/** «Scade tra 2 ore», recomputed as time passes; Italian whatever the system language, like the app. */
private fun expiry(expiresAtMillis: Long, now: Long): String {
    val minutes = (expiresAtMillis - now) / 60_000
    return when {
        expiresAtMillis <= now -> "Scaduta"
        minutes < 1 -> "Scade tra meno di un minuto"
        minutes < 60 -> if (minutes == 1L) "Scade tra 1 minuto" else "Scade tra $minutes minuti"
        else -> (minutes / 60).let { if (it == 1L) "Scade tra 1 ora" else "Scade tra $it ore" }
    }
}

/** For example «Sessione del 21 ottobre». */
fun defaultRoomName(): String =
    "Sessione del " + java.text.SimpleDateFormat("d MMMM", java.util.Locale.ITALIAN).format(java.util.Date())
