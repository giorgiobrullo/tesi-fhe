package it.tesifhe.varco.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.interaction.DragInteraction
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.exclude
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.union
import androidx.compose.foundation.layout.systemBars
import androidx.compose.foundation.layout.displayCutout
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.Logout
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Computer
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.DoorFront
import androidx.compose.material.icons.rounded.Face
import androidx.compose.material.icons.rounded.HourglassTop
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.PersonAdd
import androidx.compose.material.icons.rounded.PersonRemove
import androidx.compose.material.icons.rounded.PhotoCamera
import androidx.compose.material.icons.rounded.PhotoLibrary
import androidx.compose.material.icons.rounded.QrCode
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Schedule
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material.icons.rounded.WifiOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LargeFlexibleTopAppBar
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.keepScreenOn
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import it.tesifhe.varco.camera.qrBitmap
import it.tesifhe.varco.session.RoomIdentity
import it.tesifhe.varco.session.RoomMember
import it.tesifhe.varco.session.RoomSnapshot
import it.tesifhe.varco.session.SessionRules
import it.tesifhe.varco.ui.theme.brandButtonColors
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The open session, or what stands for it: opening, unavailable, or failed to open. [onBack] is
 * the way to the sessions where they are not beside it (a phone).
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun SessionScreen(state: VarcoState, model: VarcoModel, onBack: (() -> Unit)?, onCrypto: () -> Unit,
                  /** Null while the list, with its gear, is beside the session. */
                  onSettings: (() -> Unit)?, covered: Boolean = false) {
    val room = state.room
    // A saved session on the local network, from before Android 17 asked: Retry asks now.
    val localNetwork = rememberLocalNetworkAccess()
    when {
        state.sessionUnavailable -> StandIn(onBack, "Sessione non disponibile") {
            CenteredState(Icons.Rounded.DoorFront, "Sessione non disponibile",
                "${state.unavailableReason.orEmpty()} Per continuare crea una sessione o chiedi un nuovo invito all’host.".trim(),
                "Torna alle sessioni", model::chooseAnotherSession)
        }
        state.openingSession != null || (room == null && state.busy) ->
            SessionLoading(state.openingSession?.name ?: state.activeSession?.name.orEmpty(), onBack, model::cancelOpening)
        room == null && state.message != null -> StandIn(onBack, state.activeSession?.name.orEmpty()) {
            CenteredState(Icons.Rounded.WifiOff, "Impossibile aprire la sessione", state.message,
                "Riprova", { localNetwork(state.activeSession?.address.orEmpty()) { model.retryOpening() } },
                secondary = "Torna alle sessioni", onSecondary = model::chooseAnotherSession)
        }
        room == null -> SessionLoading(state.activeSession?.name.orEmpty(), onBack, model::cancelOpening)
        else -> SessionContent(state, room, model, onBack, onCrypto, onSettings, covered)
    }
}

/** A screen in place of the session, with the way back to the sessions on a phone. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun StandIn(onBack: (() -> Unit)?, title: String, content: @Composable () -> Unit) {
    Scaffold(topBar = {
        TopAppBar(title = { Text(title, maxLines = 1, overflow = TextOverflow.Ellipsis) }, navigationIcon = {
            if (onBack != null) IconButton(onBack) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, "Sessioni") }
        })
    }) { padding -> Box(Modifier.padding(padding)) { content() } }
}

/**
 * Opening a session: its name and the shape of what is coming, with Cancel, since opening only
 * reads and an unreachable server would otherwise hold the person here.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun SessionLoading(name: String, onBack: (() -> Unit)?, onCancel: () -> Unit) {
    Scaffold(topBar = {
        TopAppBar(title = { Text(name, maxLines = 1, overflow = TextOverflow.Ellipsis) },
            navigationIcon = { if (onBack != null) IconButton(onBack) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, "Sessioni") } },
            actions = { TextButton(onCancel) { Text("Annulla") } })
    }) { padding ->
        Column(Modifier.padding(padding).fillMaxSize().padding(32.dp)
            .semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite },
            verticalArrangement = Arrangement.Center, horizontalAlignment = Alignment.CenterHorizontally) {
            LoadingIndicator()
            VSpace(16.dp)
            Text("Apertura della sessione…", style = MaterialTheme.typography.titleMedium, textAlign = TextAlign.Center)
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun SessionContent(state: VarcoState, room: RoomSnapshot, model: VarcoModel, onBack: (() -> Unit)?, onCrypto: () -> Unit, onSettings: (() -> Unit)?,
                           covered: Boolean) {
    var enrolling by rememberSaveable { mutableStateOf(false) }
    // Registering waits for a prepared device (restored after the process ended, or the key lost): the
    // dialog would lead nowhere.
    LaunchedEffect(state.needsPreparation) { if (state.needsPreparation) enrolling = false }
    // Dialog targets by id, so a rotation keeps the dialog open on the same item.
    var confirmingClose by rememberSaveable { mutableStateOf(false) }
    // A preparation that starts meanwhile (the host approved) makes leaving wait: the open question goes.
    LaunchedEffect(state.preparing) { if (state.preparing) confirmingClose = false }
    // Leaving the session pane (Back to the list on a phone) drops an invite still on its way: it would
    // otherwise open by itself, maybe expired, the next time the session is shown. Not on rotation.
    val activity = LocalContext.current as? android.app.Activity
    DisposableEffect(Unit) { onDispose { if (activity?.isChangingConfigurations != true) model.dismissInvitation() } }
    var removingMemberId by rememberSaveable { mutableStateOf<String?>(null) }
    var rejectingMemberId by rememberSaveable { mutableStateOf<String?>(null) }
    var removingIdentityId by rememberSaveable { mutableStateOf<String?>(null) }
    // The invite sheet's own «Rifiuta» confirmation: a late failure waits for it too.
    var sheetRejectingId by rememberSaveable { mutableStateOf<String?>(null) }
    var menu by rememberSaveable { mutableStateOf(false) }
    // An invite or a failure that arrives closes the overflow menu, rather than opening over it.
    LaunchedEffect(state.invitation != null, state.actionFailure != null) {
        if (state.invitation != null || state.actionFailure != null) menu = false
    }
    var search by rememberSaveable { mutableStateOf("") }
    val scroll = TopAppBarDefaults.exitUntilCollapsedScrollBehavior()
    val snackbar = remember { SnackbarHostState() }
    val haptics = LocalHapticFeedback.current
    val list = rememberLazyListState()
    val focus = LocalFocusManager.current
    // Dragging the list puts the gallery search away, as on iOS; a scroll to a face (reveal) does not.
    LaunchedEffect(list) {
        list.interactionSource.interactions.collect { if (it is DragInteraction.Start) focus.clearFocus() }
    }
    val scope = androidx.compose.runtime.rememberCoroutineScope()
    val uri = LocalUriHandler.current
    val context = LocalContext.current
    val approved = room.currentMember?.approved == true
    // Public portraits only, and only from an HTTPS server.
    val credits = state.activeSession?.address?.takeIf { room.presetId?.startsWith("public-") == true && it.startsWith("https://") }
        ?.let { it.trimEnd('/') + "/public-gallery-credits.html" }

    // Short confirmations at the bottom, announced; a success is felt too. Acknowledging changes the
    // effect's key, so the snackbar and the scroll run in the screen's scope, which that does not cancel.
    // Held while the invite sheet is open: a snackbar under its window would play unseen (the sheet
    // shows the notice itself meanwhile).
    // Also held while Settings, a form or the camera covers the session: a snackbar there plays unseen.
    val noticeHeld = state.invitation != null || covered || state.phase.isCapture || enrolling || confirmingClose ||
        removingMemberId != null || rejectingMemberId != null || removingIdentityId != null || state.actionFailure != null
    LaunchedEffect(state.notice, noticeHeld) {
        if (noticeHeld) return@LaunchedEffect
        val notice = state.notice ?: return@LaunchedEffect
        model.acknowledgeNotice(notice)
        if (notice.success) haptics.performHapticFeedback(HapticFeedbackType.Confirm)
        scope.launch { snackbar.showSnackbar(notice.text, withDismissAction = true) }
    }
    // Held like the notices: under the invite sheet (or an overlay) it would play unseen.
    LaunchedEffect(state.enrolledName, noticeHeld) {
        if (noticeHeld) return@LaunchedEffect
        val name = state.enrolledName ?: return@LaunchedEffect
        val index = galleryIndex(state, room, name)
        model.acknowledgeEnrollment()
        haptics.performHapticFeedback(HapticFeedbackType.Confirm)
        // The new face is seen landing in the gallery.
        search = ""
        val key = room.gallery.firstOrNull { it.name == name }?.let { "g" + it.identityId }
        scope.launch {
            delay(600)
            if (index != null) list.animateScrollToItem(index)
            // The estimate brings it near; the row, once laid out, gives its exact place. An estimate a few
            // rows too far (fewer status rows than counted) leaves it just above: step back once.
            fun laidOut() = list.layoutInfo.visibleItemsInfo.firstOrNull { it.key == key }
            if (laidOut() == null && index != null) list.scrollToItem((index - 4).coerceAtLeast(0))
            laidOut()?.let { list.animateScrollToItem(it.index) }
        }
        scope.launch { snackbar.showSnackbar("Volto registrato: $name", withDismissAction = true) }
    }

    val menuAvailable = !state.busy
    // Which faces have a thumbnail on this device, checked on disk once per gallery version.
    val localPortraits by produceState(emptySet<String>(), room.roomId, room.galleryVersion) {
        value = withContext(Dispatchers.IO) {
            room.gallery.map { it.identityId }.filter { model.portraitStore.has(it, room.roomId) }.toSet()
        }
    }
    // A phone in landscape: a small bar, so the list keeps most of the height.
    val compactHeight = compactHeight()
    val navigation: @Composable () -> Unit = { if (onBack != null) IconButton(onBack) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, "Sessioni") } }
    val actions: @Composable RowScope.() -> Unit = {
                if (state.isHost) {
                    Tooltip("Invita con QR") {
                        if (state.inviteAwaited && state.invitation == null) Box(Modifier.size(48.dp), Alignment.Center) {
                            CircularProgressIndicator(Modifier.size(22.dp).semantics { contentDescription = "Creazione dell’invito" },
                                strokeWidth = 2.dp)
                        // A request whose sheet was closed still runs: no second one meanwhile, but no spinner either.
                        } else IconButton({ model.createInvite() }, enabled = !state.busy && !room.isFull && !state.creatingInvite) {
                            Icon(Icons.Rounded.QrCode, "Invita con QR")
                        }
                    }
                    Tooltip("Registra un volto") {
                        IconButton({ enrolling = true },
                            enabled = !state.busy && !state.needsPreparation && !room.isGalleryFull) {
                            Icon(Icons.Rounded.PersonAdd, "Registra un volto")
                        }
                    }
                }
                Box {
                    Tooltip("Altre opzioni") {
                        IconButton({ menu = true }, enabled = menuAvailable) { Icon(Icons.Rounded.MoreVert, "Altre opzioni") }
                    }
                    DropdownMenu(menu, { menu = false }) {
                        // Pull to refresh is a gesture; this is the same refresh for TalkBack, a keyboard or a mouse.
                        DropdownMenuItem({ Text("Aggiorna") }, { menu = false; model.pullToRefresh() },
                            leadingIcon = { Icon(Icons.Rounded.Refresh, null) }, enabled = !state.refreshing)
                        // Not while an invite is awaited: on a phone the session pane leaves, and the invite with it.
                        DropdownMenuItem({ Text("Crittografia") }, { menu = false; onCrypto() },
                            leadingIcon = { Icon(Icons.Rounded.Security, null) }, enabled = approved && !state.inviteAwaited)
                        DropdownMenuItem({ Text("Dettagli tecnici") }, { model.setTechnicalDetails(!state.technicalDetails) },
                            Modifier.semantics {
                                role = Role.Checkbox
                                stateDescription = if (state.technicalDetails) "Attivi" else "Disattivati"
                            },
                            leadingIcon = { Icon(Icons.Rounded.Memory, null) },
                            trailingIcon = { Checkbox(state.technicalDetails, onCheckedChange = null) })
                        state.activeSession?.demoUrl?.let { url ->
                            // Shared, so the demo can be followed from a computer.
                            DropdownMenuItem({ Text("Condividi demo web") }, {
                                menu = false
                                val send = android.content.Intent(android.content.Intent.ACTION_SEND).setType("text/plain")
                                    .putExtra(android.content.Intent.EXTRA_TEXT, url)
                                runCatching { context.startActivity(android.content.Intent.createChooser(send, "Condividi demo web")) }
                            }, leadingIcon = { Icon(Icons.Rounded.Computer, null) })
                        }
                        credits?.let { url ->
                            DropdownMenuItem({ Text("Fonti e licenze dei ritratti") }, { menu = false; runCatching { uri.openUri(url) } },
                                leadingIcon = { Icon(Icons.Rounded.PhotoLibrary, null) })
                        }
                        // Where the list with its gear is not beside the session (a phone, or Cryptography in its place).
                        if (onSettings != null) DropdownMenuItem({ Text("Impostazioni") }, { menu = false; onSettings() },
                            leadingIcon = { Icon(Icons.Rounded.Settings, null) })
                        HorizontalDivider()
                        DropdownMenuItem({ Text(if (state.isHost) "Chiudi sessione…" else "Esci dalla sessione…",
                            color = if (state.preparing) MaterialTheme.colorScheme.onSurface.copy(alpha = 0.38f) else MaterialTheme.colorScheme.error) },
                            { menu = false; confirmingClose = true }, enabled = !state.preparing,
                            leadingIcon = { Icon(Icons.AutoMirrored.Rounded.Logout, null,
                                tint = if (state.preparing) MaterialTheme.colorScheme.onSurface.copy(alpha = 0.38f) else MaterialTheme.colorScheme.error) })
                    }
                }
    }
    Scaffold(
        Modifier.semantics { paneTitle = room.name },
        topBar = {
            if (compactHeight) TopAppBar(
                title = {
                    Column {
                        Text(room.name, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        // The bar is 64 dp: with large text, the name alone.
                        if (LocalDensity.current.fontScale <= 1.3f) Text(summary(room.withoutHidden(state)), style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                },
                navigationIcon = navigation,
                actions = actions,
            ) else LargeFlexibleTopAppBar(
                // The same slot draws the collapsed row too, 64 dp tall: one line each.
                title = { Text(room.name, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                subtitle = { Text(summary(room.withoutHidden(state)), maxLines = 1, overflow = TextOverflow.Ellipsis) },
                scrollBehavior = scroll,
                navigationIcon = navigation,
                actions = actions,
            )
        },
        // Above the keyboard too (while searching the gallery); the bottom action steps aside meanwhile,
        // so the snackbar is not lifted by both.
        snackbarHost = { SnackbarHost(snackbar, Modifier.windowInsetsPadding(WindowInsets.ime.exclude(WindowInsets.navigationBars))) },
        bottomBar = { if (approved && WindowInsets.ime.getBottom(LocalDensity.current) == 0) PrimaryAction(state, room.withoutHidden(state), model) { enrolling = true } },
    ) { padding ->
        // The keyboard (gallery search) lifts the list instead of covering it.
        PullToRefreshBox(state.refreshing, model::pullToRefresh, Modifier.padding(padding).consumeWindowInsets(padding).imePadding().fillMaxSize()
            // Only while the work runs in the app, which a locked screen would freeze; the foreground
            // service keeps it going with the screen off (Android: keep the screen on as briefly as possible).
            .then(if (state.preparing && state.preparation?.inBackground != true) Modifier.keepScreenOn() else Modifier)) {
            // The bar's scroll goes on the list, inside pull-to-refresh: dragging back to the top first
            // brings the large title back, then refreshes.
            LazyColumn(Modifier.fillMaxSize().then(if (compactHeight) Modifier else Modifier.nestedScroll(scroll.nestedScrollConnection)),
                state = list) {
                status(state, room, model)
                val pending = room.pending.filter { it.memberId !in state.hiddenMembers }
                if (state.isHost && pending.isNotEmpty()) {
                    item { SectionHeader("Richieste di accesso") }
                    items(pending, key = { "p" + it.memberId }) { member ->
                        RequestRow(member, approving = member.memberId in state.approving,
                            onApprove = { model.approve(member) }, onReject = { rejectingMemberId = member.memberId })
                    }
                    item { Box(Modifier.padding(horizontal = 16.dp)) { Hint("Approva solo i dispositivi che riconosci, confrontando il codice. Rifiuta le richieste che non aspettavi.") } }
                }
                item { SectionHeader("Dispositivi") }
                items(room.members.filter { it.approved && it.memberId !in state.hiddenMembers }, key = { "m" + it.memberId }) { member ->
                    val current = member.memberId == state.activeSession?.memberId
                    ListRow(
                        headlineContent = { Text(member.deviceName) },
                        supportingContent = { Text(if (current) "Questo dispositivo" else if (member.role == "host") "Host" else "Partecipante") },
                        leadingContent = { Icon(deviceIcon(member.deviceName), null) },
                        trailingContent = {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(if (member.ready) Icons.Rounded.CheckCircle else Icons.Rounded.Schedule,
                                    if (member.ready) "Pronto" else "In preparazione",
                                    tint = if (member.ready) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant)
                                if (state.isHost && member.role != "host") {
                                    Tooltip("Rimuovi dispositivo") {
                                        IconButton({ removingMemberId = member.memberId }) {
                                            Icon(Icons.Rounded.PersonRemove, "Rimuovi ${member.deviceName}", tint = MaterialTheme.colorScheme.error)
                                        }
                                    }
                                }
                            }
                        },
                    )
                }
                if (state.isHost && room.withoutHidden(state).isFull) item {
                    Box(Modifier.padding(horizontal = 16.dp)) {
                        // The limit counts pending requests too: rejecting one also frees a place.
                        Hint(if (pending.isEmpty()) "Sessione completa: ${room.memberLimit} dispositivi. Rimuovi un dispositivo per invitarne un altro."
                            else "Sessione completa: ${room.memberLimit} dispositivi, richieste in attesa incluse. Rifiuta una richiesta o rimuovi un dispositivo per invitarne un altro.")
                    }
                }
                gallery(state, room, model, search, { search = it }, credits, localPortraits, onRemove = { removingIdentityId = it.identityId })
                item { Spacer(Modifier.height(24.dp)) }
            }
        }
    }

    if (enrolling) EnrollmentDialog(room.withoutHidden(state).gallery.map { it.name }.toSet(), { enrolling = false }) { name ->
        enrolling = false
        model.startEnrollment(name)
    }
    // Never over the camera, Settings or a form (beside the list on a wide window): an invite or a
    // late failure that arrives meanwhile waits for them to close.
    // A confirmation whose device or face has gone (it left, the request was withdrawn) is closed.
    LaunchedEffect(room) {
        if (removingMemberId != null && room.members.none { it.memberId == removingMemberId }) removingMemberId = null
        if (rejectingMemberId != null && room.pending.none { it.memberId == rejectingMemberId }) rejectingMemberId = null
        if (removingIdentityId != null && room.gallery.none { it.identityId == removingIdentityId }) removingIdentityId = null
        if (sheetRejectingId != null && room.pending.none { it.memberId == sheetRejectingId }) sheetRejectingId = null
    }
    // The sheet closed with its «Rifiuta» confirmation still pending: nothing waits for it any more.
    LaunchedEffect(state.invitation == null) {
        if (state.invitation == null) sheetRejectingId = null
    }
    val overlaid = state.phase.isCapture || covered || enrolling || confirmingClose ||
        removingMemberId != null || rejectingMemberId != null || removingIdentityId != null
    // A failure dialog already on screen is answered first: the sheet would open over it. One that
    // arrives while the sheet is open is the sheet's own concern.
    var sheetOpen by rememberSaveable { mutableStateOf(false) }
    val showSheet = !overlaid && state.invitation != null && (sheetOpen || state.actionFailure == null)
    LaunchedEffect(showSheet) { sheetOpen = showSheet }
    if (showSheet) state.invitation?.let {
        InvitationSheet(state, it, model, sheetRejectingId) { id -> sheetRejectingId = id }
    }
    if (confirmingClose) AlertDialog(
        onDismissRequest = { confirmingClose = false },
        icon = { Icon(Icons.AutoMirrored.Rounded.Logout, null) },
        title = { Text(if (state.isHost) "Chiudere la sessione per tutti?" else "Uscire dalla sessione?") },
        text = { Text(if (state.isHost) "Tutti i dispositivi escono e la galleria viene eliminata dal server. Non si può annullare."
            else "Per rientrare servirà un nuovo invito dall’host.") },
        confirmButton = { TextButton({ confirmingClose = false; model.leave(state.isHost) }) {
            Text(if (state.isHost) "Chiudi sessione" else "Esci", color = MaterialTheme.colorScheme.error) } },
        dismissButton = { TextButton({ confirmingClose = false }) { Text("Annulla") } },
    )
    room.gallery.firstOrNull { it.identityId == removingIdentityId }?.let { identity ->
        AlertDialog(
            onDismissRequest = { removingIdentityId = null },
            title = { Text("Rimuovere il volto dalla galleria?") },
            text = { Text("I dati del volto di «${identity.name}» vengono eliminati dal server per tutti i dispositivi della sessione.") },
            confirmButton = { TextButton({ removingIdentityId = null; model.removeIdentity(identity) }) {
                Text("Rimuovi", color = MaterialTheme.colorScheme.error) } },
            dismissButton = { TextButton({ removingIdentityId = null }) { Text("Annulla") } },
        )
    }
    room.members.firstOrNull { it.memberId == removingMemberId }?.let { member ->
        AlertDialog(
            onDismissRequest = { removingMemberId = null },
            title = { Text("Rimuovere «${member.deviceName}» dalla sessione?") },
            text = { Text("Il dispositivo non potrà più usare la sessione. Per rientrare servirà un nuovo invito.") },
            confirmButton = { TextButton({ removingMemberId = null; model.revoke(member) }) {
                Text("Rimuovi", color = MaterialTheme.colorScheme.error) } },
            dismissButton = { TextButton({ removingMemberId = null }) { Text("Annulla") } },
        )
    }
    room.pending.firstOrNull { it.memberId == rejectingMemberId }?.let { member ->
        AlertDialog(
            onDismissRequest = { rejectingMemberId = null },
            title = { Text("Rifiutare la richiesta di «${member.deviceName}»?") },
            text = { Text("Il dispositivo non entra nella sessione. Per riprovare servirà un nuovo invito.") },
            confirmButton = { TextButton({ rejectingMemberId = null; model.reject(member) }) {
                Text("Rifiuta", color = MaterialTheme.colorScheme.error) } },
            dismissButton = { TextButton({ rejectingMemberId = null }) { Text("Annulla") } },
        )
    }
    if (!overlaid && sheetRejectingId == null) state.actionFailure?.let { failure ->
        AlertDialog(
            onDismissRequest = model::dismissActionFailure,
            title = { Text(failure.title) },
            text = { Text(failure.message) },
            confirmButton = { TextButton(model::dismissActionFailure) { Text("OK") } },
        )
    }
}

/** The list index of a face in the gallery, for scrolling to it; rows above it are counted. */
private fun galleryIndex(state: VarcoState, room: RoomSnapshot, name: String): Int? {
    val position = room.gallery.filter { it.identityId !in state.hiddenIdentities }.indexOfFirst { it.name == name }
    if (position < 0) return null
    // Status rows, requests and devices come first; an estimate is enough to bring it on screen.
    val pending = if (state.isHost) room.pending.size.let { if (it > 0) it + 2 else 0 } else 0
    val devices = room.members.count { it.approved } + 1
    return 1 + pending + devices + 2 + position
}


/** An access request: the code to compare, and Reject and Approve with its own spinner. */
@Composable
private fun RequestRow(member: RoomMember, approving: Boolean, onApprove: () -> Unit, onReject: () -> Unit) {
    val code = member.memberId.takeLast(6).uppercase()
    // With large text the buttons go under the code, which the host must be able to read whole.
    val stacked = LocalDensity.current.fontScale > 1.3f
    val actions = @Composable {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            // Error tinted through the button's colours, so it dims like any disabled button.
            TextButton(onReject, Modifier.semantics { contentDescription = "Rifiuta ${member.deviceName}" }, enabled = !approving,
                colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)) { Text("Rifiuta") }
            Button(onApprove, Modifier.semantics { if (!approving) contentDescription = "Approva ${member.deviceName}" },
                enabled = !approving, colors = brandButtonColors()) {
                if (approving) CircularProgressIndicator(Modifier.size(18.dp).semantics { contentDescription = "Approvazione in corso" },
                    strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimaryContainer)
                else Text("Approva")
            }
        }
    }
    ListRow(
        headlineContent = { Text(member.deviceName) },
        supportingContent = {
            Column {
                // Spelled out character by character by TalkBack.
                Text("Codice $code", fontFamily = FontFamily.Monospace,
                    modifier = Modifier.semantics { contentDescription = "Codice " + code.toCharArray().joinToString(" ") })
                if (stacked) { VSpace(8.dp); actions() }
            }
        },
        leadingContent = { Icon(deviceIcon(member.deviceName), null, tint = MaterialTheme.colorScheme.primary) },
        trailingContent = if (stacked) null else ({ actions() }),
    )
}

private fun androidx.compose.foundation.lazy.LazyListScope.gallery(
    state: VarcoState,
    room: RoomSnapshot,
    model: VarcoModel,
    search: String,
    onSearch: (String) -> Unit,
    credits: String?,
    /** Faces enrolled from this device (a local thumbnail exists), read off the main thread. */
    localPortraits: Set<String>,
    onRemove: (RoomIdentity) -> Unit,
) {
    val visible = room.gallery.filter { it.identityId !in state.hiddenIdentities }
    val query = search.trim()
    val shown = if (query.isEmpty()) visible else visible.filter { VarcoModel.matches(it.name, query) }
    item { SectionHeader("Galleria", Modifier.padding(top = 8.dp)) }
    // From the first face, directly above the names it filters (as on iOS); kept while a query is
    // typed: removing faces must not leave a filter with no field to clear it.
    if (visible.isNotEmpty() || search.isNotEmpty()) item {
        Column(Modifier.padding(horizontal = 16.dp)) {
            OutlinedTextField(search, onSearch, Modifier.fillMaxWidth(),
                label = { Text("Cerca un volto") }, leadingIcon = { Icon(Icons.Rounded.Search, null) },
                trailingIcon = if (search.isEmpty()) null else ({
                    IconButton({ onSearch("") }) { Icon(Icons.Rounded.Close, "Cancella ricerca") }
                }),
                singleLine = true, shape = RoundedCornerShape(28.dp),
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search), keyboardActions = KeyboardActions(onSearch = { defaultKeyboardAction(ImeAction.Done) }))
            if (query.isNotEmpty()) Text(if (shown.size == 1) "1 volto" else "${shown.size} volti",
                Modifier.padding(start = 16.dp, top = 4.dp).semantics { liveRegion = LiveRegionMode.Polite },
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
    if (visible.isEmpty()) item {
        ListRow(headlineContent = { Text("Nessun volto registrato", fontWeight = FontWeight.SemiBold) },
            supportingContent = if (state.isHost) null else ({ Text("I volti registrati dall’host compariranno qui.") }))
    } else if (shown.isEmpty()) item {
        ListRow(headlineContent = { Text("Nessun volto corrisponde alla ricerca.") })
    }
    items(shown, key = { "g" + it.identityId }) { identity ->
        ListRow(
            headlineContent = { Text(identity.name) },
            leadingContent = {
                // A new version may carry a new thumbnail for the same identity.
                androidx.compose.runtime.key(room.galleryVersion) {
                    IdentityAvatar(identity, room.presetId, room.roomId, 44.dp, model.portraitStore)
                }
            },
            trailingContent = if (!state.isHost) null else ({
                IdentityMenu(identity,
                    canRegisterAgain = identity.identityId in localPortraits,
                    available = !state.needsPreparation && !state.busy && state.invitation == null && state.actionFailure == null,
                    onRegisterAgain = { model.startEnrollment(identity.name, identity.identityId) },
                    onRemove = { onRemove(identity) })
            }),
        )
    }
    item {
        Column(Modifier.padding(horizontal = 16.dp)) {
            if (state.isHost && room.withoutHidden(state).isGalleryFull) Hint("Galleria completa: ${room.galleryLimit} volti.")
            credits?.let { CreditsLink(it) }
        }
    }
}

/**
 * Re-registering keeps the identity and its name, replacing the face data on the server. It is
 * offered for faces enrolled from this device, not for portraits of a preset; with removal only,
 * a direct button.
 */
@Composable
private fun IdentityMenu(identity: RoomIdentity, canRegisterAgain: Boolean, available: Boolean,
                         onRegisterAgain: () -> Unit, onRemove: () -> Unit) {
    if (!canRegisterAgain) {
        Tooltip("Rimuovi dalla galleria") {
            IconButton(onRemove) { Icon(Icons.Rounded.Delete, "Rimuovi ${identity.name}", tint = MaterialTheme.colorScheme.error) }
        }
        return
    }
    var expanded by remember { mutableStateOf(false) }
    // Closed when it can no longer be used (a sheet or dialog is about to open over it).
    LaunchedEffect(available) { if (!available) expanded = false }
    Box {
        Tooltip("Altre azioni") { IconButton({ expanded = true }) { Icon(Icons.Rounded.MoreVert, "Azioni per ${identity.name}") } }
        DropdownMenu(expanded, { expanded = false }) {
            DropdownMenuItem(
                text = { Text("Registra di nuovo") },
                leadingIcon = { Icon(Icons.Rounded.PhotoCamera, null) },
                enabled = available,
                onClick = { expanded = false; onRegisterAgain() },
            )
            DropdownMenuItem(
                text = { Text("Rimuovi dalla galleria", color = MaterialTheme.colorScheme.error) },
                leadingIcon = { Icon(Icons.Rounded.Delete, null, tint = MaterialTheme.colorScheme.error) },
                onClick = { expanded = false; onRemove() },
            )
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
private fun androidx.compose.foundation.lazy.LazyListScope.status(state: VarcoState, room: RoomSnapshot, model: VarcoModel) {
    state.visibleMessage?.takeIf { !state.busy }?.let { item { Box(Modifier.padding(16.dp)) { MessageCard(it) } } }
    val preparation = state.preparation
    when {
        room.currentMember?.approved != true -> item {
            Card {
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.HourglassTop, null, tint = MaterialTheme.colorScheme.primary)
                    Text("In attesa dell’host", style = MaterialTheme.typography.titleMedium)
                }
                Text("L’host deve approvare questo dispositivo prima di continuare.", color = MaterialTheme.colorScheme.onSurfaceVariant)
                state.activeSession?.memberId?.let {
                    val code = it.takeLast(6).uppercase()
                    Row(Modifier.semantics(mergeDescendants = true) { contentDescription = "Codice richiesta " + code.toCharArray().joinToString(" ") }) {
                        Text("Codice richiesta  ", color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Text(code, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)
                    }
                }
                Hint("Comunica il codice all’host: lo vedrà accanto alla tua richiesta.")
            }
        }
        preparation != null -> item { PreparationCard(state, preparation, model) }
        !state.needsPreparation && !room.ready && room.gallery.isNotEmpty() -> item {
            ListRow(headlineContent = { Text("Sincronizzazione della galleria") }, leadingContent = { Icon(Icons.Rounded.Sync, null) })
        }
    }
}

@Composable
private fun Card(content: @Composable () -> Unit) {
    Column(Modifier.padding(16.dp).fillMaxWidth().background(MaterialTheme.colorScheme.surfaceContainer, RoundedCornerShape(24.dp)).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)) { content() }
}

/**
 * The preparation beside the session: the step, a bar that fills by completed steps and by the
 * bytes of the upload, and «Interrompi preparazione», since minutes of work can be halted. The
 * action closes the card, at its end (Material: card actions), after the text that explains it.
 */
@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun PreparationCard(state: VarcoState, preparation: Preparation, model: VarcoModel) {
    val context = LocalContext.current
    // Not asked for, as on iOS: the preparation runs without it. Turned on in Settings, the
    // service's notification shows the progress; otherwise Android lists it among the active apps.
    fun notificationsAllowed(): Boolean {
        val manager = androidx.core.app.NotificationManagerCompat.from(context)
        // The app's notifications, and this channel on its own, can each be turned off.
        val channel = manager.getNotificationChannelCompat(it.tesifhe.varco.PreparationService.CHANNEL)
        return manager.areNotificationsEnabled() && channel?.importance != androidx.core.app.NotificationManagerCompat.IMPORTANCE_NONE
    }
    // Two calls to the system: asked once, and again on return from Settings, not on every recomposition.
    var notificationsOn by remember { mutableStateOf(notificationsAllowed()) }
    androidx.lifecycle.compose.LifecycleResumeEffect(Unit) {
        notificationsOn = notificationsAllowed()
        onPauseOrDispose { }
    }
    var now by remember { mutableLongStateOf(android.os.SystemClock.elapsedRealtime()) }
    LaunchedEffect(Unit) { while (true) { delay(1_000); now = android.os.SystemClock.elapsedRealtime() } }
    val keyMillis = remember { model.expectedKeyGenerationMillis }
    val upload by model.upload.collectAsStateWithLifecycle()
    val caption = preparation.caption(now, upload)
    Card {
        Row(Modifier.semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite },
            horizontalArrangement = Arrangement.spacedBy(14.dp), verticalAlignment = Alignment.CenterVertically) {
            // The bar below shows the progress; a spinner only while stopping, when the bar is gone.
            if (preparation.stopping) CircularProgressIndicator(Modifier.size(22.dp), strokeWidth = 2.5.dp)
            Text(if (preparation.stopping) "Interruzione della preparazione…" else preparation.stage.title,
                style = MaterialTheme.typography.titleMedium)
        }
        if (!preparation.stopping) {
            Column(Modifier.clearAndSetSemantics {
                contentDescription = "Preparazione del dispositivo"
                // The step, not the running seconds: TalkBack would repeat it every second.
                stateDescription = "Passo ${preparation.step} di ${Preparation.STEPS}: ${preparation.stage.title}"
            }, verticalArrangement = Arrangement.spacedBy(6.dp)) {
                LinearProgressIndicator(progress = { preparation.fraction(now, keyMillis, upload) }, Modifier.fillMaxWidth())
                Text(caption, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            if (state.technicalDetails) Text(preparation.stage.detail, color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodyMedium)
        }
        Hint(if (preparation.stopping) {
            if (preparation.stage == SetupStage.KEYS) "La generazione delle chiavi non si può interrompere a metà: si ferma appena termina, entro un paio di minuti."
            else "Interruzione in corso."
        } else if (preparation.inBackground)
            if (notificationsOn) "Puoi uscire da Varco: la preparazione continua e il suo avanzamento resta visibile nelle notifiche. Per cambiare o chiudere la sessione, attendi il termine o interrompila."
            else "Puoi uscire da Varco: la preparazione continua. Per cambiare o chiudere la sessione, attendi il termine o interrompila."
            else "Mantieni Varco aperto fino al termine. Per cambiare o chiudere la sessione, attendi il termine o interrompila.")
        if (!preparation.stopping) Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
            TextButton({ model.stopPreparation() }, Modifier.heightIn(min = 48.dp)) { Text("Interrompi preparazione") }
        }
    }
}

/** One primary action per state, at the bottom within thumb reach. */
@Composable
private fun PrimaryAction(state: VarcoState, room: RoomSnapshot, model: VarcoModel, onEnroll: () -> Unit) {
    // Bottom and sides: a landscape cutout or navigation bar beside the pane, like the content above.
    Box(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surface)
        .windowInsetsPadding(WindowInsets.systemBars.union(WindowInsets.displayCutout).only(WindowInsetsSides.Horizontal + WindowInsetsSides.Bottom))
        .padding(horizontal = 24.dp, vertical = 12.dp), Alignment.Center) {
        val modifier = Modifier.widthIn(max = 520.dp).fillMaxWidth().heightIn(min = 56.dp)
        when {
            state.needsPreparation -> Button(model::retryPreparation, modifier, enabled = !state.busy && !state.preparing,
                colors = brandButtonColors()) {
                Icon(Icons.Rounded.Refresh, null); Spacer(Modifier.size(8.dp)); Text("Completa preparazione")
            }
            state.isHost && room.gallery.isEmpty() -> Button(onEnroll, modifier, enabled = !state.busy, colors = brandButtonColors()) {
                Icon(Icons.Rounded.PersonAdd, null); Spacer(Modifier.size(8.dp)); Text("Registra un volto")
            }
            else -> Button(model::startRecognition, modifier, enabled = room.ready && !state.busy, colors = brandButtonColors()) {
                Icon(Icons.Rounded.Face, null); Spacer(Modifier.size(8.dp)); Text("Prova riconoscimento")
            }
        }
    }
}

/**
 * The room as the list shows it: faces and devices whose removal is on its way are already gone, so the
 * counts and the «completa» hints agree with the rows.
 */
internal fun RoomSnapshot.withoutHidden(state: VarcoState) = copy(
    gallery = gallery.filter { it.identityId !in state.hiddenIdentities },
    members = members.filter { it.memberId !in state.hiddenMembers },
    pending = pending.filter { it.memberId !in state.hiddenMembers },
)

/** What the session holds; progress and problems are shown in the list itself. */
private fun summary(room: RoomSnapshot): String {
    if (room.currentMember?.approved != true) return "In attesa di approvazione"
    val faces = when (room.gallery.size) { 0 -> "Nessun volto"; 1 -> "1 volto"; else -> "${room.gallery.size} volti" }
    val devices = room.members.count { it.approved }
    return "$faces · ${if (devices == 1) "1 dispositivo" else "$devices dispositivi"}"
}

/** A single field, so a dialog: it stays above the keyboard, unlike a bottom sheet. */
@Composable
private fun EnrollmentDialog(existing: Set<String>, onDismiss: () -> Unit, onConfirm: (String) -> Unit) {
    var name by rememberSaveable { mutableStateOf("") }
    val focus = remember { FocusRequester() }
    val trimmed = name.trim()
    val problem = if (trimmed in existing) "«$trimmed» è già nella galleria. Scegli un altro nome." else SessionRules.labelProblem(name)
    val valid = trimmed.isNotEmpty() && problem == null
    AlertDialog(
        onDismissRequest = onDismiss,
        icon = { Icon(Icons.Rounded.PersonAdd, null) },
        title = { Text("Nuovo volto") },
        text = {
            // Inside the dialog's window, which exists only once its content is composed.
            LaunchedEffect(Unit) { focus.requestFocus() }
            // Scrolls: in landscape with the keyboard open the dialog has little height.
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedTextField(name, { name = it }, Modifier.fillMaxWidth().focusRequester(focus), label = { Text("Nome") },
                    singleLine = true, isError = problem != null && name.isNotEmpty(),
                    supportingText = { Text(if (name.isNotEmpty() && problem != null) problem else "Il nome che comparirà nell’esito.") },
                    keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Words, imeAction = ImeAction.Done),
                    keyboardActions = KeyboardActions(onDone = { if (valid) onConfirm(trimmed) }))
                Hint("Il server conserva in chiaro una rappresentazione numerica del volto (template) nella galleria della sessione. Le foto non vengono inviate; una miniatura resta solo su questo dispositivo.")
            }
        },
        confirmButton = {
            Button({ onConfirm(trimmed) }, enabled = valid, colors = brandButtonColors()) { Text("Continua con la fotocamera") }
        },
        dismissButton = { TextButton(onDismiss) { Text("Annulla") } },
    )
}

/**
 * The invite exists so a device can join and then be approved, so its requests appear right here
 * and are handled without closing the sheet. It scrolls, so nothing is cut off in landscape.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun InvitationSheet(state: VarcoState, invitation: Invitation, model: VarcoModel, rejectingId: String?,
                            onRejecting: (String?) -> Unit) {
    val context = LocalContext.current
    val qr = remember(invitation.url) { qrBitmap(invitation.url) }
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(Unit) { while (true) { delay(1_000); now = System.currentTimeMillis() } }
    val compactHeight = compactHeight()
    val pending = state.room?.pending.orEmpty().filter { it.memberId !in state.hiddenMembers }
    // Taken here when it arrives, felt and acknowledged at once: it does not replay when the sheet closes.
    var shownNotice by rememberSaveable { mutableStateOf<String?>(null) }
    val haptics = LocalHapticFeedback.current
    LaunchedEffect(state.notice) {
        val notice = state.notice ?: return@LaunchedEffect
        shownNotice = notice.text
        if (notice.success) haptics.performHapticFeedback(HapticFeedbackType.Confirm)
        model.acknowledgeNotice(notice)
    }
    ModalBottomSheet(model::dismissInvitation, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 24.dp).padding(bottom = 24.dp),
            horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(16.dp)) {
            Text("Invita", style = MaterialTheme.typography.headlineSmall, modifier = Modifier.semantics { heading() })
            // Approvals and rejections made here are confirmed here, announced: the session's snackbar is under the sheet.
            shownNotice?.let {
                Text(it, color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.titleSmall, textAlign = TextAlign.Center,
                    modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
            }
            if (now < invitation.expiresAtMillis && !invitation.used) {
                Box(Modifier.widthIn(max = if (compactHeight) 200.dp else 280.dp).fillMaxWidth().aspectRatio(1f)
                    .clip(RoundedCornerShape(28.dp)).background(Color.White).padding(16.dp), Alignment.Center) {
                    Image(qr.asImageBitmap(), "QR di invito alla sessione", Modifier.fillMaxSize())
                    Box(Modifier.background(Color.White, RoundedCornerShape(13.dp)).padding(4.dp)) { VarcoAppIcon(44.dp) }
                }
                Text("Scansiona con Varco su un altro dispositivo.", style = MaterialTheme.typography.titleMedium, textAlign = TextAlign.Center)
                val remaining = (invitation.expiresAtMillis - now) / 1000
                Text("Scade tra %d:%02d".format(java.util.Locale.ITALY, remaining / 60, remaining % 60), color = MaterialTheme.colorScheme.onSurfaceVariant)
                FilledTonalButton({
                    val send = android.content.Intent(android.content.Intent.ACTION_SEND).setType("text/plain")
                        .putExtra(android.content.Intent.EXTRA_TEXT, invitation.url)
                    runCatching { context.startActivity(android.content.Intent.createChooser(send, "Condividi invito")) }
                }, Modifier.widthIn(max = 440.dp).fillMaxWidth().heightIn(min = 56.dp)) { Text("Condividi invito") }
            } else {
                Text(if (invitation.used) "Invito usato: ogni invito vale per un solo dispositivo. Creane uno nuovo per invitarne un altro."
                    else "Invito scaduto. Gli inviti valgono pochi minuti: creane uno nuovo per continuare.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
                // Full (the request that used it took the last place): no new invite, as from the top bar.
                if (state.room?.isFull == true) Hint(if (pending.isEmpty()) "Sessione completa: chiudi questo foglio e rimuovi un dispositivo per invitarne un altro."
                    else "Sessione completa: rifiuta una richiesta, o chiudi questo foglio e rimuovi un dispositivo, per invitarne un altro.",
                    TextAlign.Center)
                else Button(model::createInvite, Modifier.widthIn(max = 440.dp).fillMaxWidth().heightIn(min = 56.dp),
                    enabled = !state.creatingInvite, colors = brandButtonColors()) {
                    if (state.creatingInvite) CircularProgressIndicator(Modifier.size(20.dp).semantics { contentDescription = "Creazione dell’invito" },
                        strokeWidth = 2.dp) else Text("Crea nuovo invito")
                }
            }
            state.inviteError?.let { Text(it, color = MaterialTheme.colorScheme.error, textAlign = TextAlign.Center,
                modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }) }
            // Only while the QR can still bring one.
            if (pending.isEmpty()) {
                if (now < invitation.expiresAtMillis && !invitation.used) Text("La richiesta comparirà qui: potrai approvarla senza chiudere questo foglio.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
            } else {
                Column(Modifier.fillMaxWidth()) {
                    SectionHeader("Richieste di accesso", inset = false)
                    pending.forEach { member ->
                        RequestRow(member, approving = member.memberId in state.approving,
                            onApprove = { model.approve(member) }, onReject = { onRejecting(member.memberId) })
                    }
                    Hint("Approva solo i dispositivi che riconosci, confrontando il codice.")
                }
            }
        }
    }
    pending.firstOrNull { it.memberId == rejectingId }?.let { member ->
        AlertDialog(
            onDismissRequest = { onRejecting(null) },
            title = { Text("Rifiutare la richiesta di «${member.deviceName}»?") },
            text = { Text("Il dispositivo non entra nella sessione. Per riprovare servirà un nuovo invito.") },
            confirmButton = { TextButton({ onRejecting(null); model.reject(member) }) { Text("Rifiuta", color = MaterialTheme.colorScheme.error) } },
            dismissButton = { TextButton({ onRejecting(null) }) { Text("Annulla") } },
        )
    }
}

/** A full-screen state with its action; the title is a heading, the button carries its own text. */
@Composable
fun CenteredState(
    icon: ImageVector,
    title: String,
    detail: String,
    action: String,
    onAction: () -> Unit,
    secondary: String? = null,
    onSecondary: (() -> Unit)? = null,
) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(32.dp), Arrangement.Center, Alignment.CenterHorizontally) {
        Column(Modifier.semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite },
            horizontalAlignment = Alignment.CenterHorizontally) {
            Icon(icon, null, Modifier.size(56.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
            VSpace(16.dp)
            Text(title, style = MaterialTheme.typography.titleLarge, textAlign = TextAlign.Center, modifier = Modifier.semantics { heading() })
            VSpace(8.dp)
            Text(detail, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
        }
        VSpace(24.dp)
        Button(onAction, Modifier.heightIn(min = 48.dp), colors = brandButtonColors()) { Text(action) }
        if (secondary != null && onSecondary != null) {
            VSpace(8.dp)
            TextButton(onSecondary, Modifier.heightIn(min = 48.dp)) { Text(secondary) }
        }
    }
}
