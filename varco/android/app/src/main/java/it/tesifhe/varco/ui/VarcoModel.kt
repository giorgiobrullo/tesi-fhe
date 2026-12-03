package it.tesifhe.varco.ui

import android.app.Application
import android.net.ConnectivityManager
import android.os.Build
import android.os.SystemClock
import it.tesifhe.varco.PreparationService
import it.tesifhe.varco.camera.CameraUnavailableException
import it.tesifhe.varco.camera.CaptureProgress
import it.tesifhe.varco.camera.CapturedFace
import it.tesifhe.varco.camera.FaceAnalysisException
import it.tesifhe.varco.camera.FaceCapture
import it.tesifhe.varco.core.ExchangeStats
import it.tesifhe.varco.core.RecognitionStage
import it.tesifhe.varco.core.ServerKeyStatus
import it.tesifhe.varco.core.VarcoRepository
import it.tesifhe.varco.model.OnDeviceFacePipeline
import it.tesifhe.varco.session.ParsedRoomInvite
import it.tesifhe.varco.session.RoomIdentity
import it.tesifhe.varco.session.RoomMember
import it.tesifhe.varco.session.RoomSnapshot
import it.tesifhe.varco.session.ServerErrorCode
import it.tesifhe.varco.session.ServerException
import it.tesifhe.varco.session.ServiceCapabilities
import it.tesifhe.varco.session.SessionCredentials
import it.tesifhe.varco.session.SessionRules
import it.tesifhe.varco.session.SessionService
import it.tesifhe.varco.storage.LocalPortraitStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.varco_client.KeyInfo
import java.text.Normalizer
import java.util.UUID
import uniffi.varco_client.MobileException

/** Device preparation steps, with what each one really does for the technical details mode. */
enum class SetupStage(val title: String, val detail: String) {
    INTEGRITY("Verifica dei modelli", "Verifico l’integrità dei modelli inclusi nell’app. Nessun dato lascia il dispositivo."),
    KEYS("Preparazione delle chiavi", "Genero sul dispositivo la chiave privata TFHE e la chiave di valutazione (circa 307 MB). La privata non lascia mai il dispositivo."),
    MODELS("Preparazione del riconoscimento", "Carico i modelli ONNX locali: uno trova il volto, l’altro calcola i dati numerici del volto."),
    REGISTRATION("Collegamento del dispositivo", "Invio al server solo la chiave di valutazione e ne verifico l’impronta SHA-256. Serve a calcolare sui dati cifrati senza poterli leggere."),
}

sealed interface Phase {
    data object Starting : Phase
    data object Setup : Phase
    data object Session : Phase
    data object Positioning : Phase
    data class Processing(val message: String, val stage: RecognitionStage?) : Phase
    data class Outcome(val authorized: Boolean, val identity: String?, val code: UInt, val exchange: ExchangeStats?) : Phase
    data class Failure(val message: String, val permanent: Boolean = false) : Phase

    /** The full-screen capture flow: camera, encrypted path, outcome or failure. */
    val isCapture get() = this is Positioning || this is Processing || this is Outcome || this is Failure

    companion object {
        const val GALLERY_STEP = "Aggiornamento della galleria"
    }
}

/** Stage start times measured on the device while the stages are shown. */
data class RecognitionTimeline(val starts: Map<RecognitionStage, Long> = emptyMap(), val end: Long? = null) {
    val durations: Map<RecognitionStage, Long>
        get() {
            val ordered = starts.entries.sortedBy { it.key.ordinal }
            return ordered.mapIndexedNotNull { index, entry ->
                val boundary = ordered.getOrNull(index + 1)?.value ?: end
                boundary?.let { entry.key to (it - entry.value) }
            }.toMap()
        }
    val total: Long? get() = end?.let { e -> starts.values.minOrNull()?.let { e - it } }
}

/**
 * An invite works once. A device the room did not have when it was created has used it: the sheet then
 * offers a new one instead of a QR the server would refuse.
 */
data class Invitation(val url: String, val expiresAtMillis: Long, val knownMembers: Set<String> = emptySet(), val used: Boolean = false)

/** The last recognition of a session, for the cryptography details screen. */
data class SessionExchange(val sessionId: String, val outcome: Phase.Outcome)

/** Bytes of the evaluation key sent so far, for the progress bar and the notification. */
data class UploadProgress(val sent: Long, val total: Long, val startedAt: Long) {
    val fraction get() = if (total > 0) (sent.toDouble() / total).toFloat().coerceIn(0f, 1f) else 0f

    /** Seconds left at the average rate so far; null until there is enough to estimate from. */
    fun remainingSeconds(now: Long): Double? {
        val elapsed = (now - startedAt) / 1000.0
        if (elapsed < 3 || fraction < 0.02f || sent >= total || sent <= 0) return null
        return (total - sent) / (sent / elapsed)
    }
}

/** The device preparation running beside the session (keys, models, evaluation key upload). */
data class Preparation(
    val stage: SetupStage,
    val stageStartedAt: Long,
    /** The system keeps the work going, with its notification, while Varco is not on screen. */
    val inBackground: Boolean = false,
    /** Stopped; the step in progress cannot be interrupted, so it ends first. */
    val stopping: Boolean = false,
) {
    val step get() = stage.ordinal + 1

    /**
     * Completed steps plus the part of this one, out of 1: the bytes sent, or, for key generation (which
     * reports no progress of its own), an even pace over the time it took last time, held below the end.
     * The bar in the app and the notification's both use it. [now] is elapsed realtime.
     */
    fun fraction(now: Long, expectedKeyMillis: Long, upload: UploadProgress?): Float {
        val within = when {
            stage == SetupStage.REGISTRATION && upload != null -> upload.fraction
            stage == SetupStage.KEYS -> ((now - stageStartedAt).toFloat() / expectedKeyMillis).coerceIn(0f, 0.95f)
            else -> 0f
        }
        return ((step - 1) + within) / STEPS
    }

    /**
     * «Passo 2 di 4 · da 1:12» on a long step; «Passo 4 di 4 · 120 MB di 322 MB · circa 2 min» while
     * the key uploads, then the server check once every byte is sent. [now] is elapsed realtime.
     */
    fun caption(now: Long, upload: UploadProgress?): String {
        val base = "Passo $step di $STEPS"
        val sending = upload?.takeIf { stage == SetupStage.REGISTRATION }
        if (sending == null) {
            val elapsed = (now - stageStartedAt) / 1000
            return if (elapsed >= 5) "$base · in corso da %d:%02d".format(java.util.Locale.ITALY, elapsed / 60, elapsed % 60) else base
        }
        if (sending.sent >= sending.total) return "$base · il server controlla la chiave"
        val sizes = "$base · ${bytes(sending.sent)} di ${bytes(sending.total)}"
        val remaining = sending.remainingSeconds(now) ?: return sizes
        return sizes + if (remaining < 60) " · meno di 1 min" else " · circa ${kotlin.math.ceil(remaining / 60).toInt()} min"
    }

    companion object { const val STEPS = 4 }
}

/** A host action that failed, shown as a dialog naming the item. */
data class ActionFailure(val title: String, val message: String)

/** A short confirmation shown at the bottom of the session and announced. */
data class Notice(val text: String, val success: Boolean = false, val id: Long = SystemClock.elapsedRealtimeNanos())

data class VarcoState(
    val phase: Phase = Phase.Starting,
    val introductionSeen: Boolean = true,
    val savedSessions: List<SessionCredentials> = emptyList(),
    val activeSession: SessionCredentials? = null,
    /** A session being opened, shown by name with a way to cancel. */
    val openingSession: SessionCredentials? = null,
    val room: RoomSnapshot? = null,
    val sessionUnavailable: Boolean = false,
    val unavailableReason: String? = null,
    /** A short request such as creating, joining or leaving; host actions on rows are not busy. */
    val busy: Boolean = false,
    /** The busy request was sent by a form (create, join): only then does the form wait for it. */
    val formBusy: Boolean = false,
    val preparation: Preparation? = null,
    /** Errors only; progress is shown by [preparation] and [phase]. */
    val message: String? = null,
    /** A failed session read; the poll retries on its own and clears it on the next good read. */
    val sessionReadError: String? = null,
    /** The server could not sync its gallery with this device; cleared once it is ready or the check passes. */
    val syncError: String? = null,
    val refreshing: Boolean = false,
    val serverAddress: String = DEFAULT_SERVER,
    val creationCode: String = "",
    val capabilities: ServiceCapabilities? = null,
    val loadingCapabilities: Boolean = false,
    val capabilitiesError: String? = null,
    val keysReady: Boolean = false,
    val modelsReady: Boolean = false,
    val invitation: Invitation? = null,
    /** An invite request is with the server; a second one would race it. */
    val creatingInvite: Boolean = false,
    /** Its answer is still wanted (the sheet was not closed meanwhile): what the spinner shows. */
    val inviteAwaited: Boolean = false,
    val inviteError: String? = null,
    val approving: Set<String> = emptySet(),
    /** Rows removed at once and put back if the server refuses. */
    val hiddenIdentities: Set<String> = emptySet(),
    val hiddenMembers: Set<String> = emptySet(),
    val actionFailure: ActionFailure? = null,
    val notice: Notice? = null,
    val enrollmentName: String? = null,
    val enrollmentIdentityId: String? = null,
    val enrolledName: String? = null,
    val progress: CaptureProgress = CaptureProgress(),
    /** Varco left the foreground during the guidance, which started over. */
    val captureInterrupted: Boolean = false,
    val serverChecked: Boolean = false,
    /** Why creating or joining failed: shown by that form only, dropped when it closes. */
    val formError: String? = null,
    /** Sessions created or joined in this process: each one closes the form that started it. */
    val admissions: Int = 0,
    val capture: FaceCapture? = null,
    /** The depth check of the last recognition; null where the phone has no front depth camera. */
    val lastDepth: it.tesifhe.varco.camera.FaceDepthSummary? = null,
    val processingStartedAt: Long? = null,
    val timeline: RecognitionTimeline = RecognitionTimeline(),
    val technicalDetails: Boolean = true,
    val keyInfo: KeyInfo? = null,
    val lastExchange: SessionExchange? = null,
    val serverKeyStatus: ServerKeyStatus? = null,
    val serverKeyError: String? = null,
    val loadingCrypto: Boolean = false,
) {
    val isHost get() = room?.role == "host"
    val preparing get() = preparation != null
    /** Until this device has checked its key against the server in this process, as iOS `serverReady`. */
    val needsPreparation get() = !keysReady || !modelsReady || !serverChecked || room?.currentMember?.keyReady != true
    /** The enrollment replaces a face already in the gallery («Registra di nuovo»). */
    val isReenrolling get() = enrollmentIdentityId != null && room?.gallery?.any { it.identityId == enrollmentIdentityId } == true
    /** The enrollment is being written: leaving now would leave it done but unconfirmed. */
    val updatingGallery get() = (phase as? Phase.Processing)?.message == Phase.GALLERY_STEP
    /** What the session screen shows at its top, if anything went wrong. */
    val visibleMessage get() = message ?: sessionReadError ?: syncError

    companion object {
        const val DEFAULT_SERVER = "https://varco.giorgiobrullo.dev"
    }
}

/**
 * The app's state and actions, alive as long as the process (like the iOS `AccessModel`): the
 * device preparation it runs survives the activity, and the foreground service that shows it
 * keeps the process alive meanwhile. State changes happen on the main thread.
 */
class VarcoModel(private val application: Application) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val repository = VarcoRepository(application)
    private val portraits = LocalPortraitStore(application)
    private val store = repository.store
    private val mutable = MutableStateFlow(VarcoState())
    val state = mutable.asStateFlow()
    private val uploadProgress = MutableStateFlow<UploadProgress?>(null)
    /**
     * The evaluation key's upload, apart from [state]: only the preparation card and the notification
     * read it, so its reports leave the rest of the session alone instead of recomposing it.
     */
    val upload = uploadProgress.asStateFlow()
    @Volatile private var pipeline: OnDeviceFacePipeline? = null
    private var polling: Job? = null
    /** The refresh under way, with the generation it reads: another session's never answers for this one. */
    private var refreshTask: Pair<Int, Deferred<Unit>>? = null
    private var operationJob: Job? = null
    private var openingJob: Job? = null
    private var preparationJob: Job? = null
    private var preparationStopReason: String? = null
    private var attemptedPreparation = false
    private var lastSyncNudge = 0L
    /** Advanced when the invite sheet is closed: an invite requested before belongs to nothing on screen. */
    private var inviteRound = 0
    /** When the last host action's room was applied: polls asked before it are dropped. */
    private var lastHostAction = 0L
    @Volatile private var uploadNeedsService = false
    /** A preparation the person asked for began while Varco was away: the service starts on return. */
    @Volatile private var serviceOnReturn = false
    /** Sessions whose removal from this device is under way. */
    private val forgetting = mutableSetOf<String>()
    private var captureJob: Job? = null
    @Volatile private var captureToken = 0
    @Volatile private var generation = 0
    @Volatile private var foreground = false
    @Volatile private var lastUploadReport = 0L
    private var loadingCapabilitiesFor: String? = null
    private var capabilitiesTicket = 0

    val portraitStore get() = portraits

    init {
        mutable.update { it.copy(introductionSeen = store.introductionVersion >= 1, technicalDetails = store.technicalDetails) }
        // Decrypting the sessions and sweeping old key staging happen off the main thread, under the
        // start spinner (Phase.Starting), before anything can open or generate.
        scope.launch {
            val (saved, active) = io {
                repository.sweepStaging()
                // A session past its expiry can no longer be opened: removed before anything is shown,
                // so the start screen does not list it for a moment and then switch to the empty state,
                // and the last one open is not reopened only for the server to refuse it.
                val now = System.currentTimeMillis() / 1000.0
                store.savedSessions().filter { (it.expiresAt ?: Double.MAX_VALUE) <= now }.forEach { session ->
                    repository.forget(session.id)
                    portraits.removeRoom(session.roomId)
                }
                store.savedSessions() to store.activeSession()
            }
            mutable.update { it.copy(savedSessions = saved) }
            // Reopened at launch, not by the person: its preparation stays in the app (no service).
            if (active == null) mutable.update { it.copy(phase = Phase.Setup) } else reopen(active, personAsked = false)
        }
    }

    // Foreground

    /** Varco is on screen: sessions refresh every few seconds, as long as they are visible. */
    fun onForeground() {
        foreground = true
        startPolling()
        if (serviceOnReturn && preparationJob != null) {
            serviceOnReturn = false
            uploadNeedsService = false
            PreparationService.start(application)
        }
    }

    fun onBackground() {
        foreground = false
        polling?.cancel()
        polling = null
        // An acquisition under way starts over, and says why when Varco comes back.
        if (mutable.value.phase == Phase.Positioning) {
            mutable.value.capture?.reset()
            mutable.update { it.copy(captureInterrupted = it.progress.fraction > 0f, progress = CaptureProgress()) }
        }
    }

    // Introduction and preferences

    fun completeIntroduction() {
        store.introductionVersion = 1
        mutable.update { it.copy(introductionSeen = true) }
    }

    fun setTechnicalDetails(value: Boolean) {
        store.technicalDetails = value
        mutable.update { it.copy(technicalDetails = value) }
    }


    fun refreshKeyInfo() {
        val session = mutable.value.activeSession ?: return
        scope.launch {
            val info = io { runCatching { repository.keyInfo(session) }.getOrNull() }
            mutable.update { if (it.activeSession?.id == session.id) it.copy(keyInfo = info) else it }
        }
    }

    /** Keys of this device and the evaluator state the server reports, for the cryptography screen. */
    fun refreshCryptoDetails() {
        val session = mutable.value.activeSession ?: return
        if (mutable.value.loadingCrypto) return
        mutable.update { it.copy(loadingCrypto = true) }
        scope.launch {
            val info = io { runCatching { repository.keyInfo(session) }.getOrNull() }
            val status = io { runCatching { repository.serverKeyStatus(session) } }
            mutable.update {
                if (it.activeSession?.id != session.id) it.copy(loadingCrypto = false)
                else it.copy(keyInfo = info, serverKeyStatus = status.getOrNull(), loadingCrypto = false,
                    serverKeyError = status.exceptionOrNull()?.let(::describe))
            }
            // Another session opened meanwhile: its refresh was dropped while this one ran.
            if (mutable.value.activeSession?.let { it.id != session.id } == true) refreshCryptoDetails()
        }
    }

    fun dismissFormError() = mutable.update { it.copy(formError = null) }
    fun acknowledgeNotice(notice: Notice) = mutable.update { if (it.notice?.id == notice.id) it.copy(notice = null) else it }
    fun dismissActionFailure() = mutable.update { it.copy(actionFailure = null) }

    // Creating and joining

    fun setServerAddress(value: String) {
        mutable.update { it.copy(serverAddress = value, capabilities = null, capabilitiesError = null, creationCode = "") }
        // The code saved for that server, read off the main thread (Keystore) while typing.
        val address = value.trim()
        scope.launch {
            val code = io { runCatching { store.creationCode(address) }.getOrDefault("") }
            mutable.update { if (it.serverAddress.trim() == address && it.creationCode.isEmpty()) it.copy(creationCode = code) else it }
        }
    }

    fun setCreationCode(value: String) = mutable.update { it.copy(creationCode = value) }

    fun loadCapabilities() {
        val address = mutable.value.serverAddress.trim()
        // The same server is already being asked; the latest address owns the spinner.
        if (mutable.value.loadingCapabilities && loadingCapabilitiesFor == address) return
        loadingCapabilitiesFor = address
        // Only the latest check speaks: an older one for the same address may finish after it.
        val ticket = ++capabilitiesTicket
        mutable.update { it.copy(loadingCapabilities = true, capabilitiesError = null) }
        scope.launch {
            // The code saved for this server, read off the main thread (Keystore).
            if (mutable.value.creationCode.isEmpty()) {
                val code = io { runCatching { store.creationCode(address) }.getOrDefault("") }
                mutable.update { if (it.serverAddress.trim() == address && it.creationCode.isEmpty()) it.copy(creationCode = code) else it }
            }
            try {
                val capabilities = io { SessionService(address).capabilities() }
                if (ticket == capabilitiesTicket) mutable.update { if (it.serverAddress.trim() == address) it.copy(capabilities = capabilities) else it }
            } catch (error: CancellationException) {
                throw error
            } catch (error: Throwable) {
                // No longer «Collegato» beside the error: the last good answer is no longer current.
                if (ticket == capabilitiesTicket) {
                    mutable.update { if (it.serverAddress.trim() == address) it.copy(capabilitiesError = describe(error), capabilities = null) else it }
                }
            } finally {
                if (ticket == capabilitiesTicket) mutable.update { it.copy(loadingCapabilities = false) }
            }
        }
    }

    fun createRoom(name: String, deviceName: String, presetId: String?) = operation(activatesSession = true, fromForm = true,
        onSuccess = { startPreparation() }) {
        val current = mutable.value
        val capabilities = checkNotNull(current.capabilities) { "Verifica il collegamento al server prima di creare una sessione." }
        check(presetId == null || capabilities.presets.any { it.id == presetId }) {
            "La galleria selezionata non è più disponibile. Aggiorna il server e riprova."
        }
        check(capabilities.publicCreation || current.creationCode.isNotEmpty()) {
            "Questo server richiede un codice di creazione: inseriscilo nelle opzioni del server qui sopra."
        }
        // It travels in a header, which takes printable ASCII only (Android would refuse it in English).
        check(current.creationCode.all { it in '!'..'~' }) {
            "Il codice di creazione contiene caratteri non validi: usa solo lettere senza accenti, cifre e simboli, senza spazi."
        }
        val address = current.serverAddress.trim().trimEnd('/')
        val admission = io { SessionService(address, current.creationCode.ifEmpty { null }).create(name.trim(), deviceName.trim(), presetId) }
        activate(SessionCredentials(address, admission.roomId, admission.memberId, admission.memberToken,
            admission.session.name, admission.demoToken, admission.session.expiresAt), admission.session)
        // After the session is safe: a failure to remember the code must not lose the room just created.
        io { runCatching { store.saveCreationCode(current.creationCode, address) } }
        mutable.update { it.copy(admissions = it.admissions + 1) }
    }

    fun joinRoom(invite: ParsedRoomInvite, deviceName: String) = operation(activatesSession = true, fromForm = true,
        onSuccess = { startPreparation() }) {
        val admission = io { SessionService(invite.address).join(invite.invite, deviceName.trim()) }
        activate(SessionCredentials(invite.address, admission.roomId, admission.memberId, admission.memberToken,
            admission.session.name, null, admission.session.expiresAt), admission.session)
        mutable.update { it.copy(admissions = it.admissions + 1) }
    }

    /** Opens a saved session. Opening only reads, so it can be cancelled at no cost. */
    fun reopen(session: SessionCredentials, personAsked: Boolean = true) {
        if (preparationJob != null || mutable.value.phase.isCapture || session.id in forgetting) return
        if (mutable.value.activeSession?.id == session.id && mutable.value.room != null && !mutable.value.sessionUnavailable) return
        if (mutable.value.activeSession != null && mutable.value.activeSession?.id != session.id) {
            if (operationJob != null) return
            resetSession()
        }
        mutable.update { it.copy(openingSession = session) }
        val job = operation(activatesSession = true, onSuccess = { startPreparation(personAsked = personAsked) }) {
            activate(session, null)
            fetchRoom()
        }
        if (job == null) { mutable.update { it.copy(openingSession = null) }; return }
        openingJob = job
        job.invokeOnCompletion {
            scope.launch {
                // A cancelled opening already cleared it, and the same session may be opening again.
                if (openingJob === job) {
                    openingJob = null
                    mutable.update { it.copy(openingSession = null) }
                }
            }
        }
    }

    /** Back to the sessions at once; the request in flight is abandoned. */
    fun cancelOpening() {
        val job = openingJob ?: return
        openingJob = null
        if (operationJob === job) operationJob = null
        job.cancel()
        mutable.update { it.copy(busy = false, formBusy = false, openingSession = null) }
        resetSession()
    }

    /** «Riprova» on a session that could not be opened. */
    fun retryOpening() {
        val session = mutable.value.activeSession ?: return
        reopen(session)
    }

    fun retryPreparation() = startPreparation(refreshingFirst = true)

    /** The sessions list; the open session stays saved. Preparation writes its keys, so it waits. */
    fun chooseAnotherSession() {
        val current = mutable.value
        if (!current.sessionUnavailable && (operationJob != null || preparationJob != null)) return
        resetSession()
    }

    private fun resetSession() {
        generation++
        polling?.cancel()
        polling = null
        captureJob?.cancel()
        captureToken++
        mutable.value.capture?.reset()
        store.clearActive()
        attemptedPreparation = false
        mutable.update {
            it.copy(phase = Phase.Setup, activeSession = null, room = null, sessionUnavailable = false, unavailableReason = null,
                message = null, notice = null, sessionReadError = null, syncError = null, keysReady = false, serverChecked = false, creatingInvite = false, inviteAwaited = false, invitation = null, inviteError = null,
                keyInfo = null, serverKeyStatus = null, serverKeyError = null, approving = emptySet(),
                hiddenIdentities = emptySet(), hiddenMembers = emptySet(), enrollmentName = null, enrollmentIdentityId = null,
                actionFailure = null, captureInterrupted = false, refreshing = false)
        }
        refreshSavedSessions()
    }

    // Session actions

    /** A new invite. The current one stays until it arrives, so a renewal never empties the sheet. */
    fun createInvite() {
        val current = mutable.value
        val active = current.activeSession ?: return
        if (current.creatingInvite || current.sessionUnavailable) return
        val gen = generation
        val round = inviteRound
        mutable.update { it.copy(creatingInvite = true, inviteAwaited = true, inviteError = null) }
        scope.launch {
            try {
                val invite = io { api(active).invitation() }
                if (!isCurrent(active, gen) || round != inviteRound) return@launch
                mutable.update {
                    val known = it.room?.let { room -> (room.members + room.pending).map { member -> member.memberId }.toSet() }.orEmpty()
                    // Counted from this phone's clock when the server says how long is left: the server's
                    // absolute time is off by however much the two clocks differ.
                    val expires = invite.expiresIn?.let { left -> System.currentTimeMillis() + (left * 1000).toLong() }
                        ?: (invite.expiresAt * 1000).toLong()
                    it.copy(invitation = Invitation("${active.address.trimEnd('/')}/#varco-invite=${invite.invite}", expires, known))
                }
            } catch (error: CancellationException) {
                throw error
            } catch (error: Throwable) {
                if (!isCurrent(active, gen) || round != inviteRound || handleSessionFailure(error)) return@launch
                if (mutable.value.invitation != null) mutable.update { it.copy(inviteError = describe(error)) }
                else mutable.update { it.copy(actionFailure = ActionFailure("Impossibile creare l’invito", describe(error))) }
            } finally {
                // Whatever the round: until the server answers, no second request may race it (the one the
                // server handles last is the only valid invite, and it may not be the one shown).
                if (isCurrent(active, gen)) mutable.update { it.copy(creatingInvite = false, inviteAwaited = false) }
            }
        }
    }

    /**
     * Closing the sheet also drops an invite still on its way: it would open the sheet again. The request
     * stays «in corso» until the server answers, so another cannot overtake it.
     */
    fun dismissInvitation() {
        inviteRound++
        mutable.update { it.copy(invitation = null, inviteError = null, inviteAwaited = false) }
    }

    /** Approves a request with a spinner in its own button; the rest of the session stays usable. */
    fun approve(member: RoomMember) {
        if (member.memberId in mutable.value.approving) return
        mutable.update { it.copy(approving = it.approving + member.memberId) }
        scope.launch {
            if (updateRoomQuietly(ServerErrorCode.MEMBER_NOT_FOUND, notFoundIsDone = false,
                    "Impossibile approvare «${member.deviceName}»") { it.approve(member.memberId) }) {
                notice("«${member.deviceName}» approvato")
            }
            mutable.update { it.copy(approving = it.approving - member.memberId) }
        }
    }

    /** Turns down an access request: the server revokes pending members like approved ones. */
    fun reject(member: RoomMember) = hideMember(member, "Impossibile rifiutare «${member.deviceName}»",
        "Richiesta di «${member.deviceName}» rifiutata")

    fun revoke(member: RoomMember) = hideMember(member, "Impossibile rimuovere «${member.deviceName}»",
        "«${member.deviceName}» rimosso dalla sessione")

    private fun hideMember(member: RoomMember, failure: String, done: String) {
        mutable.update { it.copy(hiddenMembers = it.hiddenMembers + member.memberId) }
        scope.launch {
            if (updateRoomQuietly(ServerErrorCode.MEMBER_NOT_FOUND, failure = failure) { it.revoke(member.memberId) }) notice(done)
            mutable.update { it.copy(hiddenMembers = it.hiddenMembers - member.memberId) }
        }
    }

    /** Removes a face for every device; the row goes at once and comes back if the server refuses. */
    fun removeIdentity(identity: RoomIdentity) {
        mutable.update { it.copy(hiddenIdentities = it.hiddenIdentities + identity.identityId) }
        scope.launch {
            if (updateRoomQuietly(ServerErrorCode.IDENTITY_NOT_FOUND,
                    failure = "Impossibile rimuovere «${identity.name}» dalla galleria") { it.unenroll(identity.identityId) }) {
                notice("«${identity.name}» rimosso dalla galleria")
            }
            mutable.update { it.copy(hiddenIdentities = it.hiddenIdentities - identity.identityId) }
        }
    }

    fun leave(close: Boolean) {
        if (preparationJob != null) return
        operation(onSuccess = { resetSession() }, failureTitle = if (close) "Impossibile chiudere la sessione" else "Impossibile uscire dalla sessione") {
            val session = requireSession()
            val roomId = mutable.value.room?.roomId
            captureJob?.cancel()
            try {
                io { if (close) api(session).close() else api(session).leave() }
            } catch (error: ServerException) {
                if (error.status != 410) throw error
            }
            // Only once the server agreed: a failed attempt keeps the thumbnails and «Registra di nuovo».
            io {
                roomId?.let(portraits::removeRoom)
                // Its token no longer works, so it leaves the recent list with its keys.
                repository.forget(session.id)
            }
        }
    }

    /** Forgets a recent session on this device only; leaving as host would close it for everyone. */
    fun forgetSession(session: SessionCredentials) {
        if (session.id == mutable.value.activeSession?.id) return
        // Gone from the list at once: it can no longer be opened while its keys are being deleted.
        forgetting += session.id
        mutable.update { it.copy(savedSessions = it.savedSessions.filter { saved -> saved.id != session.id }) }
        scope.launch {
            io {
                repository.forget(session.id)
                portraits.removeRoom(session.roomId)
            }
            forgetting -= session.id
            refreshSavedSessions()
        }
    }

    /** The recent list, decrypted off the main thread; a session being forgotten stays out. */
    private fun refreshSavedSessions() {
        scope.launch {
            val saved = io { store.savedSessions() }.filter { it.id !in forgetting }
            mutable.update { it.copy(savedSessions = saved) }
        }
    }

    /**
     * Drops recent sessions that can no longer be opened: past their expiry, closed, or rejected by
     * the server (401/410). With [checkingServer] each server is asked as well; an unreachable one
     * keeps its sessions, since the network may be what failed.
     */
    suspend fun pruneRecentSessions(checkingServer: Boolean) {
        val active = mutable.value.activeSession?.id
        val removed = withContext(Dispatchers.IO) {
            val now = System.currentTimeMillis() / 1000.0
            val candidates = store.savedSessions().filter { it.id != active }
            val ended = candidates.filter { (it.expiresAt ?: Double.MAX_VALUE) <= now }.toMutableList()
            if (checkingServer) {
                val open = candidates - ended.toSet()
                open.map { session -> async { session to recentSessionState(session) } }.awaitAll().forEach { (session, state) ->
                    when (state) {
                        RecentSessionState.Ended -> ended += session
                        is RecentSessionState.Open -> if (session.expiresAt == null && state.expiresAt != null) {
                            // Best effort: a full disk or a Keystore error must not end the app.
                            runCatching { store.updateSession(session.copy(expiresAt = state.expiresAt)) }
                        }
                        RecentSessionState.Unknown -> Unit
                    }
                }
            }
            ended
        }
        for (session in removed) {
            // The person may have opened it meanwhile; an open session is never removed here.
            if (session.id == mutable.value.activeSession?.id || session.id == mutable.value.openingSession?.id) continue
            io {
                repository.forget(session.id)
                portraits.removeRoom(session.roomId)
            }
        }
        refreshSavedSessions()
    }

    private sealed interface RecentSessionState {
        data class Open(val expiresAt: Double?) : RecentSessionState
        data object Ended : RecentSessionState
        data object Unknown : RecentSessionState
    }

    private fun recentSessionState(session: SessionCredentials): RecentSessionState = try {
        val room = SessionService(session.address, session.memberToken).snapshot()
        if (room.closed) RecentSessionState.Ended else RecentSessionState.Open(room.expiresAt)
    } catch (error: ServerException) {
        if (error.status == 401 || error.status == 410) RecentSessionState.Ended else RecentSessionState.Unknown
    } catch (error: Exception) {
        RecentSessionState.Unknown
    }

    fun acknowledgeEnrollment() = mutable.update { it.copy(enrolledName = null) }

    // Refresh

    /** A pull during the poll waits for its fresh data instead of starting a second request. */
    suspend fun refreshSession() {
        refreshTask?.let { (gen, task) -> if (gen == generation) { task.await(); return } }
        val entry = generation to scope.async { fetchSnapshot() }
        refreshTask = entry
        try { entry.second.await() } finally { if (refreshTask === entry) refreshTask = null }
    }

    fun pullToRefresh() {
        if (mutable.value.refreshing) return
        mutable.update { it.copy(refreshing = true) }
        val gen = generation
        scope.launch {
            // A switch meanwhile already cleared it: another session's pull may be the one spinning now.
            try { refreshSession() } finally { if (generation == gen) mutable.update { it.copy(refreshing = false) } }
        }
    }

    private fun startPolling() {
        if (polling?.isActive == true) return
        polling = scope.launch {
            while (isActive) {
                if (mutable.value.activeSession != null) refreshSession()
                delay(4_000)
            }
        }
    }

    /** A passive read: it never interrupts what the person is doing, and reports failures quietly. */
    private suspend fun fetchSnapshot() {
        val current = mutable.value
        val active = current.activeSession ?: return
        if (current.sessionUnavailable || operationJob != null || current.phase != Phase.Session) return
        val gen = generation
        val asked = SystemClock.elapsedRealtime()
        // On screen when asked: an approval that arrives as Varco leaves is still the person's to wait for.
        val askedOnScreen = foreground
        try {
            val snapshot = io { api(active).snapshot() }
            // Asked before a host action that has since been applied: it would bring the old room back.
            if (asked < lastHostAction) return
            val now = mutable.value
            if (!isCurrent(active, gen) || now.sessionUnavailable || operationJob != null || now.phase != Phase.Session) return
            if (snapshot.closed) { markUnavailable(CLOSED_REASON); return }
            if (snapshot.galleryVersion < (now.room?.galleryVersion ?: -1)) return
            applySnapshot(snapshot, active)
            nudgeGallerySync(snapshot, active, gen)
            if (snapshot.currentMember?.approved == true && !attemptedPreparation && preparationJob == null) {
                // Not awaited: polling goes on, so new requests keep arriving during preparation.
                startPreparation(personAsked = askedOnScreen)
            }
        } catch (error: CancellationException) {
            throw error
        } catch (error: Throwable) {
            if (!isCurrent(active, gen) || mutable.value.sessionUnavailable || operationJob != null) return
            if (handleSessionFailure(error)) return
            mutable.update { it.copy(sessionReadError = describe(error) + RETRIES_ON_ITS_OWN) }
        }
    }

    /**
     * Ready on our side but the room is not: the server only syncs this device's evaluator when the
     * device asks for its state (`/stato`), which nothing else does here. At most every 15 s; a key
     * the server lost (its workers restarted) sends the device back to its preparation.
     */
    private fun nudgeGallerySync(snapshot: RoomSnapshot, active: SessionCredentials, gen: Int) {
        val member = snapshot.currentMember ?: return
        // Also with an empty gallery: the key check matters before the first enrollment too.
        if (!member.approved || !member.keyReady || snapshot.ready) return
        if (!mutable.value.serverChecked || preparationJob != null) return
        val now = SystemClock.elapsedRealtime()
        if (now - lastSyncNudge < 15_000) return
        lastSyncNudge = now
        scope.launch {
            val result = io { runCatching { repository.serverKeyStatus(active) } }
            if (!isCurrent(active, gen)) return@launch
            // Said, not swallowed: a sync the server cannot do (its evaluator down, a different key)
            // otherwise leaves «Sincronizzazione della galleria» on screen for good.
            val status = result.getOrElse { error ->
                if (!handleSessionFailure(error)) {
                    mutable.update { it.copy(syncError = "La galleria non si sincronizza con questo dispositivo. " + describe(error)) }
                }
                return@launch
            }
            mutable.update { it.copy(syncError = null) }
            if (status.fingerprint == null) {
                attemptedPreparation = false
                mutable.update { it.copy(serverChecked = false) }
            }
        }
    }

    /**
     * The server answered that it no longer holds this device's key (its evaluator restarted): the
     * device is not ready after all, so «Completa preparazione» comes back and polling may redo it.
     */
    private fun keyLostOnServer(error: Throwable) {
        if ((error as? ServerException)?.code != ServerErrorCode.KEY_MISSING.code) return
        attemptedPreparation = false
        mutable.update { it.copy(serverChecked = false) }
    }

    // Capture

    fun startRecognition() {
        val current = mutable.value
        if (current.room?.ready != true || current.needsPreparation || operationJob != null || current.phase != Phase.Session) return
        mutable.update {
            it.copy(phase = Phase.Positioning, enrollmentName = null, enrollmentIdentityId = null,
                progress = CaptureProgress(), captureInterrupted = false)
        }
    }

    /** With [identityId] of a face in the gallery, the new capture replaces it and keeps the name. */
    fun startEnrollment(name: String, identityId: String? = null) {
        val trimmed = name.trim()
        val current = mutable.value
        if (!current.isHost || current.needsPreparation || current.phase != Phase.Session || !SessionRules.isValidLabel(trimmed)) return
        mutable.update {
            it.copy(phase = Phase.Positioning, enrollmentName = trimmed, captureInterrupted = false,
                enrollmentIdentityId = identityId ?: UUID.randomUUID().toString(), progress = CaptureProgress())
        }
    }

    /** Leaves the capture and stops what it was doing; a result arriving later is ignored. */
    fun returnToSession() {
        if (mutable.value.updatingGallery) return
        captureJob?.cancel()
        captureJob = null
        captureToken++
        mutable.value.capture?.reset()
        mutable.update {
            it.copy(phase = if (it.activeSession != null) Phase.Session else Phase.Setup, enrollmentName = null,
                enrollmentIdentityId = null, processingStartedAt = null, captureInterrupted = false, progress = CaptureProgress())
        }
    }

    private fun captured(face: CapturedFace) {
        // Called on the camera thread.
        scope.launch {
            val current = mutable.value
            if (current.phase != Phase.Positioning) {
                face.embeddings.fill(0f)
                face.portrait?.recycle()
                return@launch
            }
            val enrolling = current.enrollmentName
            val identityId = current.enrollmentIdentityId
            if (enrolling != null && identityId != null) enroll(face, enrolling, identityId) else recognize(face)
        }
    }

    private fun recognize(face: CapturedFace) {
        val session = mutable.value.activeSession ?: return
        val token = ++captureToken
        face.portrait?.recycle()
        // From the end of the hold: the embeddings computed since are on-device work too.
        val started = face.heldAt
        mutable.update {
            it.copy(phase = Phase.Processing(stageMessage(RecognitionStage.DEVICE), RecognitionStage.DEVICE), captureInterrupted = false,
                processingStartedAt = started, timeline = RecognitionTimeline(mapOf(RecognitionStage.DEVICE to started)), lastDepth = face.depth)
        }
        captureJob = scope.launch {
            try {
                // A previous request (a recognition closed before its answer) may still hold the line.
                if (repository.isBusy) mutable.update {
                    if (token != captureToken) it else it.copy(phase = Phase.Processing("In attesa che termini la richiesta precedente", RecognitionStage.DEVICE))
                }
                val calledAt = System.currentTimeMillis()
                val result = io {
                    repository.verify(session, face.embeddings, face.frames) { stage ->
                        val now = System.currentTimeMillis()
                        mutable.update {
                            if (token != captureToken) return@update it
                            var starts = it.timeline.starts + (stage to now)
                            // The on-device stage keeps only its own time, not that wait.
                            if (stage == RecognitionStage.ENCRYPTION) starts = starts + (RecognitionStage.DEVICE to (started + (now - calledAt)))
                            it.copy(phase = Phase.Processing(stageMessage(stage), stage), timeline = it.timeline.copy(starts = starts))
                        }
                    }
                }
                if (token != captureToken) return@launch
                val outcome = Phase.Outcome(result.authorized, result.identity, result.code, result.exchange)
                mutable.update {
                    it.copy(phase = outcome, lastExchange = SessionExchange(session.id, outcome),
                        timeline = it.timeline.copy(end = System.currentTimeMillis()), processingStartedAt = null)
                }
            } catch (error: CancellationException) {
                throw error
            } catch (error: Throwable) {
                if (token != captureToken) return@launch
                keyLostOnServer(error)
                if (!handleSessionFailure(error)) mutable.update { it.copy(phase = Phase.Failure(describe(error)), processingStartedAt = null) }
            } finally {
                face.embeddings.fill(0f)
            }
        }
    }

    private fun enroll(face: CapturedFace, name: String, identityId: String) {
        val session = mutable.value.activeSession ?: return
        val token = ++captureToken
        mutable.update {
            it.copy(phase = Phase.Processing("Preparazione della registrazione", null), captureInterrupted = false,
                processingStartedAt = System.currentTimeMillis())
        }
        captureJob = scope.launch {
            try {
                val vector = io { repository.quantize(face.embeddings, face.frames) }
                check(SessionRules.templateIsInDomain(vector)) {
                    "Questa acquisizione non ha prodotto dati del volto validi. Riprova con il volto ben illuminato e centrato."
                }
                // Left before the upload: nothing is sent.
                if (token != captureToken) return@launch
                mutable.update { it.copy(phase = Phase.Processing(Phase.GALLERY_STEP, null)) }
                val room = io { api(session).enroll(identityId, name, vector) }
                io { face.portrait?.let { portraits.save(it, identityId, room.roomId) } }
                if (token != captureToken) return@launch
                mutable.update {
                    it.copy(room = room, phase = Phase.Session, enrollmentName = null, enrollmentIdentityId = null,
                        enrolledName = name, processingStartedAt = null)
                }
            } catch (error: CancellationException) {
                throw error
            } catch (error: Throwable) {
                if (token != captureToken) return@launch
                keyLostOnServer(error)
                if (!handleSessionFailure(error)) mutable.update { it.copy(phase = Phase.Failure(describe(error)), processingStartedAt = null) }
            } finally {
                face.embeddings.fill(0f)
                face.portrait?.recycle()
            }
        }
    }

    /** Tries the same capture again: the same enrollment, or a new recognition. */
    fun retryCapture() {
        val current = mutable.value
        captureJob?.cancel()
        captureToken++
        current.capture?.reset()
        when {
            current.enrollmentName != null && current.isHost && !current.needsPreparation ->
                mutable.update { it.copy(phase = Phase.Positioning, progress = CaptureProgress(), processingStartedAt = null,
                    captureInterrupted = false) }
            current.room?.ready == true && !current.needsPreparation && operationJob == null -> {
                mutable.update { it.copy(phase = Phase.Session, processingStartedAt = null) }
                startRecognition()
            }
            else -> returnToSession()
        }
    }

    /** Problems of the camera itself, only while it is in use. */
    fun cameraError(error: Throwable) {
        if (mutable.value.phase != Phase.Positioning) return
        // Debug builds only: the error location, never images, vectors or keys.
        if (it.tesifhe.varco.BuildConfig.DEBUG) android.util.Log.w("Varco", "camera", error)
        val failure = when (error) {
            is CameraUnavailableException -> Phase.Failure(error.message.orEmpty(), permanent = error.byPolicy)
            is FaceAnalysisException -> Phase.Failure(if (error.cause is OutOfMemoryError)
                "Memoria insufficiente sul dispositivo per analizzare il volto. Chiudi altre app e riprova."
                else "L’analisi del volto sul dispositivo non è riuscita. Riprova.")
            else -> {
                val detail = if (mutable.value.technicalDetails) " (${error.javaClass.simpleName})" else ""
                Phase.Failure("La fotocamera non è disponibile. Chiudi le altre app che la usano e riprova.$detail")
            }
        }
        mutable.value.capture?.reset()
        mutable.update { it.copy(phase = failure) }
    }

    // Preparation

    /**
     * Makes this device ready for the session: keys, models and the evaluation key upload. It runs
     * beside the session, which stays usable. [personAsked]: started by something the person did
     * (create, join and the approval it waits for, opening a session, Retry); only then does it run
     * as a foreground service with its notification, so it goes on while Varco is not on screen.
     */
    private fun startPreparation(refreshingFirst: Boolean = false, personAsked: Boolean = true) {
        val current = mutable.value
        val active = current.activeSession ?: return
        if (preparationJob != null || operationJob != null || current.sessionUnavailable) return
        if (!refreshingFirst && current.room?.currentMember?.approved != true) return
        val gen = generation
        preparationStopReason = null
        val now = SystemClock.elapsedRealtime()
        mutable.update {
            it.copy(message = null, sessionReadError = null, preparation = Preparation(SetupStage.INTEGRITY, now))
        }
        // Minutes of work: keys and upload. A device the server already knows only checks.
        val longWork = personAsked && current.room?.currentMember?.keyReady != true
        val asService = longWork && foreground
        // Begun while Varco was away (a create or join that finished meanwhile): on its return.
        serviceOnReturn = longWork && !foreground
        // A key the server lost is sent again: that upload, minutes long, gets the service too.
        uploadNeedsService = personAsked && !asService
        val job = scope.launch {
            try {
                if (refreshingFirst) fetchRoom()
                val didWork = prepareDevice()
                if (didWork && isCurrent(active, gen) && !mutable.value.sessionUnavailable) notice("Dispositivo pronto", success = true)
            } catch (error: CancellationException) {
                stopped(active, gen)
            } catch (error: Throwable) {
                // A stop that closed the upload's connection surfaces as that connection's error; an
                // answer from the server (a key it refuses, after a stop that waited for it) is shown.
                if (!isActive && error is java.io.IOException) { stopped(active, gen); return@launch }
                if (isCurrent(active, gen) && !mutable.value.sessionUnavailable && !handleSessionFailure(error)) {
                    // A key the server refuses for good needs a new invite: retrying would not help.
                    val code = (error as? ServerException)?.code
                    val rejoin = code == ServerErrorCode.KEY_MISMATCH.code || code == ServerErrorCode.KEYS_IMMUTABLE.code ||
                        describe(error).contains("unisciti di nuovo")
                    mutable.update { it.copy(message = describe(error) + if (rejoin) "" else " Tocca «Completa preparazione» per riprovare.") }
                }
            } finally {
                serviceOnReturn = false
                mutable.update { it.copy(preparation = null) }
            }
        }
        preparationJob = job
        job.invokeOnCompletion { scope.launch { if (preparationJob === job) preparationJob = null } }
        if (asService) PreparationService.start(application)
    }

    /** The message of a stopped preparation; none if the key was verified before the stop landed. */
    private fun stopped(active: SessionCredentials, gen: Int) {
        val reason = preparationStopReason
        if (reason != null && isCurrent(active, gen) && !mutable.value.sessionUnavailable && !mutable.value.serverChecked) {
            mutable.update { it.copy(message = reason) }
        }
    }

    /** Minutes of work can be stopped. What is done stays (installed keys are kept). */
    fun stopPreparation(reason: String? = PREPARATION_STOPPED) {
        val job = preparationJob ?: return
        preparationStopReason = reason
        mutable.update { it.copy(preparation = it.preparation?.copy(stopping = true, inBackground = false)) }
        job.cancel()
    }

    /** The foreground service is running: the session may promise that the work goes on. */
    fun preparationRunsAsService(running: Boolean) =
        mutable.update { it.copy(preparation = it.preparation?.copy(inBackground = running && !it.preparation.stopping)) }

    /** Returns whether the server lacked this device's key, so the preparation did real work. */
    private suspend fun prepareDevice(): Boolean {
        val session = requireSession()
        val room = mutable.value.room
        if (room?.currentMember?.approved != true) return false
        attemptedPreparation = true
        val hadKeyOnServer = room.currentMember?.keyReady == true
        stage(SetupStage.INTEGRITY)
        // Kept even if the preparation is stopped while loading: the load cannot be interrupted, and a
        // result dropped by the cancel would leave its native sessions open for good.
        // Assigned inside: a cancelled caller would drop the returned value on the way back.
        val local = pipeline ?: withContext(Dispatchers.IO + NonCancellable) {
            pipeline ?: OnDeviceFacePipeline.load(application).also { pipeline = it }
        }
        // Each step checks whether the preparation was stopped (`stopPreparation`).
        currentCoroutineContext().ensureActive()
        stage(SetupStage.KEYS)
        if (!mutable.value.keysReady) {
            val started = SystemClock.elapsedRealtime()
            io { repository.prepareKeys(session) { ensureActive() } }
            store.keyGenerationMillis = SystemClock.elapsedRealtime() - started
            mutable.update { if (it.activeSession?.id == session.id) it.copy(keysReady = true) else it }
        }
        currentCoroutineContext().ensureActive()
        stage(SetupStage.MODELS)
        val capture = mutable.value.capture ?: FaceCapture(local,
            isEnabled = { mutable.value.phase == Phase.Positioning },
            // The interruption is no longer news once the person is back in position.
            onProgress = { progress -> mutable.update { it.copy(progress = progress, captureInterrupted = it.captureInterrupted && progress.fraction == 0f) } },
            onCaptured = ::captured,
            onError = { error -> scope.launch { cameraError(error) } },
        )
        mutable.update { it.copy(modelsReady = true, capture = capture) }
        currentCoroutineContext().ensureActive()
        stage(SetupStage.REGISTRATION)
        var uploaded = false
        io {
            val verified = repository.connect(session) { sent, total ->
                ensureActive()
                uploaded = true
                // Checked on every chunk: started away from Varco, the upload gets the service once it is back.
                if (uploadNeedsService && foreground) {
                    uploadNeedsService = false
                    serviceOnReturn = false
                    PreparationService.start(application)
                }
                reportUpload(sent, total)
            }
            // Recorded here, on the I/O thread: a stop that lands while the server verifies the last
            // bytes would otherwise drop this result on the way back, after the key was accepted.
            mutable.update { if (it.activeSession?.id == session.id) it.copy(serverChecked = true) else it }
            verified
        }
        // The key is verified; a last refresh that fails is left to polling, unless the session ended.
        try {
            fetchRoom()
        } catch (error: CancellationException) {
            throw error
        } catch (error: Throwable) {
            if (handleSessionFailure(error)) throw CancellationException("Sessione terminata")
        }
        return !hadKeyOnServer || uploaded
    }

    private fun stage(stage: SetupStage) {
        uploadProgress.value = null
        mutable.update { it.copy(preparation = it.preparation?.copy(stage = stage, stageStartedAt = SystemClock.elapsedRealtime())) }
    }

    /** At most every 500 ms, from the upload thread. */
    private fun reportUpload(sent: Long, total: Long) {
        val now = SystemClock.elapsedRealtime()
        if (sent < total && now - lastUploadReport < 500) return
        lastUploadReport = now
        uploadProgress.update { UploadProgress(sent, total, it?.startedAt ?: now) }
    }

    /** How long key generation took last time, so the notification can pace that step. */
    val expectedKeyGenerationMillis get() = store.keyGenerationMillis.takeIf { it > 0 } ?: 90_000L

    // Internals

    private suspend fun activate(session: SessionCredentials, room: RoomSnapshot?) {
        // The switch happens only once the session is saved: a save that fails (full disk, Keystore)
        // leaves the open session as it was, and the form that asked shows the error.
        val before = generation
        val (hasKeys, saved) = io {
            store.saveSession(session)
            // Cancelled meanwhile (the save cannot be interrupted): it is not the session to reopen at launch.
            if (generation != before) {
                if (store.activeSession()?.id == session.id) store.clearActive()
                throw CancellationException("Sessione cambiata")
            }
            repository.hasKeys(session) to store.savedSessions().filter { it.id !in forgetting }
        }
        generation++
        attemptedPreparation = false
        mutable.update {
            it.copy(activeSession = session, room = room, sessionUnavailable = false, unavailableReason = null, phase = Phase.Session,
                keysReady = hasKeys, serverChecked = false, notice = null, message = null, creatingInvite = false, inviteAwaited = false, invitation = null, inviteError = null, keyInfo = null, serverKeyStatus = null,
                serverKeyError = null, sessionReadError = null, syncError = null, hiddenIdentities = emptySet(), hiddenMembers = emptySet(),
                approving = emptySet(), savedSessions = saved, refreshing = false,
                // Another session's failed action or registration is not this one's to report.
                actionFailure = null, enrolledName = null)
        }
        polling?.cancel()
        polling = null
        if (foreground) startPolling()
    }

    /** A strict read inside an operation: failures go to the caller. */
    private suspend fun fetchRoom() {
        val active = requireSession()
        check(!mutable.value.sessionUnavailable) { UNAVAILABLE_MESSAGE }
        val gen = generation
        val snapshot = io { api(active).snapshot() }
        if (!isCurrent(active, gen) || mutable.value.sessionUnavailable) throw CancellationException("Sessione cambiata")
        if (snapshot.closed) {
            markUnavailable(CLOSED_REASON)
            error(UNAVAILABLE_MESSAGE)
        }
        // A stale read never replaces a newer gallery (an enrollment that just landed).
        if (snapshot.galleryVersion < (mutable.value.room?.galleryVersion ?: -1)) return
        applySnapshot(snapshot, active)
    }

    private fun applySnapshot(snapshot: RoomSnapshot, active: SessionCredentials) {
        val previous = mutable.value.room
        mutable.update {
            // A read error, or a failed opening (no room yet), is over once the session loads.
            val stale = it.message == it.sessionReadError || it.room == null
            val invitation = it.invitation?.let { shown ->
                val joined = (snapshot.members + snapshot.pending).any { member -> member.memberId !in shown.knownMembers }
                if (!shown.used && joined) shown.copy(used = true) else shown
            }
            it.copy(room = snapshot, sessionReadError = null, message = if (stale) null else it.message,
                syncError = if (snapshot.ready) null else it.syncError, invitation = invitation)
        }
        // «Tocca Completa preparazione» once that button is gone (the device turned out ready).
        mutable.update { if (it.message == PREPARATION_STOPPED && !it.needsPreparation) it.copy(message = null) else it }
        if (active.expiresAt == null && snapshot.expiresAt != null) {
            // Sessions saved by older builds learn their expiry on the next read.
            val updated = active.copy(expiresAt = snapshot.expiresAt)
            scope.launch(Dispatchers.IO) { runCatching { store.updateSession(updated) } }
            mutable.update { if (it.activeSession?.id == updated.id) it.copy(activeSession = updated) else it }
        }
        val keeping = snapshot.gallery.map { it.identityId }.toSet() + listOfNotNull(mutable.value.enrollmentIdentityId)
        scope.launch(Dispatchers.IO) { portraits.prune(snapshot.roomId, keeping) }
        noteChanges(previous, snapshot)
    }

    /** What changed on the server that the person did not do here: their approval, new requests. */
    private fun noteChanges(previous: RoomSnapshot?, snapshot: RoomSnapshot) {
        if (previous == null || previous.roomId != snapshot.roomId) return
        if (previous.currentMember?.approved == false && snapshot.currentMember?.approved == true) {
            notice("Accesso approvato", success = true)
        }
        if (snapshot.role == "host") {
            val known = previous.pending.map { it.memberId }.toSet()
            snapshot.pending.firstOrNull { it.memberId !in known }?.let { notice("Richiesta di accesso da «${it.deviceName}»") }
        }
    }

    private fun notice(text: String, success: Boolean = false) = mutable.update { it.copy(notice = Notice(text, success)) }

    /**
     * A host change shown on its own row. `false` means the server refused; with [notFoundIsDone]
     * an item already gone counts as done.
     */
    private suspend fun updateRoomQuietly(
        notFound: ServerErrorCode,
        notFoundIsDone: Boolean = true,
        failure: String,
        request: (SessionService) -> RoomSnapshot,
    ): Boolean {
        val current = mutable.value
        val active = current.activeSession ?: return false
        if (!current.isHost || current.sessionUnavailable) return false
        val gen = generation
        return try {
            val snapshot = io { request(api(active)) }
            if (!isCurrent(active, gen)) return false
            if (snapshot.galleryVersion >= (mutable.value.room?.galleryVersion ?: -1)) applySnapshot(snapshot, active)
            lastHostAction = SystemClock.elapsedRealtime()
            true
        } catch (error: CancellationException) {
            throw error
        } catch (error: Throwable) {
            if (!isCurrent(active, gen)) return false
            keyLostOnServer(error)
            if ((error as? ServerException)?.code == notFound.code) {
                refreshSession()
                // The refresh can take a while: another session opened meanwhile is not told.
                if (!isCurrent(active, gen)) return false
                if (!notFoundIsDone) mutable.update { it.copy(actionFailure = ActionFailure(failure, "La richiesta non è più attiva.")) }
                return notFoundIsDone
            }
            if (handleSessionFailure(error)) return false
            mutable.update { it.copy(actionFailure = ActionFailure(failure, describe(error))) }
            false
        }
    }

    /**
     * Only a rejection of this device's session ends it. The code tells it apart from other 401/410
     * answers, such as an expired invitation while joining; older servers send no code.
     */
    private fun handleSessionFailure(error: Throwable): Boolean {
        val server = error as? ServerException ?: return false
        if (mutable.value.activeSession == null || (server.status != 401 && server.status != 410)) return false
        if (server.code != null && server.code !in setOf("session_ended", "unauthorized")) return false
        markUnavailable(if (server.status == 410) "La sessione è stata chiusa oppure questo dispositivo è stato rimosso."
            else "Il server non riconosce più questa sessione: è terminata da tempo o il server è stato reinizializzato.")
        return true
    }

    private fun markUnavailable(reason: String) {
        stopPreparation(null)
        captureJob?.cancel()
        captureToken++
        mutable.value.capture?.reset()
        polling?.cancel()
        polling = null
        store.clearActive()
        mutable.update {
            it.copy(sessionUnavailable = true, unavailableReason = reason, room = null, phase = Phase.Session, invitation = null,
                enrollmentName = null, enrollmentIdentityId = null, sessionReadError = null, message = null)
        }
    }

    private fun isCurrent(active: SessionCredentials, gen: Int) =
        generation == gen && mutable.value.activeSession?.id == active.id

    private fun requireSession() = checkNotNull(mutable.value.activeSession) { "Apri una sessione per continuare." }

    private fun api(session: SessionCredentials) = SessionService(session.address, session.memberToken)

    /**
     * One short user-visible request at a time; failures become the screen's message. A request from
     * a previous session never changes the current screen.
     */
    private fun operation(
        activatesSession: Boolean = false,
        fromForm: Boolean = false,
        /** An action with its own title: a failure is a dialog that says what failed, not a banner. */
        failureTitle: String? = null,
        onSuccess: (() -> Unit)? = null,
        block: suspend () -> Unit,
    ): Job? {
        val current = mutable.value
        // A new session waits for the preparation of the open one, which writes that session's keys.
        if (operationJob != null || current.phase.isCapture || (activatesSession && preparationJob != null) ||
            (!activatesSession && current.sessionUnavailable)) return null
        val initial = generation
        mutable.update {
            if (fromForm) it.copy(busy = true, formBusy = true, formError = null)
            else it.copy(busy = true, formBusy = false, message = null, sessionReadError = null)
        }
        lateinit var job: Job
        job = scope.launch(start = kotlinx.coroutines.CoroutineStart.LAZY) {
            var succeeded = false
            try {
                block()
                succeeded = true
            } catch (error: CancellationException) {
                // Cancelled, or the session changed meanwhile.
            } catch (error: Throwable) {
                // A blocking request finishes with its own error even after a cancel (Annulla while
                // opening): it belongs to nothing on screen any more.
                if (!isActive) return@launch
                // A form's failure before any switch stays with the form, whatever the open session's state.
                if (fromForm && generation == initial) {
                    mutable.update { it.copy(formError = describe(error)) }
                } else if ((activatesSession || generation == initial) && !mutable.value.sessionUnavailable) {
                    // Opening failed after switching, or a request of this session: it may have ended.
                    val ended = (!activatesSession || generation != initial) && handleSessionFailure(error)
                    if (!ended && failureTitle != null) mutable.update { it.copy(actionFailure = ActionFailure(failureTitle, describe(error))) }
                    else if (!ended) mutable.update { it.copy(message = describe(error)) }
                }
            } finally {
                if (operationJob === job) {
                    operationJob = null
                    mutable.update { it.copy(busy = false, formBusy = false) }
                }
                // The session reopened at launch failed before opening: the sessions, not the spinner.
                mutable.update { if (it.phase == Phase.Starting) it.copy(phase = if (it.activeSession != null) Phase.Session else Phase.Setup) else it }
            }
            if (succeeded && operationJob == null && isActive) onSuccess?.invoke()
        }
        operationJob = job
        job.start()
        return job
    }

    private suspend fun <T> io(block: suspend CoroutineScope.() -> T): T = withContext(Dispatchers.IO, block)

    private fun stageMessage(stage: RecognitionStage) = when (stage) {
        RecognitionStage.DEVICE -> "Elaborazione del volto sul dispositivo"
        RecognitionStage.ENCRYPTION -> "Preparazione della richiesta cifrata"
        RecognitionStage.SERVER -> "Elaborazione cifrata sul server"
        RecognitionStage.RESULT -> "Decifratura dell’esito sul dispositivo"
    }

    /** Messages are rendered only locally. Never log inputs, embeddings, keys or bearer tokens. */
    fun describe(error: Throwable): String = if (localNetworkRefused(error)) LOCAL_NETWORK_REFUSED else when (error) {
        is ServerException -> error.describe(mutable.value.technicalDetails)
        is UnsatisfiedLinkError -> "Il core del dispositivo non è disponibile in questa build."
        is java.net.UnknownHostException -> if (offline()) "Nessuna connessione a Internet. Controlla Wi‑Fi o dati cellulare."
            else "Server non trovato. Controlla l’indirizzo."
        is java.net.ConnectException -> if (offline()) "Nessuna connessione a Internet. Controlla Wi‑Fi o dati cellulare."
            else "Il server non accetta connessioni: potrebbe essere spento."
        is java.net.SocketTimeoutException -> "Il server non ha risposto in tempo."
        // Only a certificate the device rejects is about the certificate; a handshake the network cut
        // short, like any other TLS error, is a connection that dropped.
        is javax.net.ssl.SSLException, is java.security.cert.CertificateException -> if (certificateRejected(error))
            "Connessione sicura non riuscita: il certificato del server non è valido." else "La connessione si è interrotta."
        is java.net.SocketException, is java.io.EOFException -> "La connessione si è interrotta."
        is OutOfMemoryError -> "Memoria insufficiente sul dispositivo per questa operazione."
        // A body that is not JSON (a captive portal, a proxy page): never the parser's English text.
        is org.json.JSONException -> "Il server ha risposto in modo non valido."
        is CameraUnavailableException -> error.message.orEmpty()
        // The Rust core's errors carry English details: Italian per kind, the detail only among technical details.
        is uniffi.varco_client.InternalException -> "Errore interno nel core del dispositivo. Riprova; se succede ancora, riavvia Varco."
        is MobileException -> coreMessage(error) + if (mutable.value.technicalDetails) " (${error.message})" else ""
        is ai.onnxruntime.OrtException -> "I modelli di riconoscimento non si caricano su questo dispositivo. Riavvia Varco; se succede ancora, aggiornalo."
        // Any other I/O error never reaches the person as the platform's English text.
        is java.net.ProtocolException -> "La connessione si è interrotta."
        is java.io.FileNotFoundException -> "Un file di Varco su questo dispositivo non è leggibile. Riprova; se succede ancora, esci dalla sessione e unisciti di nuovo."
        is java.io.IOException -> if (error.message.orEmpty().let { "ENOSPC" in it || "No space" in it }) "Spazio insufficiente sul dispositivo: libera spazio."
            // The rest comes from HTTP (for example «unexpected end of stream»): a connection that dropped.
            else "La connessione si è interrotta."
        else -> error.message?.take(220)?.takeIf { it.isNotBlank() } ?: "Non riesco a completare l’operazione."
    }

    /** As the iOS CoreBridge: what the person can do, per kind of core failure. */
    private fun coreMessage(error: MobileException): String = when (error) {
        is MobileException.Storage -> if (error.message.orEmpty().let { "os error 28" in it || "No space" in it })
            "Spazio insufficiente sul dispositivo per le chiavi (circa 300 MB). Libera spazio e riprova."
            else "Non è possibile leggere o scrivere le chiavi su questo dispositivo. La configurazione esistente è stata conservata."
        is MobileException.Protocol -> "La configurazione del server non è compatibile con questo dispositivo. Aggiorna Varco o chiedi all’host un nuovo invito."
        is MobileException.InvalidInput -> "Non riesco a preparare una richiesta valida da queste immagini. Riprova inquadrando il volto."
        // Raised by local key work as well as by decoding the server's answer.
        is MobileException.Crypto -> "Un’operazione crittografica non è riuscita. Riprova; se succede ancora, esci dalla sessione e unisciti di nuovo."
        is MobileException.State -> "Le chiavi non sono compatibili con la configurazione di Varco."
    }

    /** Android 17 refuses a socket to the local network without ACCESS_LOCAL_NETWORK (EPERM). */
    private fun localNetworkRefused(error: Throwable): Boolean = android.os.Build.VERSION.SDK_INT >= 37 &&
        // EPERM also comes from Data Saver or a firewall: the local network only while it is not allowed.
        androidx.core.content.ContextCompat.checkSelfPermission(application, android.Manifest.permission.ACCESS_LOCAL_NETWORK) !=
            android.content.pm.PackageManager.PERMISSION_GRANTED &&
        generateSequence(error) { it.cause }.take(8).any {
            it is java.net.SocketException && it.message.orEmpty().let { text -> "EPERM" in text || "Operation not permitted" in text }
        }

    private fun certificateRejected(error: Throwable): Boolean =
        generateSequence(error) { it.cause }.take(8).any {
            it is javax.net.ssl.SSLPeerUnverifiedException || it is java.security.cert.CertificateException ||
                it is java.security.cert.CertPathValidatorException
        }

    private fun offline(): Boolean {
        val connectivity = application.getSystemService(ConnectivityManager::class.java) ?: return false
        // Never a reason to fail while describing a failure.
        return runCatching { connectivity.activeNetwork == null }.getOrDefault(false)
    }

    companion object {
        const val PREPARATION_STOPPED = "Preparazione interrotta. Tocca «Completa preparazione» per riprenderla."
        const val UNAVAILABLE_MESSAGE = "Questa sessione non è più disponibile. Creane una nuova o usa un nuovo invito."
        private const val CLOSED_REASON = "L’host ha chiuso la sessione, oppure è scaduta."
        private const val RETRIES_ON_ITS_OWN = " Varco riprova da solo ogni pochi secondi."
        private const val LOCAL_NETWORK_REFUSED = "Il server è sulla rete locale e Varco non ha il permesso di raggiungerla. " +
            "Consentilo nelle impostazioni dell’app Varco, alla voce Autorizzazioni."

        /** The name the user gave the device, else the model, e.g. «Pixel 9 Pro». */
        fun defaultDeviceName(context: android.content.Context): String =
            android.provider.Settings.Global.getString(context.contentResolver, android.provider.Settings.Global.DEVICE_NAME)
                ?.takeIf { it.isNotBlank() && !it.startsWith("sdk_") }
                ?: Build.MODEL.takeIf { it.isNotBlank() && !it.startsWith("sdk_") } ?: "Android"

        /** Case- and accent-insensitive search, so «jose» finds «José». */
        fun matches(name: String, query: String): Boolean {
            fun fold(text: String) = Normalizer.normalize(text, Normalizer.Form.NFD)
                .replace(Regex("\\p{Mn}+"), "").lowercase()
            return fold(name).contains(fold(query.trim()))
        }
    }
}
