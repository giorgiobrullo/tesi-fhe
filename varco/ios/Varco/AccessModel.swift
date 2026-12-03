import AVFoundation
import BackgroundTasks
import Foundation
import SwiftUI
import UIKit

struct AccessOutcome {
    let authorized: Bool
    let identity: String?
    let code: UInt32
    var exchange: ExchangeStats? = nil
    /// The TrueDepth check over the capture (`FaceDepth`); nil without a TrueDepth camera.
    var faceDepth: FaceDepthSummary? = nil
}

/// What travelled over the network for one recognition, for the technical details view.
struct ExchangeStats {
    let sentBytes: Int
    let receivedBytes: Int
    let galleryRevision: UInt64
    /// The first bytes of the encrypted request: all the server ever receives of the face.
    var ciphertextPrefix = Data()
    /// Evaluation time and bootstraps reported by the server in its response headers.
    var serverMilliseconds: Double? = nil
    var bootstraps: Int? = nil
}

/// The last recognition of a session, for the cryptography details screen.
struct SessionExchange {
    let sessionID: String
    let outcome: AccessOutcome
    let date: Date
}

/// Bytes of the evaluation key sent so far, while it uploads.
struct KeyUploadProgress: Equatable {
    let sent: Int64
    let total: Int64
    var startedAt: Date = .now
    var fraction: Double { total > 0 ? min(1, Double(sent) / Double(total)) : 0 }

    /// Seconds left at the average rate so far; nil until there is enough to estimate from.
    func remaining(at now: Date) -> TimeInterval? {
        let elapsed = now.timeIntervalSince(startedAt)
        guard elapsed >= 3, fraction >= 0.02, sent < total else { return nil }
        return Double(total - sent) / (Double(sent) / elapsed)
    }
}

/// The key upload's progress in its own object: a hundred or more updates during a transfer
/// redraw only the progress row, not every view that observes `AccessModel`.
@MainActor final class KeyUploadMonitor: ObservableObject {
    @Published fileprivate(set) var progress: KeyUploadProgress?
}

/// What the server reports about this device's evaluator (`GET /stato`).
struct ServerKeyStatus {
    let fingerprint: String?
    let enrolled: Int
    let epoch: Int?
    let revision: Int?
}

@MainActor
final class AccessModel: ObservableObject {
    enum Phase {
        case starting
        case setup
        case session
        case positioning
        case processing(String)
        case outcome(AccessOutcome)
        case failure(String)
    }

    enum SetupStage: Int, CaseIterable {
        case integrity, keys, models, registration
        var title: String {
            switch self {
            case .integrity: return "Verifica dei modelli"
            case .models: return "Preparazione del riconoscimento"
            case .keys: return "Preparazione delle chiavi"
            case .registration: return "Collegamento del dispositivo"
            }
        }
    }
    @Published private(set) var setupStage: SetupStage? {
        didSet { if setupStage != oldValue { setupStageStartedAt = setupStage == nil ? nil : .now } }
    }
    /// When the current stage began, for the elapsed time on long steps.
    @Published private(set) var setupStageStartedAt: Date?
    /// Session preparation runs beside the session instead of as a busy state, so the host can
    /// still invite and approve devices while keys are made and uploaded (HIG Loading).
    @Published private(set) var preparingDevice = false { didSet { updateIdleTimer() } }
    /// iOS accepted the preparation as continued background processing, so leaving the app is fine.
    @Published private(set) var preparationContinuesInBackground = false { didSet { updateIdleTimer() } }
    /// Opening a saved session (up to a request timeout), so the loading screen can cancel it.
    private var openingTask: Task<Void, Never>?
    /// How long key generation last took on this device, for the system progress indicator.
    private static let keyGenerationSecondsKey = "keyGenerationSeconds"
    /// The running preparation, so the person, the system indicator or a closed session can stop it.
    private var preparationWork: Task<Bool, Error>?
    /// Why the running preparation was stopped, shown once it has ended.
    private var preparationStopReason: String?
    /// A one-shot confirmation for the session screen, such as «Dispositivo pronto».
    @Published private(set) var sessionNotice: String?
    @Published private(set) var phase: Phase = .starting {
        didSet { updateIdleTimer() }
    }
    /// A host action that failed (approve, reject, remove, invite), shown as an alert where the
    /// person acted rather than as a message at the top of the list.
    @Published var actionFailure: ActionFailure?
    /// The invite shown beside the session. It lives here because the inspector that shows it is
    /// attached outside the navigation stack (`InviteInspector`).
    @Published var showingInvite = false
    /// Why the open session can no longer be used, for its unavailable screen.
    @Published private(set) var sessionUnavailableReason = ""
    @Published private(set) var progress = CaptureProgress(fraction: 0, message: "Porta il volto nell’ovale", facePresent: false)
    @Published private(set) var keysReady = false
    @Published private(set) var modelsReady = false
    @Published private(set) var serverReady = false
    @Published private(set) var cameraReady = false
    @Published private(set) var setupBusy = false { didSet { updateIdleTimer() } }
    @Published private(set) var privacyCover = false
    @Published private(set) var setupMessage: String?
    /// A completed step reported in Settings; problems stay in `setupMessage`.
    @Published private(set) var setupNotice: String?
    @Published var showingSettings = false
    /// A form sheet is open (new session, join, enrollment): the menu bar's commands must not
    /// stack another sheet or the capture on it (HIG Sheets: one at a time).
    @Published var formSheetOpen = false
    /// A capture already taken was dropped when the app left the foreground; explained once.
    @Published var captureInterrupted = false
    @Published private(set) var activeSession: SessionCredentials?
    @Published private(set) var sessionUnavailable = false
    @Published private(set) var room: RoomSnapshot?
    @Published private(set) var sessionInviteURL: URL?
    @Published private(set) var sessionInviteExpiry: Date?
    @Published private(set) var enrollmentDisplayName: String?
    /// Name of the face just enrolled, a one-shot confirmation separate from `setupMessage`.
    @Published private(set) var enrolledName: String?
    @Published private(set) var lastExchange: SessionExchange?
    /// Set only while the evaluation key uploads, for a determinate progress bar.
    let keyUploadMonitor = KeyUploadMonitor()
    var keyUpload: KeyUploadProgress? { keyUploadMonitor.progress }
    @Published var creationCode = ""
    @Published private(set) var serviceCapabilities: ServiceCapabilities?
    @Published private(set) var capabilitiesError: String?
    @Published private(set) var loadingCapabilities = false
    private var enrollmentIdentityId: String?
    /// The enrollment replaces a face already in the gallery («Registra di nuovo»).
    var isReenrolling: Bool {
        guard let id = enrollmentIdentityId else { return false }
        return room?.gallery.contains { $0.identityId == id } == true
    }
    private var attemptedSessionPreparation = false
    /// The open session was created, joined or opened by the person in this run, not reopened by
    /// itself at launch: only then may a preparation that starts on approval go on in the background.
    private var sessionOpenedByPerson = false
    /// The server's evaluator no longer holds this device's key (its workers restarted), although
    /// the room still lists the key as received: the device must prepare again.
    @Published private(set) var keyLostOnServer = false
    /// When `/stato` last asked the server to bring this device's evaluator in line with the room.
    private var lastSyncNudge: Date?
    /// Bumped when a host action's answer is applied. Approving or removing a device does not
    /// change the gallery version, so only this tells a poll sent before it from a fresh one.
    private var hostActionSerial: UInt64 = 0
    /// The snapshot request in flight, shared by the 4 s poll and a pull to refresh.
    private var refreshTask: Task<Void, Never>?
    private var sessionGeneration: UInt64 = 0
    private var sessionReadErrorMessage: String?
    var isHost: Bool { room?.role == "host" }
    /// The server holds this device's evaluation key, as far as the app knows.
    var keyOnServer: Bool { room?.currentMember?.keyReady == true && !keyLostOnServer }
    /// The session reopened at launch: the last one open, unless it has expired meanwhile.
    var sessionToReopen: SessionCredentials? {
        SessionStore.active().flatMap { ($0.expiresAt ?? .infinity) > Date().timeIntervalSince1970 ? $0 : nil }
    }

    /// The recent sessions that can still be opened. One that expires while Varco is open leaves
    /// the list at once, before `pruneRecentSessions` deletes it.
    var savedSessions: [SessionCredentials] {
        let now = Date().timeIntervalSince1970
        return SessionStore.saved().filter { $0.id == activeSession?.id || ($0.expiresAt ?? .infinity) > now }
    }
    private var canCapture: Bool {
        !sessionUnavailable && keysReady && modelsReady
            && (serverReady || (enrollmentDisplayName != nil && isHost))
    }
    @Published var serverAddress = UserDefaults.standard.string(forKey: "serverAddress")
        ?? (Bundle.main.object(forInfoDictionaryKey: "VarcoServiceURL") as? String)
        ?? "https://varco.giorgiobrullo.dev" {
        didSet { if oldValue != serverAddress { serverReady = false } }
    }
    @Published var serverToken = TokenStore.load() {
        didSet { if oldValue != serverToken { serverReady = false } }
    }

    let camera = CameraController()
    private var storage = KeyStorage()
    private let core = CoreBridge()
    private let embedding = LocalEmbeddingEngine()
    private var verificationTask: Task<Void, Never>?
    private var started = false
    private var suspended = false
    private var startingCamera = false

    var isProcessing: Bool {
        if case .processing = phase { return true }
        return false
    }

    /// The full-screen capture, Settings or a form sheet is up. The menu bar and the Pencil palette
    /// then can't act on the screens underneath (HIG The menu bar: disable what isn't actionable).
    var presentsModal: Bool {
        if showingSettings || formSheetOpen { return true }
        switch phase {
        case .positioning, .processing, .outcome, .failure: return true
        default: return false
        }
    }

    var isConfigured: Bool { keysReady && modelsReady && serverReady }

    func start() async {
        guard !started else { return }
        started = true
        SessionStore.upgradeAccessibility()
        camera.onProgress = { [weak self] progress in
            Task { @MainActor in
                guard let self, !self.suspended, !self.showingSettings else { return }
                if case .positioning = self.phase {
                    self.progress = progress
                    if progress.fraction > 0 { self.captureInterrupted = false }
                }
            }
        }
        camera.onCapture = { [weak self] capture in
            Task { @MainActor in self?.verify(capture) }
        }
        camera.onError = { [weak self] error in
            Task { @MainActor in
                guard let self, !self.suspended, !self.showingSettings else { return }
                guard case .positioning = self.phase else { return }
                self.cameraReady = false
                self.phase = .failure(error.userMessage)
            }
        }
        // Sessions past their expiry are deleted with their keys before anything is shown: the
        // recent list, which otherwise prunes them, never appears when they were the only ones.
        await pruneRecentSessions(checkingServer: false)
        do {
            if let saved = sessionToReopen {
                await reopenSession(saved, personAsked: false)
                return
            }
            try await storage.prepare()
            try await loadKeys()
            if keysReady { try await loadModels() }
            if keysReady && modelsReady && !serverAddress.isEmpty && !serverToken.isEmpty {
                // Reconnection only reads state. It does not upload a large key automatically.
                try await connect(uploadWhenMissing: false)
            }
            phase = isConfigured ? .positioning : .setup
            if isConfigured { await startCamera() }
        } catch {
            setupMessage = error.userMessage
            phase = activeSession == nil ? .setup : .session
        }
    }

    private func loadKeys() async throws {
        guard await storage.hasKeys() else { keysReady = false; return }
        try await core.load(directory: storage.keys)
        keysReady = true
    }

    private func modelDirectory() async -> URL? {
        let local = await storage.models
        if FileManager.default.fileExists(atPath: local.appendingPathComponent("manifest.json").path) {
            return local
        }
        if let resources = Bundle.main.resourceURL,
           FileManager.default.fileExists(atPath: resources.appendingPathComponent("Models/manifest.json").path) {
            return resources.appendingPathComponent("Models", isDirectory: true)
        }
        return nil
    }

    private func loadModels() async throws {
        guard let directory = await modelDirectory() else { modelsReady = false; return }
        try await embedding.load(directory: directory)
        modelsReady = true
    }

    private func readServerState(_ gateway: Gateway) async throws -> [String: Any] {
        let data = try await gateway.status()
        guard let state = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let hasKey = state["chiave"] as? Bool else { throw ClientFailure.invalidResponse }
        if hasKey {
            guard let hash = state["chiave_sha256"] as? String,
                  hash.count == 64, hash.allSatisfy({ $0.isHexDigit }) else {
                throw ClientFailure.invalidResponse
            }
        } else if let hash = state["chiave_sha256"] as? String, !hash.isEmpty {
            throw ClientFailure.invalidResponse
        }
        return state
    }

    @discardableResult
    private func connect(uploadWhenMissing: Bool, using suppliedGateway: Gateway? = nil,
                         requireGallery: Bool = true) async throws -> Bool {
        guard !sessionUnavailable else { throw ClientFailure.transport(unavailableSessionMessage) }
        guard keysReady else { throw ClientFailure.keysMissing }
        let gateway = try suppliedGateway ?? Gateway(address: serverAddress, token: serverToken)
        let info = try await core.keyInfo()
        var state = try await readServerState(gateway)
        if (state["chiave_sha256"] as? String) != info.evaluationKeySha256 {
            guard state["chiave"] as? Bool == false, uploadWhenMissing else {
                throw ClientFailure.transport("Il server ha una chiave diversa da quella di questo dispositivo. Esci dalla sessione e unisciti di nuovo con un nuovo invito.")
            }
            // A session preparation shows its stage row instead of a status message.
            if !preparingDevice { setupMessage = "Collegamento del dispositivo…" }
            let monitor = keyUploadMonitor
            monitor.progress = KeyUploadProgress(sent: 0, total: Int64(clamping: info.evaluationKeyBytes))
            defer { monitor.progress = nil }
            let throttle = ProgressThrottle()
            try await gateway.uploadEvaluationKey(from: URL(fileURLWithPath: info.evaluationKeyPath)) { sent, total in
                guard throttle.shouldReport(sent: sent, total: total) else { return }
                Task { @MainActor in
                    // Late callbacks after the upload ended, or out of order, are dropped.
                    guard let current = monitor.progress, current.sent <= sent else { return }
                    monitor.progress = KeyUploadProgress(sent: sent, total: total, startedAt: current.startedAt)
                }
            }
            state = try await readServerState(gateway)
        }
        guard state["chiave"] as? Bool == true,
              state["chiave_sha256"] as? String == info.evaluationKeySha256 else {
            throw ClientFailure.invalidResponse
        }
        keyLostOnServer = false
        let recognitionReady = (state["iscritti"] as? Int ?? 0) > 0
            && state["execution_mode"] is String
        if requireGallery && !recognitionReady {
            throw ClientFailure.transport(Self.serverNotReadyMessage)
        }
        // The full cryptographic contract remains enforced by prepareRequest.
        serverReady = recognitionReady
        return recognitionReady
    }

    private func prepareNewKeys() async throws {
        let incoming = try await storage.newKeyGenerationDirectory()
        do {
            _ = try await core.generate(directory: incoming)
            // Stopped meanwhile: the new keys are discarded below, never half committed.
            try Task.checkCancellation()
            try await core.validate(directory: incoming)
            try await storage.commitKeys(from: incoming)
            try await core.load(directory: storage.keys)
            keysReady = true
        } catch {
            await storage.discard(incoming)
            throw error
        }
    }

    /// The file picker failed before any file reached the app.
    func reportImportFailure(_ error: Error) {
        guard !error.isCancellation else { return }
        setupMessage = error.userMessage
    }

    func importModels(_ files: [URL]) async {
        guard !setupBusy else { return }
        setupBusy = true
        setupMessage = "Controllo dei modelli per l’elaborazione locale…"
        setupNotice = nil
        defer { setupBusy = false }
        do {
            try await storage.importModels(files)
            try await loadModels()
            setupMessage = nil
            setupNotice = "Modelli pronti per l’elaborazione sul dispositivo."
            phase = isConfigured ? .positioning : .setup
        } catch { setupMessage = error.userMessage }
    }

    func acknowledgeEnrollment() { enrolledName = nil }
    func acknowledgeSessionNotice() { sessionNotice = nil }

    /// Sizes and fingerprints of this device's keys, when they are loaded.
    func keyInfo() async -> KeyInfo? { try? await core.keyInfo() }

    /// Reads the evaluator state for this device: the fingerprint the server computed for the
    /// evaluation key it received, and the gallery it holds.
    func serverKeyStatus() async throws -> ServerKeyStatus {
        guard !sessionUnavailable else { throw ClientFailure.transport(unavailableSessionMessage) }
        let active = activeSession
        let generation = sessionGeneration
        let state = try await readServerState(Gateway(address: serverAddress, token: serverToken))
        if let active, isCurrentSession(active, generation: generation) { noteServerKey(state) }
        return ServerKeyStatus(fingerprint: state["chiave_sha256"] as? String, enrolled: state["iscritti"] as? Int ?? 0,
                               epoch: state["epoch"] as? Int, revision: state["revision"] as? Int)
    }

    func presentSettings() {
        verificationTask?.cancel()
        camera.pause()
        cameraReady = false
        showingSettings = true
    }

    /// Settings closed: its completion notices have been read.
    func settingsDismissed() {
        setupNotice = nil
        resumeCamera()
    }

    /// Inactive (app switcher, Control Center, a system alert): cover the screen and pause only the
    /// camera, so a running recognition finishes. Going to the background still calls `suspend()`.
    func coverWhileInactive() {
        // The first camera permission alert also makes the scene inactive. The capture screen stays
        // behind it, so the request is seen in context (HIG Privacy), not over «Varco in pausa».
        if startingCamera && AVCaptureDevice.authorizationStatus(for: .video) == .notDetermined { return }
        privacyCover = true
        // A start in flight (the permission alert makes the scene inactive) checks the cover itself.
        if case .positioning = phase, !startingCamera {
            camera.pause()
            cameraReady = false
        }
    }

    func resumeCamera() {
        suspended = false
        privacyCover = false
        // Back from Settings with the camera now allowed: the capture continues by itself,
        // since the permission screen offers no Retry.
        if case .failure(let message) = phase, message == ClientFailure.cameraDenied.errorDescription,
           AVCaptureDevice.authorizationStatus(for: .video) == .authorized {
            retryCapture()
            return
        }
        guard !showingSettings, !cameraReady, canCapture, !isProcessing, !setupBusy else { return }
        switch phase {
        case .starting, .setup, .positioning:
            phase = .positioning
            Task { await startCamera() }
        default: break
        }
    }

    /// Background: the camera stops, but the screen stays where it was (HIG Multitasking: return
    /// people to where they left off). A capture restarts on return with the same enrollment, an
    /// outcome stays on screen, and work past the face model finishes in the grace period.
    func suspend() {
        suspended = true
        privacyCover = true
        cameraReady = false
        camera.stop()
        switch phase {
        case .processing(let step) where step == ProcessingStep.face || step == ProcessingStep.enrollment:
            // The face model runs only in the foreground; the capture starts over on return,
            // and says so (HIG Feedback), since «Volto acquisito» had already been shown.
            verificationTask?.cancel()
            captureInterrupted = true
            phase = .positioning
        case .positioning, .processing, .outcome, .failure:
            break
        default:
            phase = activeSession != nil ? .session : (isConfigured ? .positioning : .setup)
        }
        progress = CaptureProgress(fraction: 0, message: "Porta il volto nell’ovale", facePresent: false)
    }

    /// Tries the same capture again: the same enrollment, or a new recognition.
    func retryCapture() {
        guard activeSession != nil else { retry(); return }
        verificationTask?.cancel()
        progress = CaptureProgress(fraction: 0, message: "Porta il volto nell’ovale", facePresent: false)
        if enrollmentDisplayName != nil, enrollmentIdentityId != nil,
           !sessionUnavailable, isHost, keysReady, modelsReady, !keyLostOnServer {
            phase = .positioning
            Task { await startCamera() }
        } else if !sessionUnavailable, room?.ready == true, isConfigured {
            startRecognition()
        } else {
            returnToSession()
        }
    }

    func retry() {
        if activeSession != nil { returnToSession(); return }
        verificationTask?.cancel()
        phase = isConfigured ? .positioning : .setup
        progress = CaptureProgress(fraction: 0, message: "Porta il volto nell’ovale", facePresent: false)
        if isConfigured { Task { await startCamera() } }
    }

    private func startCamera() async {
        guard !suspended, !showingSettings, canCapture, !startingCamera else { return }
        guard case .positioning = phase else { return }
        startingCamera = true
        progress = CaptureProgress(fraction: 0, message: "Porta il volto nell’ovale", facePresent: false)
        defer { startingCamera = false }
        do {
            try await camera.requestAccessAndStart()
            // Authorization can suspend the scene while the permission alert is open.
            // Do not leave a session running if this request finishes in the background
            // or after the user has opened settings.
            guard !suspended, !privacyCover, !showingSettings, case .positioning = phase else {
                camera.stop()
                cameraReady = false
                return
            }
            cameraReady = true
        } catch where error.isCancellation {
            // A stop overtook this start, for example the app went to the background while the
            // permission alert was open; the start asked on return was dropped meanwhile.
            cameraReady = false
            guard !suspended, !privacyCover, !showingSettings, case .positioning = phase else { return }
            Task { await startCamera() }
        } catch {
            cameraReady = false
            guard !suspended, !showingSettings, case .positioning = phase else { return }
            phase = .failure(error.userMessage)
        }
    }

    private func verify(_ capture: FaceCapture) {
        guard !suspended, !showingSettings, canCapture else { return }
        guard case .positioning = phase else { return }
        if let name = enrollmentDisplayName, let identityId = enrollmentIdentityId {
            enrollCapture(capture, identityId: identityId, name: name)
            return
        }
        phase = .processing(ProcessingStep.face)
        let sessionID = activeSession?.id
        let generation = sessionGeneration
        var frames = capture.frames
        let depth = capture.depth
        verificationTask = Task { [weak self] in
            guard let self else { return }
            let grace = BackgroundGrace("Riconoscimento")
            defer { grace.end() }
            var requestID: String?
            do {
                let batch = try await embedding.embed(frames)
                frames.removeAll(keepingCapacity: false)
                try Task.checkCancellation()
                phase = .processing(ProcessingStep.encryption)
                let gateway = try Gateway(address: serverAddress, token: serverToken)
                let status = try await gateway.status()
                // A key the server lost (its evaluator restarted) or a gallery emptied meanwhile:
                // neither is a server incompatible with this device.
                if let state = try? JSONSerialization.jsonObject(with: status) as? [String: Any] {
                    if state["chiave"] as? Bool == false {
                        throw GatewayHTTPError(statusCode: 409, message: ServerErrorCode.keyMissing.message,
                                               code: ServerErrorCode.keyMissing.rawValue)
                    }
                    if state["iscritti"] as? Int == 0 {
                        throw ClientFailure.transport(ServerErrorCode.galleryNotReady.message)
                    }
                }
                let prepared = try await core.prepare(embeddings: batch.raw,
                    frames: batch.frameCount, scale: batch.scale, status: status)
                requestID = prepared.requestId
                try Task.checkCancellation()
                phase = .processing(ProcessingStep.server)
                let response = try await gateway.evaluate(prepared.ciphertext)
                try Task.checkCancellation()
                phase = .processing(ProcessingStep.outcome)
                let result = try await core.finish(requestID: prepared.requestId,
                    body: response.data, headers: response.headers)
                requestID = nil
                try Task.checkCancellation()
                // Finished in the background: the outcome waits under the privacy cover.
                guard !showingSettings else { return }
                let outcome = AccessOutcome(authorized: result.authorized, identity: result.identity, code: result.code,
                    exchange: ExchangeStats(sentBytes: prepared.ciphertext.count, receivedBytes: response.data.count,
                                            galleryRevision: result.galleryRevision,
                                            ciphertextPrefix: prepared.ciphertext.prefix(48),
                                            serverMilliseconds: response.headers["x-tempo-ms"].flatMap(Double.init),
                                            bootstraps: response.headers["x-pbs"].flatMap(Int.init)),
                    faceDepth: depth)
                phase = .outcome(outcome)
                if let sessionID { lastExchange = SessionExchange(sessionID: sessionID, outcome: outcome, date: .now) }
                if result.authorized { UINotificationFeedbackGenerator().notificationOccurred(.success) }
                else { UINotificationFeedbackGenerator().notificationOccurred(.warning) }
            } catch {
                frames.removeAll(keepingCapacity: false)
                if let requestID { await core.cancel(requestID: requestID) }
                guard activeSession?.id == sessionID, sessionGeneration == generation else { return }
                if sessionID != nil { noteKeyMissing(error) }
                if let sessionID, handleSessionFailure(error, sessionID: sessionID, generation: generation) { return }
                // Closing the capture or going to the background already chose the screen.
                guard case .processing = phase else { return }
                if Task.isCancelled || showingSettings {
                    if activeSession != nil { phase = .session }
                    else {
                        phase = isConfigured ? .positioning : .setup
                        if !suspended && !showingSettings { resumeCamera() }
                    }
                } else { phase = .failure(error.userMessage) }
            }
        }
    }
}


extension AccessModel {
    static let serverNotReadyMessage =
        "Il dispositivo è collegato, ma il server non ha ancora una galleria pronta. Registra un volto o riprova tra qualche minuto."

    private static let closedSessionReason = "L’host ha chiuso la sessione, oppure è scaduta."
    /// Session reads repeat on their own (`SessionHome` polls every few seconds).
    private static let retriesOnItsOwn = " Varco riprova da solo ogni pochi secondi."

    private var unavailableSessionMessage: String {
        "Questa sessione non è più disponibile. Creane una nuova o usa un nuovo invito."
    }

    private func isCurrentSession(_ credentials: SessionCredentials, generation: UInt64) -> Bool {
        sessionGeneration == generation && activeSession?.id == credentials.id
            && activeSession?.memberToken == credentials.memberToken
    }

    private func clearSessionReadError() {
        if let message = sessionReadErrorMessage, setupMessage == message { setupMessage = nil }
        sessionReadErrorMessage = nil
    }

    @discardableResult
    private func handleSessionFailure(_ error: Error, sessionID: String, generation: UInt64) -> Bool {
        guard activeSession?.id == sessionID, sessionGeneration == generation,
              let status = (error as? GatewayHTTPError)?.statusCode,
              status == 401 || status == 410 else { return false }
        markSessionUnavailable(sessionID: sessionID, generation: generation, reason: status == 410
            ? "La sessione è stata chiusa oppure questo dispositivo è stato rimosso."
            : "Il server non riconosce più questa sessione: è terminata da tempo o il server è stato reinizializzato.")
        return true
    }

    /// The room as this device can use it: ready on the server, and ready here.
    private func isUsable(_ snapshot: RoomSnapshot) -> Bool {
        snapshot.ready && keysReady && modelsReady && !keyLostOnServer
    }

    /// The server's evaluator lost this device's key (its workers restarted): «Completa
    /// preparazione» comes back, and the next poll prepares again by itself.
    private func noteKeyLost() {
        keyLostOnServer = true
        serverReady = false
        attemptedSessionPreparation = false
    }

    /// `key_missing` from a recognition, an enrollment or a host action: the device prepares
    /// again instead of meeting the same refusal on every try.
    private func noteKeyMissing(_ error: Error) {
        if (error as? GatewayHTTPError)?.code == ServerErrorCode.keyMissing.rawValue { noteKeyLost() }
    }

    /// `/stato` read outside a preparation (which uploads the key itself): no key there while the
    /// room says it arrived means the server lost it.
    private func noteServerKey(_ state: [String: Any]) {
        guard state["chiave"] as? Bool == false, room?.currentMember?.keyReady == true, !preparingDevice else { return }
        noteKeyLost()
    }

    /// Ready here but not in the room: the server brings this device's evaluator in line with the
    /// gallery only when the device asks for its state (`/stato`), which polling never does, so
    /// after the server restarts its evaluators the room would wait forever. At most every 15 s.
    private func nudgeGallerySync(_ snapshot: RoomSnapshot, active: SessionCredentials, generation: UInt64) {
        // Also with an empty gallery: a lost key matters before the first enrollment too.
        guard let member = snapshot.currentMember, member.approved, member.keyReady, !snapshot.ready,
              keysReady, modelsReady, !keyLostOnServer, !preparingDevice else { return }
        if let last = lastSyncNudge, Date.now.timeIntervalSince(last) < 15 { return }
        lastSyncNudge = .now
        Task {
            guard let state = try? await readServerState(Gateway(address: active.address, token: active.memberToken)),
                  isCurrentSession(active, generation: generation), !sessionUnavailable else { return }
            noteServerKey(state)
        }
    }

    private func markSessionUnavailable(sessionID: String, generation: UInt64, reason: String) {
        guard activeSession?.id == sessionID, sessionGeneration == generation else { return }
        sessionUnavailable = true
        sessionUnavailableReason = reason
        stopPreparation(reason: nil)
        showingInvite = false
        serverReady = false
        room = nil
        sessionInviteURL = nil
        sessionInviteExpiry = nil
        enrollmentDisplayName = nil
        enrollmentIdentityId = nil
        verificationTask?.cancel()
        camera.stop()
        cameraReady = false
        setupMessage = unavailableSessionMessage
        sessionReadErrorMessage = nil
        phase = .session
        // Keep the saved credentials and key files; only stop automatic reopening.
        SessionStore.clearActive()
    }

    private func sessionAPI() throws -> SessionService {
        guard let activeSession else { throw ClientFailure.transport("Apri una sessione per continuare.") }
        guard !sessionUnavailable else { throw ClientFailure.transport(unavailableSessionMessage) }
        return try SessionService(address: activeSession.address, token: activeSession.memberToken)
    }

    private func activateSession(_ credentials: SessionCredentials, personAsked: Bool = true) async throws {
        sessionGeneration &+= 1
        verificationTask?.cancel()
        await verificationTask?.value
        camera.stop()
        cameraReady = false
        serverReady = false
        room = nil
        keysReady = false
        modelsReady = false
        await embedding.unload()
        activeSession = credentials
        sessionInviteURL = nil
        sessionInviteExpiry = nil
        sessionUnavailable = false
        showingInvite = false
        attemptedSessionPreparation = false
        sessionOpenedByPerson = personAsked
        keyLostOnServer = false
        lastSyncNudge = nil
        sessionReadErrorMessage = nil
        serverAddress = credentials.address
        serverToken = credentials.memberToken
        storage = KeyStorage(scope: credentials.id)
        try SessionStore.save(credentials)
        try await storage.prepare()
        // No preparation runs for this session now (switching waits for it), so any key family
        // still being made here was left by a run that ended mid-generation.
        await storage.discardIncoming()
        try await loadKeys()
    }

    private func fetchRoom() async throws {
        guard let active = activeSession else { throw ClientFailure.transport("Apri una sessione per continuare.") }
        guard !sessionUnavailable else { throw ClientFailure.transport(unavailableSessionMessage) }
        let generation = sessionGeneration
        let snapshot: RoomSnapshot
        do {
            let service = try SessionService(address: active.address, token: active.memberToken)
            let serial = hostActionSerial
            var fresh = try await service.snapshot()
            // Asked before a host action whose answer has been applied: it would bring back the
            // room from before it, so it is asked once more.
            if serial != hostActionSerial { fresh = try await service.snapshot() }
            snapshot = fresh
        } catch {
            guard isCurrentSession(active, generation: generation), !sessionUnavailable else { throw CancellationError() }
            if !(error is CancellationError), !handleSessionFailure(error, sessionID: active.id, generation: generation) {
                sessionReadErrorMessage = error.userMessage + Self.retriesOnItsOwn
                setupMessage = sessionReadErrorMessage
            }
            throw error
        }
        guard isCurrentSession(active, generation: generation), !sessionUnavailable else { throw CancellationError() }
        guard !snapshot.closed else {
            markSessionUnavailable(sessionID: active.id, generation: generation, reason: Self.closedSessionReason)
            throw ClientFailure.transport(unavailableSessionMessage)
        }
        clearSessionReadError()
        room = snapshot
        serverReady = isUsable(snapshot)
        if active.expiresAt == nil, let expiresAt = snapshot.expiresAt {
            var updated = active
            updated.expiresAt = expiresAt
            SessionStore.update(updated)
            activeSession = updated
        }
    }

    /// Returns whether the server lacked this device's key, so the preparation did real work.
    private func prepareSessionDevice() async throws -> Bool {
        guard !sessionUnavailable else { throw ClientFailure.transport(unavailableSessionMessage) }
        guard room?.currentMember?.approved == true else { return false }
        let hadKeyOnServer = keyOnServer
        attemptedSessionPreparation = true
        sessionReadErrorMessage = nil
        setupStage = .integrity
        guard let directory = await modelDirectory() else { throw ClientFailure.modelsMissing }
        try await embedding.validate(directory: directory)
        await embedding.unload()
        modelsReady = false
        // Each step checks whether the preparation was stopped (`stopPreparation`).
        try Task.checkCancellation()
        setupStage = .keys
        if !keysReady {
            guard !(await storage.hasKeyDirectory()) else {
                throw ClientFailure.transport("Le chiavi salvate per questa sessione non sono complete. I file esistenti sono stati conservati; esci dalla sessione e unisciti di nuovo.")
            }
            let started = Date.now
            try await prepareNewKeys()
            UserDefaults.standard.set(Date.now.timeIntervalSince(started), forKey: Self.keyGenerationSecondsKey)
        }
        try Task.checkCancellation()
        setupStage = .models
        try await loadModels()
        try Task.checkCancellation()
        setupStage = .registration
        _ = try await connect(uploadWhenMissing: true, requireGallery: false)
        try await fetchRoom()
        return !hadKeyOnServer
    }

    /// Makes this device ready for the session: keys, models and the evaluation key upload. It is
    /// not a busy state, so the session stays usable meanwhile, and it asks iOS for the grace
    /// period after the app leaves the foreground.
    /// `personAsked`: started by something the person did (create, join and the approval it waits
    /// for, opening a session, Retry). Only then may the work continue in the background, which
    /// iOS reserves for tasks a person started; the automatic reopen at launch stays in the app.
    private func runSessionPreparation(refreshingFirst: Bool = false, personAsked: Bool = true) async {
        guard !preparingDevice, !setupBusy, !sessionUnavailable, let active = activeSession,
              refreshingFirst || room?.currentMember?.approved == true else { return }
        let generation = sessionGeneration
        preparingDevice = true
        setupMessage = nil
        sessionReadErrorMessage = nil
        let grace = BackgroundGrace("Preparazione del dispositivo")
        // Minutes of work (keys, upload) continue in the background with system progress; a quick
        // check of a device already on the server stays in the grace period.
        let activity = keyOnServer || !personAsked ? nil : PreparationActivity.begin()
        // Promised on screen only once iOS has actually started the background task.
        preparationContinuesInBackground = false
        activity?.onAttach = { [weak self] in self?.preparationContinuesInBackground = true }
        preparationStopReason = nil
        let work = Task { [weak self] () -> Bool in
            guard let self else { return false }
            if refreshingFirst { try await self.fetchRoom() }
            return try await self.prepareSessionDevice()
        }
        preparationWork = work
        // Stopped from the system's progress indicator, or out of background time: the work stops
        // too, and the screen stops promising that it goes on (Apple: the app handles the failure).
        activity?.onExpiration = { [weak self] in
            self?.stopPreparation(reason: "Preparazione interrotta. Tocca «Completa preparazione» per riprenderla.")
        }
        let ticker = activity.map { activity in
            Task { [weak self] in
                while !Task.isCancelled {
                    self?.report(to: activity)
                    try? await Task.sleep(for: .seconds(1))
                }
            }
        }
        var succeeded = false
        defer {
            ticker?.cancel()
            activity?.finish(success: succeeded)
            preparationWork = nil
            preparationContinuesInBackground = false
            preparingDevice = false
            setupStage = nil
            grace.end()
        }
        do {
            let didWork = try await work.value
            succeeded = true
            guard didWork, isCurrentSession(active, generation: generation), !sessionUnavailable else { return }
            // HIG (Feedback): a long task that ends confirms it, instead of a row just disappearing.
            UINotificationFeedbackGenerator().notificationOccurred(.success)
            sessionNotice = "Dispositivo pronto"
        } catch where error.isCancellation {
            if let reason = preparationStopReason, isCurrentSession(active, generation: generation), !sessionUnavailable {
                setupMessage = reason
            }
        } catch {
            guard isCurrentSession(active, generation: generation), !sessionUnavailable else { return }
            if handleSessionFailure(error, sessionID: active.id, generation: generation) { return }
            setupMessage = error.userMessage + " Tocca «Completa preparazione» per riprovare."
        }
    }

    /// HIG (Progress indicators): minutes of work can be halted. What is done stays (the keys are
    /// kept), and «Completa preparazione» resumes from there.
    func stopPreparation(reason: String? = "Preparazione interrotta. Tocca «Completa preparazione» per riprenderla.") {
        guard let preparationWork else { return }
        preparationStopReason = reason
        preparationContinuesInBackground = false
        preparationWork.cancel()
    }

    /// The preparation's progress for the system indicator. Key generation reports no progress of
    /// its own, so within that step the indicator advances at an even pace over the time it took
    /// last time on this device, held below the end until it finishes (HIG Progress indicators:
    /// even out the pace, no fast start then a long wait). The bar in the app shows completed
    /// steps with the elapsed time instead.
    private func report(to activity: PreparationActivity) {
        guard let stage = setupStage, let step = SetupStepProgress.step(of: stage) else { return }
        var within = 0.0
        if stage == .registration, let keyUpload {
            within = keyUpload.fraction
        } else if stage == .keys, let start = setupStageStartedAt {
            let expected = UserDefaults.standard.double(forKey: Self.keyGenerationSecondsKey)
            within = min(0.95, Date.now.timeIntervalSince(start) / (expected > 0 ? expected : 90))
        }
        activity.update(fraction: (Double(step - 1) + within) / Double(SetupStepProgress.total), subtitle: stage.title)
    }

    private func sessionOperation(clearsMessage: Bool = true, activatesSession: Bool = false,
                                  _ operation: () async throws -> Void) async {
        guard !setupBusy, !isProcessing, activatesSession || !sessionUnavailable else { return }
        // The preparation writes into the open session's key storage; another session waits
        // for it, as «Cambia sessione» does (its keys would land in the new session's folder).
        guard !(activatesSession && preparingDevice) else { return }
        let initialGeneration = sessionGeneration
        setupBusy = true
        if clearsMessage {
            setupMessage = nil
            sessionReadErrorMessage = nil
        }
        // Short requests only: the long preparation keeps the screen awake itself.
        defer {
            setupBusy = false
            setupStage = nil
        }
        do { try await operation() }
        catch where error.isCancellation {
            // A request from a previous session must not change the current screen.
        }
        catch {
            guard activatesSession || sessionGeneration == initialGeneration else { return }
            guard !sessionUnavailable else { return }
            if let sessionID = activeSession?.id, !activatesSession || sessionGeneration != initialGeneration,
               handleSessionFailure(error, sessionID: sessionID, generation: sessionGeneration) { return }
            setupMessage = error.userMessage
            if activeSession != nil {
                switch phase {
                case .starting, .setup: phase = .session
                default: break
                }
            }
        }
    }

    func restoreCreationCode() {
        creationCode = SessionStore.creationCode(address: serverAddress)
    }

    func invalidateCapabilities() {
        serviceCapabilities = nil
        capabilitiesError = nil
    }

    func loadCapabilities() async {
        guard !loadingCapabilities, !setupBusy else { return }
        let address = serverAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        loadingCapabilities = true
        capabilitiesError = nil
        defer { loadingCapabilities = false }
        do {
            let value = try await SessionService(address: address).capabilities()
            guard serverAddress.trimmingCharacters(in: .whitespacesAndNewlines) == address else { return }
            serviceCapabilities = value
        } catch {
            // Closing the form cancels the request; that is not a server error.
            guard !error.isCancellation,
                  serverAddress.trimmingCharacters(in: .whitespacesAndNewlines) == address else { return }
            serviceCapabilities = nil
            capabilitiesError = error.userMessage
        }
    }

    func createRoom(name: String, deviceName: String, presetId: String? = nil) async {
        await sessionOperation(activatesSession: true) {
            guard let capabilities = serviceCapabilities else {
                throw ClientFailure.transport("Verifica il collegamento al server prima di creare una sessione.")
            }
            if let presetId, !presetId.isEmpty, !capabilities.presets.contains(where: { $0.id == presetId }) {
                throw ClientFailure.transport("La galleria selezionata non è più disponibile. Aggiorna il server e riprova.")
            }
            let code = creationCode
            guard capabilities.publicCreation || !code.isEmpty else {
                throw ClientFailure.transport("Questo server richiede un codice di creazione: inseriscilo nel campo «Codice» qui sopra.")
            }
            let api = try SessionService(address: serverAddress, token: code.isEmpty ? nil : code)
            let admission = try await api.create(name: name, deviceName: deviceName, presetId: presetId)
            let credentials = SessionCredentials(address: api.baseURL.absoluteString, roomId: admission.roomId,
                memberId: admission.memberId, memberToken: admission.memberToken,
                name: admission.session.name, demoToken: admission.demoToken,
                expiresAt: admission.session.expiresAt)
            try await activateSession(credentials)
            room = admission.session
            phase = .session
            try? SessionStore.saveCreationCode(code, address: credentials.address)
        }
        await runSessionPreparation()
    }

    func joinRoom(_ invitation: ParsedRoomInvite, deviceName: String) async {
        await sessionOperation(activatesSession: true) {
            let api = try SessionService(address: invitation.address)
            let admission = try await api.join(invite: invitation.invite, deviceName: deviceName)
            let credentials = SessionCredentials(address: api.baseURL.absoluteString, roomId: admission.roomId,
                memberId: admission.memberId, memberToken: admission.memberToken,
                name: admission.session.name, demoToken: nil,
                expiresAt: admission.session.expiresAt)
            try await activateSession(credentials)
            room = admission.session
            phase = .session
        }
        await runSessionPreparation()
    }

    func reopenSession(_ credentials: SessionCredentials, personAsked: Bool = true) async {
        let opening = Task {
            await sessionOperation(activatesSession: true) {
                try await activateSession(credentials, personAsked: personAsked)
                phase = .session
                try await fetchRoom()
            }
        }
        openingTask = opening
        await opening.value
        openingTask = nil
        // Cancelled from the loading screen: back to the sessions, as if never opened.
        if opening.isCancelled {
            await chooseAnotherSession()
            return
        }
        await runSessionPreparation(personAsked: personAsked)
    }

    /// «Riprova» on a session that did not open: the person's own action, so a preparation it leads
    /// to may go on in the background even if the session first reopened by itself at launch.
    func retryOpening() async {
        sessionOpenedByPerson = true
        await refreshSession()
    }

    /// HIG (Progress indicators): opening only reads, so it can be cancelled at no cost.
    func cancelOpening() {
        openingTask?.cancel()
    }

    func refreshSession() async {
        // HIG (Progress indicators): a pull during the poll waits for its fresh data instead of
        // ending at once with nothing new.
        if let refreshTask {
            await refreshTask.value
            return
        }
        let task = Task { await fetchSnapshot() }
        refreshTask = task
        await task.value
        refreshTask = nil
    }

    private func fetchSnapshot() async {
        guard let active = activeSession, !sessionUnavailable, !setupBusy, !isProcessing else { return }
        guard case .session = phase else { return }
        let generation = sessionGeneration
        let serial = hostActionSerial
        do {
            let snapshot = try await SessionService(address: active.address, token: active.memberToken).snapshot()
            guard isCurrentSession(active, generation: generation), !sessionUnavailable, !setupBusy, !isProcessing else { return }
            guard case .session = phase else { return }
            // Asked before a host action whose answer is already shown: it would bring back the
            // request just approved or the device just removed. The next poll is fresh.
            guard serial == hostActionSerial else { return }
            if snapshot.closed {
                markSessionUnavailable(sessionID: active.id, generation: generation, reason: Self.closedSessionReason)
                return
            }
            guard snapshot.galleryVersion >= (room?.galleryVersion ?? -1) else { return }
            clearSessionReadError()
            let previous = room
            room = snapshot
            serverReady = isUsable(snapshot)
            noteChanges(from: previous, to: snapshot)
            nudgeGallerySync(snapshot, active: active, generation: generation)
            if snapshot.currentMember?.approved == true && !attemptedSessionPreparation && !preparingDevice {
                // Not awaited: polling goes on, so new requests keep arriving during preparation.
                // A key the server lost is prepared again by itself, and so is a session reopened at
                // launch: only the person's own «Completa preparazione» may then go on in the background.
                let personAsked = !keyLostOnServer && sessionOpenedByPerson
                Task { await runSessionPreparation(personAsked: personAsked) }
            }
        } catch where error.isCancellation {
            // Leaving this screen cancels passive polling, not the session itself.
        } catch {
            guard isCurrentSession(active, generation: generation), !sessionUnavailable, !setupBusy else { return }
            if handleSessionFailure(error, sessionID: active.id, generation: generation) { return }
            sessionReadErrorMessage = error.userMessage + Self.retriesOnItsOwn
            setupMessage = sessionReadErrorMessage
        }
    }

    /// What changed on the server that the person did not do here: their own approval, and for
    /// the host, new access requests. HIG (Feedback): both are announced.
    private func noteChanges(from previous: RoomSnapshot?, to snapshot: RoomSnapshot) {
        guard let previous, previous.roomId == snapshot.roomId else { return }
        if previous.currentMember?.approved == false, snapshot.currentMember?.approved == true {
            UINotificationFeedbackGenerator().notificationOccurred(.success)
            sessionNotice = "Accesso approvato"
        }
        if snapshot.role == "host" {
            let known = Set((previous.pending ?? []).map(\.id))
            for member in snapshot.pending ?? [] where !known.contains(member.id) {
                AccessibilityNotification.Announcement("Richiesta di accesso da \(member.deviceName)").post()
            }
        }
    }

    func chooseAnotherSession() async {
        // Preparation writes into this session's key storage; switching waits for it.
        guard !setupBusy, !preparingDevice, !isProcessing else { return }
        sessionGeneration &+= 1
        setupBusy = true
        defer { setupBusy = false }
        verificationTask?.cancel()
        await verificationTask?.value
        camera.stop()
        await embedding.unload()
        SessionStore.clearActive()
        activeSession = nil
        room = nil
        sessionUnavailable = false
        attemptedSessionPreparation = false
        keyLostOnServer = false
        sessionReadErrorMessage = nil
        keysReady = false
        modelsReady = false
        serverReady = false
        cameraReady = false
        sessionInviteURL = nil
        showingInvite = false
        enrollmentDisplayName = nil
        enrollmentIdentityId = nil
        setupMessage = nil
        serverToken = ""
        storage = KeyStorage()
        phase = .setup
    }

    /// Forgets a recent session on this phone: credentials, keys and local thumbnails. It does
    /// not contact the server, where leaving as host would close the session for everyone.
    func forgetSession(_ credentials: SessionCredentials) async {
        guard credentials.id != activeSession?.id, !setupBusy else { return }
        SessionStore.remove(credentials.id)
        LocalPortraitStore.removeRoom(credentials.roomId)
        await KeyStorage(scope: credentials.id).removeAll()
        objectWillChange.send()
    }

    private enum RecentSessionState {
        case open(expiresAt: Double?), ended, unknown
    }

    /// Drops recent sessions that can no longer be opened: past their expiry, closed, or
    /// rejected by the server (401/410). With `checkingServer` each server is asked as well; an
    /// unreachable one keeps its sessions, since the network may be what failed.
    func pruneRecentSessions(checkingServer: Bool) async {
        let now = Date().timeIntervalSince1970
        let candidates = SessionStore.saved().filter { $0.id != activeSession?.id }
        var ended = candidates.filter { ($0.expiresAt ?? .infinity) <= now }
        if checkingServer {
            let open = candidates.filter { ($0.expiresAt ?? .infinity) > now }
            let states = await withTaskGroup(of: (SessionCredentials, RecentSessionState).self) { group in
                for session in open {
                    group.addTask { (session, await Self.recentSessionState(session)) }
                }
                return await group.reduce(into: []) { $0.append($1) }
            }
            for (session, state) in states {
                switch state {
                case .ended: ended.append(session)
                case .open(let expiresAt?) where session.expiresAt == nil:
                    var updated = session
                    updated.expiresAt = expiresAt
                    SessionStore.update(updated)
                    objectWillChange.send()
                default: break
                }
            }
        }
        for session in ended {
            // The person may have opened it meanwhile; an open session is never removed here.
            guard session.id != activeSession?.id, !setupBusy else { continue }
            await forgetSession(session)
        }
    }

    nonisolated private static func recentSessionState(_ session: SessionCredentials) async -> RecentSessionState {
        do {
            let snapshot = try await SessionService(address: session.address, token: session.memberToken).snapshot()
            return snapshot.closed ? .ended : .open(expiresAt: snapshot.expiresAt)
        } catch let error as GatewayHTTPError where error.statusCode == 401 || error.statusCode == 410 {
            return .ended
        } catch {
            return .unknown
        }
    }

    func retrySessionPreparation() async {
        await runSessionPreparation(refreshingFirst: true)
    }

    /// A new invite. The current one stays until it arrives, so a renewal never empties the
    /// sheet; failures are thrown to the control that asked.
    func createInvite() async throws {
        guard !sessionUnavailable, let active = activeSession else { return }
        let generation = sessionGeneration
        do {
            let invite = try await sessionAPI().invitation()
            guard isCurrentSession(active, generation: generation) else { return }
            guard var url = URLComponents(string: active.address) else { throw ClientFailure.invalidServerURL }
            url.path = "/"
            url.fragment = "varco-invite=\(invite.invite)"
            sessionInviteURL = url.url
            sessionInviteExpiry = Date(timeIntervalSince1970: invite.expiresAt)
        } catch where error.isCancellation {
        } catch {
            if handleSessionFailure(error, sessionID: active.id, generation: generation) { return }
            throw error
        }
    }

    /// Approves a request with a spinner in its own button, without the busy state.
    @discardableResult
    func approveMember(_ member: RoomMember) async -> Bool {
        await updateRoomQuietly(notFound: .memberNotFound, notFoundIsDone: false,
                                failure: "Impossibile approvare «\(member.deviceName)»") { try await $0.approve(member.id) }
    }
    /// Turns down an access request: the server revokes pending members like approved ones.
    @discardableResult
    func rejectMember(_ member: RoomMember) async -> Bool {
        await updateRoomQuietly(notFound: .memberNotFound,
                                failure: "Impossibile rifiutare «\(member.deviceName)»") { try await $0.revoke(member.id) }
    }
    /// Removes a device from the session. Like `removeIdentity`, it runs without the busy state.
    @discardableResult
    func revokeMember(_ member: RoomMember) async -> Bool {
        await updateRoomQuietly(notFound: .memberNotFound,
                                failure: "Impossibile rimuovere «\(member.deviceName)»") { try await $0.revoke(member.id) }
    }
    /// Removes a face from the session gallery for every device. Its local thumbnail goes with
    /// the next gallery update (`LocalPortraitStore.prune`).
    @discardableResult
    func removeIdentity(_ identity: RoomIdentity) async -> Bool {
        await updateRoomQuietly(notFound: .identityNotFound,
                                failure: "Impossibile rimuovere «\(identity.name)» dalla galleria") {
            try await $0.unenroll(identityId: identity.identityId)
        }
    }

    /// A host change shown on its own row: a removal the list already animated away, or an
    /// approval with its own spinner. It skips the busy state, which would disable the list under
    /// an open swipe action. `false` means the server refused; with `notFoundIsDone` an item
    /// already gone counts as done.
    private func updateRoomQuietly(notFound: ServerErrorCode, notFoundIsDone: Bool = true, failure: String,
                                   _ request: (SessionService) async throws -> RoomSnapshot) async -> Bool {
        guard isHost, !sessionUnavailable, let active = activeSession else { return false }
        let generation = sessionGeneration
        do {
            let snapshot = try await request(sessionAPI())
            guard isCurrentSession(active, generation: generation) else { return false }
            if snapshot.galleryVersion >= (room?.galleryVersion ?? -1) {
                room = snapshot
                serverReady = isUsable(snapshot)
            }
            hostActionSerial &+= 1
            return true
        } catch where error.isCancellation {
            return false
        } catch {
            guard isCurrentSession(active, generation: generation) else { return false }
            // Removing a face syncs the host's evaluator, which may have lost its key.
            noteKeyMissing(error)
            if (error as? GatewayHTTPError)?.code == notFound.rawValue {
                await refreshSession()
                // HIG (Feedback): an approval that can no longer happen says why (the request was
                // withdrawn or already handled elsewhere), instead of the row just vanishing.
                if !notFoundIsDone {
                    actionFailure = ActionFailure(title: failure, message: "La richiesta non è più attiva.")
                }
                return notFoundIsDone
            }
            if handleSessionFailure(error, sessionID: active.id, generation: generation) { return false }
            actionFailure = ActionFailure(title: failure, message: error.userMessage)
            return false
        }
    }
    func leaveRoom(close: Bool) async {
        guard !preparingDevice else { return }
        await sessionOperation {
            verificationTask?.cancel()
            await verificationTask?.value
            let roomID = room?.roomId
            do {
                if close { try await sessionAPI().close() } else { try await sessionAPI().leave() }
            } catch {
                if (error as? GatewayHTTPError)?.statusCode != 410 { throw error }
            }
            if let roomID { LocalPortraitStore.removeRoom(roomID) }
            SessionStore.clearActive()
            if let left = activeSession {
                // Its token no longer works, so it leaves the recent list with its keys.
                SessionStore.remove(left.id)
                await KeyStorage(scope: left.id).removeAll()
            }
            sessionGeneration &+= 1
            camera.stop()
            activeSession = nil
            room = nil
            keysReady = false
            keyLostOnServer = false
            serverReady = false
            cameraReady = false
            enrollmentDisplayName = nil
            sessionInviteURL = nil
            showingInvite = false
            phase = .setup
            serverToken = ""
            storage = KeyStorage()
        }
    }

    func startRecognition() {
        guard !sessionUnavailable, room?.ready == true, isConfigured, !isProcessing else { return }
        enrollmentDisplayName = nil
        enrollmentIdentityId = nil
        phase = .positioning
        Task { await startCamera() }
    }

    func startEnrollment(name: String, identityId: String? = nil) {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        // The server writes the gallery through the host's evaluator, so it needs the host's key.
        guard !sessionUnavailable, isHost, keysReady, modelsReady, keyOnServer,
              !trimmed.isEmpty, trimmed.count <= 80 else { return }
        enrollmentDisplayName = trimmed
        enrollmentIdentityId = identityId ?? UUID().uuidString.lowercased()
        phase = .positioning
        Task { await startCamera() }
    }

    func returnToSession() {
        captureInterrupted = false
        verificationTask?.cancel()
        camera.stop()
        cameraReady = false
        enrollmentDisplayName = nil
        enrollmentIdentityId = nil
        phase = activeSession != nil ? .session : .setup
    }

    private func enrollCapture(_ capture: FaceCapture, identityId: String, name: String) {
        phase = .processing(ProcessingStep.enrollment)
        let sessionID = activeSession?.id
        let roomID = activeSession?.roomId
        let generation = sessionGeneration
        var frames = capture.frames
        // Kept only until enrollment succeeds, for the thumbnail shown on this device.
        var portraitFrame = capture.frames.first
        verificationTask = Task { [weak self] in
            guard let self else { return }
            let grace = BackgroundGrace("Registrazione del volto")
            defer { grace.end() }
            do {
                let batch = try await embedding.embed(frames)
                frames.removeAll(keepingCapacity: false)
                try Task.checkCancellation()
                let vector = try quantizeEmbeddings(embeddings: batch.raw, frameCount: batch.frameCount, scale: batch.scale)
                guard SessionRules.templateIsInDomain(vector) else {
                    throw ClientFailure.transport("Questa acquisizione non ha prodotto dati del volto validi. Riprova con il volto ben illuminato e centrato.")
                }
                phase = .processing(ProcessingStep.gallery)
                let snapshot = try await sessionAPI().enroll(identityId: identityId, name: name, vector: vector)
                try Task.checkCancellation()
                guard activeSession?.id == sessionID, sessionGeneration == generation, !sessionUnavailable else { return }
                if let frame = portraitFrame, let roomID {
                    await LocalPortraitStore.save(frame: frame, identityID: identityId, roomID: roomID)
                }
                portraitFrame = nil
                room = snapshot
                serverReady = isUsable(snapshot)
                camera.stop()
                cameraReady = false
                enrollmentDisplayName = nil
                enrollmentIdentityId = nil
                phase = .session
                enrolledName = name
                UINotificationFeedbackGenerator().notificationOccurred(.success)
            } catch {
                frames.removeAll(keepingCapacity: false)
                guard activeSession?.id == sessionID, sessionGeneration == generation else { return }
                noteKeyMissing(error)
                if let sessionID, handleSessionFailure(error, sessionID: sessionID, generation: generation) { return }
                guard case .processing = phase else { return }
                if Task.isCancelled || showingSettings { phase = .session }
                else { phase = .failure(error.userMessage) }
            }
        }
    }
}

/// The short time iOS gives an app to finish work after it leaves the foreground (HIG
/// Multitasking). `end()` must run when the work ends; iOS also ends it when time runs out.
@MainActor final class BackgroundGrace {
    private var task = UIBackgroundTaskIdentifier.invalid

    init(_ name: String) {
        task = UIApplication.shared.beginBackgroundTask(withName: name) { [weak self] in
            MainActor.assumeIsolated { self?.end() }
        }
    }

    func end() {
        guard task != .invalid else { return }
        UIApplication.shared.endBackgroundTask(task)
        task = .invalid
    }
}

/// iOS 26 continued processing for the session preparation: it keeps running after the person
/// leaves the app, with its progress shown by the system (HIG Multitasking). If iOS declines, the
/// short grace period of `BackgroundGrace` still applies.
@MainActor final class PreparationActivity {
    static let identifier = "dev.giorgiobrullo.varco.preparation"
    private static var registered = false
    private static weak var current: PreparationActivity?
    private(set) var accepted = false
    /// iOS started the task: from here the work really continues in the background.
    var onAttach: (() -> Void)?
    /// Stopped from the system indicator, or out of background time.
    var onExpiration: (() -> Void)?
    private var task: BGContinuedProcessingTask?
    private var fraction = 0.0
    private var subtitle = "Preparazione del dispositivo"
    private var finished = false

    static func begin() -> PreparationActivity {
        let activity = PreparationActivity()
        current = activity
        if !registered {
            registered = BGTaskScheduler.shared.register(forTaskWithIdentifier: identifier, using: .main) { task in
                MainActor.assumeIsolated {
                    guard let task = task as? BGContinuedProcessingTask, let current, !current.finished else {
                        task.setTaskCompleted(success: true)
                        return
                    }
                    current.attach(task)
                }
            }
        }
        let request = BGContinuedProcessingTaskRequest(identifier: identifier, title: "Preparazione di Varco",
                                                       subtitle: activity.subtitle)
        request.strategy = .fail
        activity.accepted = registered && (try? BGTaskScheduler.shared.submit(request)) != nil
        return activity
    }

    func update(fraction: Double, subtitle: String) {
        self.fraction = min(1, max(0, fraction))
        let changed = subtitle != self.subtitle
        self.subtitle = subtitle
        guard let task else { return }
        task.progress.completedUnitCount = Int64(self.fraction * 1000)
        if changed { task.updateTitle(task.title, subtitle: subtitle) }
    }

    func finish(success: Bool) {
        finished = true
        task?.progress.completedUnitCount = success ? 1000 : task?.progress.completedUnitCount ?? 0
        task?.setTaskCompleted(success: success)
        task = nil
    }

    private func attach(_ task: BGContinuedProcessingTask) {
        self.task = task
        task.progress.totalUnitCount = 1000
        task.progress.completedUnitCount = Int64(fraction * 1000)
        task.updateTitle(task.title, subtitle: subtitle)
        onAttach?()
        // Stopped from the system indicator or out of time: the preparation stops as well.
        task.expirationHandler = { [weak self] in
            task.setTaskCompleted(success: false)
            Task { @MainActor in
                self?.task = nil
                self?.onExpiration?()
            }
        }
    }
}

/// Lets through at most one progress report per thousandth of the transfer and per fifth of a
/// second, and always the last one.
private final class ProgressThrottle: @unchecked Sendable {
    private let lock = NSLock()
    private var last = -1
    private var lastTime = ContinuousClock.now - .seconds(1)

    func shouldReport(sent: Int64, total: Int64) -> Bool {
        guard total > 0 else { return false }
        let permille = Int(min(1000, sent * 1000 / total))
        let now = ContinuousClock.now
        lock.lock()
        defer { lock.unlock() }
        guard permille > last, permille == 1000 || now - lastTime >= .milliseconds(200) else { return false }
        last = permille
        lastTime = now
        return true
    }
}

/// Recognition stages published as `.processing`; `VarcoPathStep.recognitionStage` maps them.
enum ProcessingStep {
    static let face = "Elaborazione del volto sul dispositivo"
    static let encryption = "Preparazione della richiesta cifrata"
    static let server = "Elaborazione cifrata sul server"
    static let outcome = "Decifratura dell’esito sul dispositivo"
    static let enrollment = "Preparazione della registrazione"
    static let gallery = "Aggiornamento della galleria"
}

extension Error {
    /// A cancelled task or request, not a failure: URLSession reports it as URLError.cancelled
    /// («annullato»), which must never reach the screen as an error message.
    var isCancellation: Bool {
        self is CancellationError || (self as? URLError)?.code == .cancelled
    }

    /// HIG (Writing): network failures say what happened, not URLSession's wording.
    var userMessage: String {
        guard let error = self as? URLError else { return localizedDescription }
        switch error.code {
        case .notConnectedToInternet, .dataNotAllowed:
            return "Nessuna connessione a Internet. Controlla Wi‑Fi o dati cellulare."
        case .internationalRoamingOff:
            return "Il roaming dati è disattivato, quindi Varco non raggiunge il server."
        case .timedOut:
            return "Il server non ha risposto in tempo."
        case .cannotFindHost, .dnsLookupFailed:
            return "Server non trovato. Controlla l’indirizzo."
        case .cannotConnectToHost:
            return "Il server non accetta connessioni: potrebbe essere spento."
        case .networkConnectionLost:
            return "La connessione si è interrotta."
        case .secureConnectionFailed, .serverCertificateUntrusted, .serverCertificateHasBadDate,
             .serverCertificateNotYetValid, .serverCertificateHasUnknownRoot:
            return "Connessione sicura non riuscita: il certificato del server non è valido."
        default:
            return "Problema di rete (\(error.code.rawValue))."
        }
    }
}

struct ActionFailure: Identifiable {
    let id = UUID()
    let title: String
    let message: String
}

extension AccessModel {
    /// The screen stays on only while locking it would stop the work: the person is not touching it
    /// while the guidance runs, and work in the app stops when it locks. A preparation iOS accepted
    /// as background processing lets it lock (Apple: disable the idle timer only if necessary).
    fileprivate func updateIdleTimer() {
        // Processing too: a lock there would cancel the capture just taken.
        let capturing = switch phase { case .positioning, .processing: true; default: false }
        UIApplication.shared.isIdleTimerDisabled = capturing || setupBusy
            || (preparingDevice && !preparationContinuesInBackground)
    }
}
