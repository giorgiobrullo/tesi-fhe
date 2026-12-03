import SwiftUI

/// Full-bleed face capture. The camera surface is supplied by the caller, so the capture
/// pipeline can change without touching this layout.
struct CaptureScreen<Preview: View>: View {
    @ObservedObject var model: AccessModel
    let processingStartedAt: Date?
    var durations: [Int: TimeInterval] = [:]
    @ViewBuilder let preview: Preview
    @AppStorage(VarcoPreferences.technicalDetails) private var showsDetails = true
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @State private var lastAnnouncement = Date.distantPast
    @State private var pendingAnnouncement: Task<Void, Never>?
    /// When the current guidance began, to offer a tip if it lasts.
    @State private var guidanceSince = Date.now
    /// Seconds of the same guidance before its tip appears.
    private let tipDelay: TimeInterval = 8

    var body: some View {
        ZStack {
            Color.black
            if model.cameraReady {
                preview
            } else if !model.isProcessing {
                ProgressView("Attivazione fotocamera…")
                    .tint(.white)
            }
            if isPositioning && model.cameraReady {
                FaceGuideOverlay(guidance: model.progress.guidance, fraction: model.progress.fraction,
                                 color: guideColor, animated: !reduceMotion)
            }
            if model.isProcessing {
                Rectangle().fill(.black.opacity(0.6))
            }
        }
        .ignoresSafeArea()
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(model.isProcessing ? "Fotocamera, elaborazione in corso"
                            : (model.cameraReady ? "Anteprima della fotocamera" : "Attivazione fotocamera"))
        .overlay(alignment: .top) {
            if isPositioning { guidance }
        }
        .overlay(alignment: .bottom) {
            if isPositioning {
                // HIG (Typography): at any text size the card scrolls instead of covering the oval.
                ViewThatFits(in: .vertical) {
                    countdown
                    ScrollView { countdown }
                        .scrollBounceBehavior(.basedOnSize)
                }
                .containerRelativeFrame(.vertical, alignment: .bottom) { length, _ in length * 0.45 }
            } else if case .processing(let message) = model.phase {
                ViewThatFits(in: .vertical) {
                    processing(message)
                    ScrollView { processing(message) }
                        .scrollBounceBehavior(.basedOnSize)
                        .defaultScrollAnchor(.bottom)
                }
                // HIG (VoiceOver): the hand-off from capture to processing, and each step, is spoken.
                .onChange(of: message, initial: true) { previous, message in
                    announce(previous == message ? "Volto acquisito. \(message)" : message)
                }
            }
        }
        .environment(\.colorScheme, .dark)
        .navigationTitle(title)
        .navigationSubtitle(model.enrollmentDisplayName ?? "")
        .navigationBarTitleDisplayMode(.inline)
        .toolbarColorScheme(.dark, for: .navigationBar)
        .animation(reduceMotion ? nil : .smooth(duration: 0.25), value: model.progress.guidance)
        .animation(reduceMotion ? nil : .smooth, value: model.isProcessing)
        .onDisappear { pendingAnnouncement?.cancel() }
    }

    /// Speaks guidance changes when VoiceOver runs, at most once a second. A change inside that
    /// window is spoken when it ends, so the latest guidance («Non muoverti») is never dropped.
    private func announce(_ message: String) {
        guard UIAccessibility.isVoiceOverRunning else { return }
        pendingAnnouncement?.cancel()
        let wait = 1 - Date.now.timeIntervalSince(lastAnnouncement)
        pendingAnnouncement = Task { @MainActor in
            if wait > 0 {
                try? await Task.sleep(for: .seconds(wait))
                guard !Task.isCancelled else { return }
            }
            lastAnnouncement = .now
            AccessibilityNotification.Announcement(message).post()
        }
    }

    private var isPositioning: Bool {
        if case .positioning = model.phase { return true }
        return false
    }

    private var title: String {
        // HIG (Toolbars): titles under 15 characters; (Writing): one term per concept.
        if model.enrollmentDisplayName != nil {
            return model.isProcessing ? "Registrazione" : (model.isReenrolling ? "Aggiorna volto" : "Nuovo volto")
        }
        return "Riconoscimento"
    }

    private var guideColor: Color {
        switch model.progress.guidance {
        case .searching: return .white
        case .holdStill: return VarcoTheme.mint
        default: return VarcoTheme.guideCorrection
        }
    }

    // MARK: Positioning

    private var guidance: some View {
        Group {
            if dynamicTypeSize.isAccessibilitySize {
                Text(model.progress.message)
            } else {
                Label {
                    Text(model.progress.message)
                } icon: {
                    Image(systemName: model.progress.guidance.systemImage)
                        .foregroundStyle(guideColor)
                        .contentTransition(.symbolEffect(.replace))
                }
            }
        }
        .font(.headline)
        .multilineTextAlignment(.center)
        .fixedSize(horizontal: false, vertical: true)
        .padding(.horizontal, 20)
        .padding(.vertical, 14)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 26, style: .continuous))
        .padding(.horizontal, 24)
        .padding(.top, 12)
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("camera.guidance")
        .accessibilityAddTraits(.updatesFrequently)
        .onChange(of: model.progress.guidance) { _, guidance in
            guidanceSince = .now
            announce(guidance.message)
        }
    }

    /// What blocks the capture first (a failed depth check, explained at once), then low light,
    /// then a tip for guidance that has not changed for a while, otherwise the usual instructions.
    /// At accessibility sizes the usual instructions are left out to keep the oval visible.
    private func hint(at now: Date) -> (text: String, symbol: String?)? {
        let guidance = model.progress.guidance
        if model.captureInterrupted {
            return ("L’acquisizione si è interrotta quando Varco è passato in secondo piano. Riporta il volto nell’ovale per ricominciare.",
                    "arrow.counterclockwise")
        }
        if let tip = guidance.tip, guidance == .flatImage || guidance == .depthMissing {
            return (tip, "lightbulb")
        }
        // HIG (Feedback): a paused camera says why at once; the usual cause differs by device.
        if guidance == .cameraPaused {
            return (UIDevice.current.userInterfaceIdiom == .pad
                    ? "La fotocamera si ferma quando Varco non è a schermo intero o quando un’altra app la sta usando. Porta Varco a schermo intero per continuare."
                    : "La fotocamera si ferma quando un’altra app la sta usando, ad esempio durante una chiamata. Riprende da sola appena torna libera.",
                    "video.slash")
        }
        if model.progress.lowLight {
            return ("Poca luce sul volto. Avvicinati a una finestra o accendi una luce: al buio il riconoscimento sbaglia più spesso.", "sun.max")
        }
        if let tip = guidance.tip, now.timeIntervalSince(guidanceSince) >= tipDelay {
            return (tip, "lightbulb")
        }
        if dynamicTypeSize.isAccessibilitySize { return nil }
        return ("Cerca una luce uniforme sul volto. Quando compare «\(FaceGuidance.holdStill.message)», mantieni la posizione per \(Int(CameraController.stabilityDuration)) secondi.", nil)
    }

    private var countdown: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline) {
                Text("Acquisizione automatica")
                Spacer()
                if let seconds = model.progress.secondsRemaining {
                    Text("\(seconds) s")
                        .monospacedDigit()
                        .contentTransition(.numericText(countsDown: true))
                        .animation(reduceMotion ? nil : .snappy, value: seconds)
                }
            }
            .font(.subheadline.weight(.semibold))
            ProgressView(value: model.progress.fraction)
                .tint(guideColor)
                .accessibilityLabel("Acquisizione del volto")
                .accessibilityValue("\(Int(model.progress.fraction * 100)) per cento")
            TimelineView(.periodic(from: .now, by: 1)) { context in
                if let hint = hint(at: context.date) {
                Label {
                    Text(hint.text)
                        .foregroundStyle(hint.symbol == nil ? AnyShapeStyle(.secondary) : AnyShapeStyle(.primary))
                } icon: {
                    if let symbol = hint.symbol {
                        Image(systemName: symbol).foregroundStyle(VarcoTheme.guideCorrection)
                    }
                }
                .labelStyle(HintLabelStyle(showsIcon: hint.symbol != nil))
                .font(.footnote)
                .fixedSize(horizontal: false, vertical: true)
                // Initial too: a hint that appears where there was none (after an interruption, or
                // at accessibility sizes, which leave out the usual one) is new information.
                .onChange(of: hint.text, initial: true) { _, text in if hint.symbol != nil { announce(text) } }
                }
            }
            if showsDetails, !dynamicTypeSize.isAccessibilitySize, let depth = model.progress.depth {
                LabeledContent("Profondità (TrueDepth)",
                               value: "\(millimetres(depth.relief)) · forma \(depth.shape.formatted(.number.precision(.fractionLength(2))))")
                    .font(.footnote.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
        }
        .padding(20)
        .frame(maxWidth: 480)
        // HIG (Materials): content over the camera uses a standard material, not Liquid Glass.
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 30, style: .continuous))
        .padding(.horizontal, 16)
        .padding(.bottom, 8)
    }

    // MARK: Processing

    private func processing(_ message: String) -> some View {
        VStack(alignment: .leading, spacing: 22) {
            if let stage = VarcoPathStep.recognitionStage(for: message) {
                VarcoPathView(steps: VarcoPathStep.recognition, current: stage,
                              durations: showsDetails ? durations : [:],
                              tint: VarcoTheme.mint, onTint: VarcoTheme.night)
            } else {
                HStack(spacing: 14) {
                    ProgressView()
                    Text(message).font(.headline)
                }
            }
            if let started = processingStartedAt {
                HStack {
                    Text("Tempo trascorso")
                    Spacer()
                    Text(started, style: .timer).monospacedDigit()
                }
                .font(.footnote)
                .foregroundStyle(.secondary)
            }
        }
        .padding(24)
        .frame(maxWidth: 480)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 34, style: .continuous))
        .padding(.horizontal, 16)
        .padding(.bottom, 8)
        .accessibilityElement(children: .contain)
    }
}

/// A hint with its symbol, or the plain instructions without one.
private func millimetres(_ metres: Double) -> String { "\(Int((metres * 1000).rounded())) mm" }

/// How the system produced the depth map, so a measurement can be read correctly.
private func depthSource(_ depth: FaceDepthSummary) -> String {
    [depth.absolute ? "assoluti" : "relativi",
     depth.filtered ? "filtrati" : "non filtrati",
     depth.highQuality ? "qualità alta" : "qualità bassa",
     depth.calibrated ? "calibrati" : "senza calibrazione"].joined(separator: " · ")
}

private struct HintLabelStyle: LabelStyle {
    let showsIcon: Bool

    func makeBody(configuration: Configuration) -> some View {
        if showsIcon {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                configuration.icon
                configuration.title
            }
        } else {
            configuration.title
        }
    }
}

/// Dims the frame outside the oval and draws the guide with its capture progress.
private struct FaceGuideOverlay: View {
    let guidance: FaceGuidance
    let fraction: Double
    let color: Color
    let animated: Bool

    var body: some View {
        GeometryReader { geometry in
            let oval = Self.ovalRect(in: geometry.size)
            ZStack {
                Path { path in
                    path.addRect(CGRect(origin: .zero, size: geometry.size))
                    path.addEllipse(in: oval)
                }
                .fill(.black.opacity(0.42), style: FillStyle(eoFill: true))
                Group {
                    OvalFromTop().stroke(.black.opacity(0.55), lineWidth: 7)
                    OvalFromTop().stroke(color.opacity(guidance.isAligned ? 1 : 0.85),
                                         lineWidth: guidance.isAligned ? 3 : 2)
                    OvalFromTop()
                        .trim(from: 0, to: fraction)
                        .stroke(color, style: StrokeStyle(lineWidth: 5, lineCap: .round))
                        .animation(animated ? .linear(duration: 0.2) : nil, value: fraction)
                }
                .frame(width: oval.width, height: oval.height)
                .position(x: oval.midX, y: oval.midY)
            }
        }
    }

    /// Centred on the full-bleed preview: the same oval the guides measure centring against.
    static func ovalRect(in size: CGSize) -> CGRect { CaptureGuide.oval(in: size) }
}

/// An ellipse whose path starts at the top and runs clockwise, so trimmed progress reads naturally.
private struct OvalFromTop: Shape {
    func path(in rect: CGRect) -> Path {
        var path = Path()
        path.addArc(center: .zero, radius: 1, startAngle: .degrees(-90), endAngle: .degrees(270), clockwise: false)
        return path.applying(CGAffineTransform(translationX: rect.midX, y: rect.midY)
            .scaledBy(x: rect.width / 2, y: rect.height / 2))
    }
}

// MARK: - Outcome

struct OutcomeScreen: View {
    @ObservedObject var model: AccessModel
    let outcome: AccessOutcome
    var timeline = RecognitionTimeline()
    @AppStorage(VarcoPreferences.technicalDetails) private var showsDetails = true
    @State private var revealed = false
    @AccessibilityFocusState private var resultFocused: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ScrollView {
            VStack(spacing: 28) {
                hero
                    .scaleEffect(revealed || reduceMotion ? 1 : 0.86)
                    .opacity(revealed || reduceMotion ? 1 : 0)
                VStack(spacing: 10) {
                    Text(outcome.authorized ? "Accesso consentito" : "Accesso non consentito")
                        .font(.largeTitle.bold())
                        .multilineTextAlignment(.center)
                    if let identity = outcome.identity, outcome.authorized {
                        Text(identity)
                            .font(.title2.weight(.medium))
                            .multilineTextAlignment(.center)
                    } else {
                        // HIG (Machine learning): explain a negative result and how to try again.
                        Text("Il volto non corrisponde a nessuno nella galleria, oppure luce e inquadratura non bastavano. Il riconoscimento può sbagliare: puoi riprovare.")
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                // HIG (VoiceOver): the screen changed under the person, so focus moves to the result.
                .accessibilityElement(children: .combine)
                .accessibilityAddTraits(.isHeader)
                .accessibilityFocused($resultFocused)
                Label("Esito decifrato su questo dispositivo", systemImage: VarcoDevice.lockSymbol)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                if showsDetails, let exchange = outcome.exchange {
                    technicalDetails(exchange)
                }
            }
            .frame(maxWidth: 480)
            .padding(.horizontal, 24)
            .padding(.top, 56)
            // Room to scroll the details fully above the bottom button.
            .padding(.bottom, 160)
            .frame(maxWidth: .infinity)
        }
        .scrollBounceBehavior(.basedOnSize)
        .safeAreaBar(edge: .bottom) {
            VStack(spacing: 10) {
                if outcome.authorized {
                    Button {
                        model.retry()
                    } label: {
                        Text(model.activeSession == nil ? "Nuovo riconoscimento" : "Torna alla sessione")
                            .frame(maxWidth: .infinity)
                    }
                    .varcoProminent()
                    // HIG (Machine learning): a match can be wrong too, and a wrong match is the
                    // serious mistake here, so correcting it is one tap away.
                    Button { model.retryCapture() } label: {
                        Text("Non sei tu? Riprova").frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.glass)
                } else {
                    Button {
                        model.retryCapture()
                    } label: {
                        Label("Riprova", systemImage: "arrow.clockwise").frame(maxWidth: .infinity)
                    }
                    .varcoProminent()
                    if model.activeSession != nil {
                        Button { model.returnToSession() } label: {
                            Text("Torna alla sessione").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.glass)
                    }
                }
            }
            .varcoBarControl()
            .frame(maxWidth: 480)
            .padding(.horizontal, 24)
            .padding(.bottom, 8)
        }
        .navigationTitle("Esito")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            withAnimation(reduceMotion ? nil : .spring(duration: 0.5, bounce: 0.3)) { revealed = true }
            // HIG (Feedback): the outcome reaches VoiceOver users too, as the focused element, set
            // once VoiceOver has settled on the new screen (as for failures), which would undo it.
            Task {
                try? await Task.sleep(for: .milliseconds(600))
                resultFocused = true
            }
        }
    }

    private func technicalDetails(_ exchange: ExchangeStats) -> some View {
        let durations = timeline.durations
        return VStack(alignment: .leading, spacing: 12) {
            Text("Dettagli tecnici").font(.headline)
            Group {
                LabeledContent("Codice decifrato", value: outcome.code == 0 ? "0 · nessuna corrispondenza" : "ID \(outcome.code)")
                LabeledContent("Richiesta cifrata inviata", value: exchange.sentBytes.formatted(.byteCount(style: .file)))
                LabeledContent("Risposta cifrata ricevuta", value: exchange.receivedBytes.formatted(.byteCount(style: .file)))
                LabeledContent("Revisione usata dal server", value: "\(exchange.galleryRevision)")
                if let depth = outcome.faceDepth {
                    LabeledContent("Rilievo del volto", value: millimetres(depth.relief))
                    LabeledContent("Forma del volto", value: depth.shape.formatted(.number.precision(.fractionLength(2))))
                    LabeledContent("Letture di profondità", value: "\(depth.passed) di \(depth.samples) superate")
                    LabeledContent("Dati di profondità", value: depthSource(depth))
                } else {
                    LabeledContent("Controllo profondità", value: "senza TrueDepth")
                }
                ForEach(VarcoPathStep.recognition) { step in
                    if let duration = durations[step.id] {
                        LabeledContent(step.title, value: seconds(duration))
                    }
                }
                if let total = timeline.total {
                    LabeledContent("Totale", value: seconds(total)).fontWeight(.semibold)
                }
            }
            .font(.subheadline)
            .monospacedDigit()
            .textSelection(.enabled)
            Text("Il server ha calcolato sulla richiesta cifrata e restituito un codice cifrato 0/ID; solo la chiave privata di questo dispositivo lo decifra.")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(18)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.fill.quinary, in: RoundedRectangle(cornerRadius: 24, style: .continuous))
        .multilineTextAlignment(.leading)
    }

    private func seconds(_ value: TimeInterval) -> String {
        value.formatted(.number.precision(.fractionLength(1))) + " s"
    }

    @ViewBuilder private var hero: some View {
        if let identity = recognizedIdentity, let room = model.room {
            IdentityPortraitView(identity: identity, presetID: room.presetId, size: 132, roomID: room.roomId)
                .overlay(alignment: .bottomTrailing) {
                    Image(systemName: "checkmark.circle.fill")
                        .symbolRenderingMode(.palette)
                        .foregroundStyle(VarcoTheme.night, VarcoTheme.mint)
                        .font(.system(size: 40))
                        .background(Circle().fill(Color(uiColor: .systemBackground)).padding(-3))
                        .offset(x: 10, y: 10)
                        .symbolEffect(.bounce, value: reduceMotion ? false : revealed)
                        .accessibilityHidden(true)
                }
        } else {
            Image(systemName: outcome.authorized ? "checkmark.circle.fill" : "xmark.circle.fill")
                .font(.system(size: 96))
                .symbolRenderingMode(.palette)
                .foregroundStyle(outcome.authorized ? VarcoTheme.night : .white,
                                 outcome.authorized ? VarcoTheme.mint : Color(uiColor: .systemGray))
                .symbolEffect(.bounce, value: reduceMotion ? false : revealed)
                .accessibilityHidden(true)
        }
    }

    private var recognizedIdentity: RoomIdentity? {
        guard outcome.authorized, outcome.code > 0, let gallery = model.room?.gallery,
              Int(outcome.code) <= gallery.count else { return nil }
        let identity = gallery[Int(outcome.code) - 1]
        return identity.name == outcome.identity ? identity : nil
    }
}

struct CaptureFailureScreen: View {
    let message: String
    var isEnrollment = false
    let onRetry: () -> Void
    @Environment(\.openURL) private var openURL

    private var denied: Bool { message == ClientFailure.cameraDenied.errorDescription }
    private var restricted: Bool { message == ClientFailure.cameraRestricted.errorDescription }
    /// HIG (Privacy, Machine learning): a missing permission is a setting, not a failed task
    /// or the person's fault, so it is not presented, or felt, as an error.
    private var isPermission: Bool { denied || restricted }

    private var title: String {
        if denied { return "Accesso alla fotocamera disattivato" }
        if restricted { return "Fotocamera non disponibile" }
        return isEnrollment ? "Registrazione non riuscita" : "Riconoscimento non riuscito"
    }

    var body: some View {
        ContentUnavailableView {
            Label(title, systemImage: isPermission ? "video.slash" : "exclamationmark.triangle")
        } description: {
            Text(message).textSelection(.enabled)
        } actions: {
            // HIG (Writing): link to the setting instead of describing where it is. Retrying
            // can't help until the setting changes, and a restriction can't be changed here.
            if denied {
                Button("Apri Impostazioni") {
                    if let url = URL(string: UIApplication.openSettingsURLString) { openURL(url) }
                }
                .varcoProminentInContent()
                .controlSize(.large)
            } else if !restricted {
                Button("Riprova", action: onRetry)
                    .varcoProminentInContent()
                    .controlSize(.large)
            }
        }
        .onAppear {
            // HIG (Feedback, Playing haptics): a failed task is announced and felt, like an outcome.
            if !isPermission { UINotificationFeedbackGenerator().notificationOccurred(.error) }
            let announcement = "\(title). \(message)"
            Task {
                // After VoiceOver has moved focus to the new screen, which would cut it off.
                try? await Task.sleep(for: .milliseconds(600))
                AccessibilityNotification.Announcement(announcement).post()
            }
        }
    }
}

/// Covers the app in the app switcher and while inactive. HIG (Branding): no logo here.
struct PrivacyCover: View {
    var body: some View {
        ZStack {
            Color(uiColor: .systemBackground).ignoresSafeArea()
            Label("Varco in pausa", systemImage: "lock.fill")
                .font(.headline)
                .foregroundStyle(.secondary)
        }
    }
}
