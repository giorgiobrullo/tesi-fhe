import SwiftUI
import UIKit

struct AccessView: View {
    @ObservedObject var model: AccessModel
    @State private var processingStartedAt: Date?
    @State private var timeline = RecognitionTimeline()
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @State private var columns = NavigationSplitViewVisibility.automatic
    /// The person's own sidebar choice, put back when the invite or the empty state no longer
    /// needs to change it (HIG Sidebars: people show and hide the sidebar themselves).
    @State private var columnsBeforeInvite: NavigationSplitViewVisibility?
    @State private var columnsBeforeEmpty: NavigationSplitViewVisibility?
    @State private var windowWidth: CGFloat = 0
    /// What a compact window (iPhone, a narrow iPad window) shows of the split view.
    @State private var compactColumn = NavigationSplitViewColumn.sidebar

    var body: some View {
        ZStack {
            navigation
                .accessibilityHidden(model.privacyCover)
            if model.privacyCover {
                PrivacyCover()
            }
        }
        // HIG (Sheets): the camera and its outcome are a full-screen modal, closed with the standard ✕.
        .fullScreenCover(isPresented: capturePresented) {
            NavigationStack {
                captureContent
                    .toolbar {
                        ToolbarItem(placement: .topBarLeading) {
                            Button("Chiudi", systemImage: "xmark", role: .close) { model.returnToSession() }
                                .keyboardShortcut(.cancelAction)
                                // HIG (Progress indicators): closing while the gallery is written
                                // would leave a registration done but unconfirmed; it takes seconds.
                                .disabled(updatingGallery)
                                .varcoToolbarSymbol()
                        }
                    }
            }
            .overlay { if model.privacyCover { PrivacyCover() } }
        }
        .sheet(isPresented: $model.showingSettings, onDismiss: { model.settingsDismissed() }) {
            SettingsView(model: model)
        }
        .onChange(of: model.isProcessing, initial: true) { wasProcessing, processing in
            processingStartedAt = processing ? Date() : nil
            if processing && !wasProcessing && model.cameraReady && !model.privacyCover && !model.showingSettings {
                UIImpactFeedbackGenerator(style: .soft).impactOccurred()
            }
        }
        .onChange(of: processingMessage) { _, message in
            if let message, let stage = VarcoPathStep.recognitionStage(for: message) {
                if stage == 0 { timeline.reset() }
                timeline.begin(stage)
            } else if message == nil {
                timeline.finish()
            }
        }
    }

    private var isCapturing: Bool {
        switch model.phase {
        case .positioning, .processing, .outcome, .failure: return true
        default: return false
        }
    }

    /// HIG (Split views, Sidebars): the sessions and the open one are a split view. In a regular
    /// width (iPad, a wide window) the sessions are a sidebar beside the session; in a compact
    /// one (iPhone, a narrow iPad window, the closed iPhone Duo) the same split view collapses to
    /// a stack, with the session above the list and Back between them. Being one view, resizing
    /// across the two keeps open sheets, searches and pushed pages. Without any session there is
    /// nothing to list, so the welcome stays full width.
    @ViewBuilder private var navigation: some View {
        if !model.savedSessions.isEmpty || model.activeSession != nil {
            NavigationSplitView(columnVisibility: $columns, preferredCompactColumn: $compactColumn) {
                SessionStartView(model: model, isSidebar: horizontalSizeClass == .regular) {
                    compactColumn = .detail
                }
            } detail: {
                NavigationStack { detail }
                    .environment(\.sessionsInSidebar, true)
                    // Where the window is too narrow to put the invite beside the session, the
                    // system floats it over the session; the session then makes room itself.
                    .safeAreaPadding(.trailing, inviteOverlapsSession ? InviteInspector.width : 0)
            }
            // On the split view, so the invite is a third column and the session narrows beside it.
            .modifier(InviteInspector(model: model))
            // Outside the inspector, so this is the whole window even while the invite is beside.
            .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { windowWidth = $0 }
            // The invite exists to approve requests in the session: where sidebar, session and
            // invite don't fit side by side, the sidebar steps aside meanwhile, then comes back.
            .onChange(of: model.showingInvite) { _, showing in
                if showing {
                    guard windowWidth < Self.threeColumnsMinimumWindow, columns != .detailOnly else { return }
                    columnsBeforeInvite = columns
                    withAnimation { columns = .detailOnly }
                } else if let previous = columnsBeforeInvite {
                    columnsBeforeInvite = nil
                    withAnimation { columns = previous }
                }
            }
            // Compact: the session once one is open or opening, the list otherwise.
            .onChange(of: showsSessionWhenCompact, initial: true) { _, shows in
                compactColumn = shows ? .detail : .sidebar
            }
            // With no session open the detail has nothing to show, so the sessions stay in view
            // even where the system would collapse the sidebar (open iPhone Duo, iPad mini).
            .onChange(of: model.activeSession == nil, initial: true) { _, noSession in
                if noSession {
                    if columns != .all { columnsBeforeEmpty = columns }
                    withAnimation { columns = .all }
                } else if let previous = columnsBeforeEmpty {
                    columnsBeforeEmpty = nil
                    withAnimation { columns = previous }
                }
            }
        } else {
            NavigationStack { content }
                .modifier(InviteInspector(model: model))
        }
    }

    private var showsSessionWhenCompact: Bool {
        if case .starting = model.phase, model.sessionToReopen != nil { return true }
        return model.activeSession != nil
    }

    /// Sidebar (320 pt), session (at least about 400) and invite (380) side by side.
    private static let threeColumnsMinimumWindow: CGFloat = 1100

    /// Decided from the window alone: measuring the session itself would change with the padding.
    private var inviteOverlapsSession: Bool {
        model.showingInvite && windowWidth > 0 && windowWidth < InviteInspector.besideMinimumWindow
    }

    /// The detail column: the open session, the setup of a new one, or a pointer to the sidebar.
    @ViewBuilder private var detail: some View {
        if case .starting = model.phase {
            // As in the single stack: «Apertura della sessione» only when one is being opened.
            if let session = model.sessionToReopen {
                SessionLoadingView(title: session.name) { model.cancelOpening() }
            } else {
                ProgressView("Controllo di chiavi e modelli sul dispositivo…")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        } else if model.activeSession != nil {
            SessionHomeView(model: model)
        } else if model.setupBusy {
            SessionPreparationView(model: model)
        } else {
            ContentUnavailableView("Nessuna sessione aperta", systemImage: "door.left.hand.closed",
                                   description: Text("Scegli una sessione nella barra laterale, oppure creane una nuova."))
        }
    }

    /// The screen under the capture modal: the session, or the start screens without one.
    @ViewBuilder private var content: some View {
        switch model.phase {
        case .starting:
            if let session = model.sessionToReopen {
                SessionLoadingView(title: session.name) { model.cancelOpening() }
            } else {
                ProgressView("Controllo di chiavi e modelli sul dispositivo…")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        case .setup:
            SessionStartView(model: model)
        default:
            if model.activeSession != nil { SessionHomeView(model: model) } else { SessionStartView(model: model) }
        }
    }

    @ViewBuilder private var captureContent: some View {
        switch model.phase {
        case .outcome(let outcome):
            OutcomeScreen(model: model, outcome: outcome, timeline: timeline)
        case .failure(let message):
            CaptureFailureScreen(message: message, isEnrollment: model.enrollmentDisplayName != nil) {
                model.retryCapture()
            }
        default:
            CaptureScreen(model: model, processingStartedAt: processingStartedAt, durations: timeline.durations) {
                CameraPreview(controller: model.camera)
            }
        }
    }

    private var capturePresented: Binding<Bool> {
        Binding(get: { isCapturing }, set: { presented in
            if !presented && isCapturing { model.returnToSession() }
        })
    }

    private var updatingGallery: Bool {
        if case .processing(let step) = model.phase { return step == ProcessingStep.gallery }
        return false
    }

    private var processingMessage: String? {
        if case .processing(let message) = model.phase { return message }
        return nil
    }
}

extension EnvironmentValues {
    /// In the split view's detail: the sidebar beside it already lists the sessions and opens Settings.
    @Entry var sessionsInSidebar = false
}
