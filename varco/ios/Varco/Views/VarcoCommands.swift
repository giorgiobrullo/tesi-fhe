import SwiftUI

/// What the start screen can do right now; nil while a form is open or a session is being set up.
struct StartCommands {
    let create: () -> Void
    let join: () -> Void
    let enterInvite: () -> Void
}

/// What the open session can do right now; an action is nil when its button is disabled.
struct SessionCommands {
    var invite: (() -> Void)?
    var enroll: (() -> Void)?
    var recognize: (() -> Void)?
    var refresh: (() -> Void)?
    var crypto: (() -> Void)?
    var switchSession: (() -> Void)?
    /// Asks first, with the same alert as the session menu.
    var leave: (() -> Void)?
    var isHost = false
}

extension FocusedValues {
    @Entry var varcoStart: StartCommands?
    @Entry var varcoSession: SessionCommands?
}

/// HIG (The menu bar): on iPad the menu bar shows the app's commands and their shortcuts. Each
/// one is also a control on screen, and a command is disabled exactly when its control is.
struct VarcoCommands: Commands {
    @ObservedObject var model: AccessModel
    @FocusedValue(\.varcoStart) private var start
    @FocusedValue(\.varcoSession) private var session
    @AppStorage(VarcoPreferences.technicalDetails) private var showsDetails = true

    var body: some Commands {
        // The system Settings item opens Varco's page in Settings; the app's own sheet sits beneath it.
        CommandGroup(after: .appSettings) {
            Button("Impostazioni di Varco…") { model.presentSettings() }
                // Like the gear button: not over the capture or Settings itself, nor mid-setup.
                .disabled(model.presentsModal || model.setupBusy)
        }
        CommandGroup(replacing: .newItem) {
            Button("Nuova sessione…") { start?.create() }
                .keyboardShortcut("n", modifiers: .command)
                .disabled(start == nil)
            Button("Unisciti con QR…") { start?.join() }
                .disabled(start == nil)
            Button("Inserisci un invito…") { start?.enterInvite() }
                .disabled(start == nil)
        }
        CommandMenu("Sessione") {
            Button("Prova riconoscimento") { session?.recognize?() }
                .keyboardShortcut(.return, modifiers: .command)
                .disabled(session?.recognize == nil)
            Button("Registra un volto…") { session?.enroll?() }
                .disabled(session?.enroll == nil)
            Button("Invita con QR") { session?.invite?() }
                .disabled(session?.invite == nil)
            Divider()
            Button("Aggiorna") { session?.refresh?() }
                .keyboardShortcut("r", modifiers: .command)
                .disabled(session?.refresh == nil)
            Button("Crittografia") { session?.crypto?() }
                .disabled(session?.crypto == nil)
            // HIG (The menu bar): the session menu's other commands are listed here too.
            Divider()
            Button("Cambia sessione") { session?.switchSession?() }
                .disabled(session?.switchSession == nil)
            Button(session?.isHost == true ? "Chiudi sessione…" : "Esci dalla sessione…") { session?.leave?() }
                .disabled(session?.leave == nil)
        }
        // HIG (The menu bar): Show/Hide Sidebar in the View menu of a window with a sidebar.
        SidebarCommands()
        CommandGroup(after: .sidebar) {
            Toggle("Dettagli tecnici", isOn: $showsDetails)
        }
    }
}

/// One nondestructive action in the Apple Pencil palette.
struct PaletteAction: Identifiable {
    let title: String
    let symbol: String
    let action: () -> Void
    var id: String { title }
}

/// HIG (Apple Pencil and Scribble): squeezing Apple Pencil Pro shows the screen's main actions next
/// to the tip — only when the person chose the contextual palette for squeeze in Settings, and only
/// actions that change nothing irreversibly. Squeeze is discrete: one squeeze, one palette.
struct PencilSqueezePalette: ViewModifier {
    let actions: [PaletteAction]
    @Environment(\.preferredPencilSqueezeAction) private var preferredAction
    @State private var anchor: UnitPoint?

    func body(content: Content) -> some View {
        content
            .onPencilSqueeze { phase in
                guard preferredAction == .showContextualPalette, !actions.isEmpty,
                      case .ended(let value) = phase else { return }
                anchor = value.hoverPose?.anchor ?? .center
            }
            .popover(isPresented: Binding(get: { anchor != nil }, set: { if !$0 { anchor = nil } }),
                     attachmentAnchor: .point(anchor ?? .center)) {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(actions) { item in
                        Button {
                            anchor = nil
                            item.action()
                        } label: {
                            Label(item.title, systemImage: item.symbol)
                                .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                                .padding(.horizontal, 14)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .hoverEffect(.highlight)
                    }
                }
                .padding(.vertical, 8)
                .frame(minWidth: 240)
                .presentationCompactAdaptation(.popover)
            }
    }
}

extension View {
    func pencilSqueezePalette(_ actions: [PaletteAction]) -> some View {
        modifier(PencilSqueezePalette(actions: actions))
    }
}
