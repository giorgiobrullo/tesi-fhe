import AVFoundation
import CoreImage.CIFilterBuiltins
import SwiftUI
import UIKit

// MARK: - Start

struct SessionStartView: View {
    @ObservedObject var model: AccessModel
    /// In the iPad split view the list is the sidebar: the open session is its selection and
    /// progress shows in the detail column instead (HIG Sidebars, Split views).
    var isSidebar = false
    /// In a compact split view, shows the session that is already open (its row was tapped).
    var showActive: (() -> Void)? = nil
    @State private var sheet: StartSheet?
    @State private var deviceName = SessionDefaults.deviceName
    @State private var forgetting: SessionCredentials?
    /// HIG (Lists and tables): an Edit button as an onscreen alternative to the swipe.
    @State private var editMode = EditMode.inactive
    @ScaledMetric(relativeTo: .title3) private var iconWidth: CGFloat = 30
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    /// HIG (Sheets): one sheet at a time, so the start actions wait while any form, Settings or
    /// the capture is up, as well as during setup and the open session's preparation.
    private var startActionsAvailable: Bool {
        sheet == nil && !model.setupBusy && !model.presentsModal && !model.preparingDevice
    }

    enum StartSheet: Identifiable {
        case create, scan, invitation
        var id: Self { self }
    }

    var body: some View {
        Group {
            if model.setupBusy && sheet == nil && !isSidebar {
                SessionPreparationView(model: model)
            } else if model.savedSessions.isEmpty {
                welcome
            } else {
                recents
            }
        }
        .safeAreaBar(edge: .bottom) {
            if isSidebar || !(model.setupBusy && sheet == nil) { startActions }
        }
        .pencilSqueezePalette(startActionsAvailable ? [
            PaletteAction(title: "Nuova sessione", symbol: "plus") { model.restoreCreationCode(); sheet = .create },
            PaletteAction(title: "Unisciti con QR", symbol: "qrcode.viewfinder") { sheet = .scan },
            PaletteAction(title: "Inserisci un invito", symbol: "link") { sheet = .invitation },
        ] : [])
        // Menu bar and keyboard (iPad): the start commands, while no form is open.
        .focusedSceneValue(\.varcoStart, startActionsAvailable ? StartCommands(
            create: { model.restoreCreationCode(); sheet = .create },
            join: { sheet = .scan },
            enterInvite: { sheet = .invitation }) : nil)
        .sheet(item: $sheet) { sheet in
            Group {
                switch sheet {
                case .create:
                    CreateSessionSheet(model: model, deviceName: $deviceName)
                case .scan, .invitation:
                    JoinSessionSheet(model: model, deviceName: $deviceName, startsWithScanner: sheet == .scan)
                }
            }
            // On the sheet itself, so the flag also clears when this list goes away under it.
            .onAppear { model.formSheetOpen = true }
            .onDisappear { model.formSheetOpen = false }
        }
        // A session opened from a form (create, join): the form has done its job. In a compact
        // window the split view then shows the session above this list.
        .onChange(of: model.activeSession?.id) { _, id in
            if id != nil { sheet = nil }
        }
        .toolbar {
            if !model.savedSessions.isEmpty && (isSidebar || !(model.setupBusy && sheet == nil)) {
                ToolbarItem(placement: .topBarLeading) {
                    Button(editMode.isEditing ? "Fine" : "Modifica") {
                        withAnimation { editMode = editMode.isEditing ? .inactive : .active }
                    }
                    .fontWeight(editMode.isEditing ? .semibold : .regular)
                }
            }
            ToolbarItem(placement: .topBarTrailing) {
                Button("Impostazioni", systemImage: "gearshape") { model.presentSettings() }
                    .disabled(model.setupBusy)
                    .varcoToolbarSymbol()
            }
        }
    }

    private var welcome: some View {
        ScrollView {
            VStack(spacing: 20) {
                // HIG (Branding): the logo stays in the introduction and Settings; this is an empty state.
                // Scales with Dynamic Type, like the symbol of ContentUnavailableView.
                Image(systemName: "door.left.hand.open")
                    .font(.largeTitle)
                    .imageScale(.large)
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
                VStack(spacing: 8) {
                    Text("Nessuna sessione")
                        .font(.title2.bold())
                        .accessibilityAddTraits(.isHeader)
                    Text("Crea una sessione o unisciti con l’invito di un host.")
                        .font(.body)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }
                if let message = model.setupMessage, !model.setupBusy {
                    SessionMessage(message: message)
                }
            }
            .frame(maxWidth: 440)
            .padding(.horizontal, 24)
            .padding(.top, 72)
            .frame(maxWidth: .infinity)
        }
        .scrollBounceBehavior(.basedOnSize)
    }

    private var recents: some View {
        List(selection: isSidebar ? sidebarSelection : nil) {
            if let message = model.setupMessage, !model.setupBusy {
                Section { SessionMessage(message: message, inList: true) }
            }
            Section {
                ForEach(model.savedSessions) { session in
                    // In the sidebar the list's selection opens the row: a button there would announce an
                    // action that does nothing (HIG, Accessibility).
                    Group {
                        if isSidebar {
                            sessionRow(session).accessibilityElement(children: .combine)
                        } else {
                            Button {
                                guard !editMode.isEditing else { return }
                                if session.id == model.activeSession?.id { showActive?(); return }
                                Task { await model.reopenSession(session) }
                            } label: {
                                sessionRow(session)
                            }
                            .tint(.primary)
                        }
                    }
                    .tag(session.id)
                    // The open session cannot be forgotten from here; switching waits for its preparation,
                    // also in a compact window, where this list is one Back away from the session.
                    .disabled(session.id != model.activeSession?.id && (model.preparingDevice || model.setupBusy))
                    .itemConfirmation("Rimuovere la sessione da questo dispositivo?", for: session, selection: $forgetting) {
                        Button("Rimuovi", role: .destructive) { Task { await model.forgetSession(session) } }
                    } message: {
                        Text("Chiavi e credenziali di «\(session.name)» vengono eliminate da questo dispositivo. La sessione resta sul server.")
                    }
                    // HIG (Context menus): the open session can't be forgotten here (it is left from its
                    // own menu), so its row offers no removal at all rather than one that does nothing.
                    .swipeActions(edge: .trailing) {
                        // HIG (Buttons): destructive actions use system red; the app tint would make it mint.
                        // No destructive role: SwiftUI would slide the row out before the confirmation.
                        if session.id != model.activeSession?.id {
                            Button("Rimuovi", systemImage: "trash") { forgetting = session }
                                .tint(.red)
                        }
                    }
                    .contextMenu {
                        if session.id != model.activeSession?.id {
                            Button("Rimuovi da questo dispositivo", systemImage: "trash", role: .destructive) {
                                forgetting = session
                            }
                        }
                    }
                    .deleteDisabled(session.id == model.activeSession?.id)
                }
                // Edit mode's delete asks first, like the swipe; the row stays until confirmed.
                .onDelete { offsets in
                    if let index = offsets.first { forgetting = model.savedSessions[index] }
                }
            } header: {
                Text("Sessioni recenti")
            } footer: {
                // HIG (Feedback): why the other sessions and the start actions are dimmed.
                if model.preparingDevice, let name = model.activeSession?.name {
                    Text("Per aprire o creare un’altra sessione, attendi che termini la preparazione di «\(name)» o interrompila.")
                } else {
                    Text("Le sessioni scadute o chiuse vengono rimosse automaticamente da questo dispositivo.")
                }
            }
            Section {
                Button("Inserisci un invito", systemImage: "link") { sheet = .invitation }
                    .disabled(model.preparingDevice)
            }
        }
        .modifier(RecentsListStyle(isSidebar: isSidebar))
        .navigationTitle("Sessioni")
        .navigationBarTitleDisplayMode(.large)
        .environment(\.editMode, $editMode)
        .onChange(of: model.savedSessions.isEmpty) { _, empty in if empty { editMode = .inactive } }
        .task {
            // The servers are asked once per visit; expiry is then checked locally.
            await model.pruneRecentSessions(checkingServer: true)
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(30)) } catch { break }
                await model.pruneRecentSessions(checkingServer: false)
            }
        }
    }

    private var startActions: some View {
        VStack(spacing: 10) {
            Button {
                model.restoreCreationCode()
                sheet = .create
            } label: {
                Label("Crea sessione", systemImage: "plus")
                    .frame(maxWidth: .infinity)
            }
            .varcoProminent()
            .accessibilityIdentifier("session.create")
            Button { sheet = .scan } label: {
                Label("Unisciti con QR", systemImage: "qrcode.viewfinder")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.glass)
            if model.savedSessions.isEmpty {
                // HIG (Accessibility): a 44 pt target, not just the height of the text.
                Button { sheet = .invitation } label: {
                    Text("Inserisci un invito")
                        .frame(maxWidth: .infinity, minHeight: 44)
                        .contentShape(Rectangle())
                }
                .font(.subheadline.weight(.medium))
            }
        }
        .varcoBarControl()
        .disabled(model.preparingDevice)
        .frame(maxWidth: 440)
        .padding(.horizontal, 24)
        .padding(.bottom, 8)
        .frame(maxWidth: .infinity)
    }

    private func sessionRow(_ session: SessionCredentials) -> some View {
        HStack(spacing: 14) {
            if !dynamicTypeSize.isAccessibilitySize {
                Image(systemName: "door.left.hand.open")
                    .font(.title3)
                    .foregroundStyle(VarcoTheme.accent)
                    .frame(width: iconWidth)
                    .accessibilityHidden(true)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(session.name).foregroundStyle(.primary)
                Text(URL(string: session.address)?.host ?? session.address)
                    .font(.footnote).foregroundStyle(.secondary)
                    .lineLimit(2)
                if let expiresAt = session.expiresAt {
                    TimelineView(.periodic(from: .now, by: 30)) { context in
                        Text(SessionDefaults.expiry(Date(timeIntervalSince1970: expiresAt), now: context.date))
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                }
            }
            Spacer(minLength: 8)
            if !editMode.isEditing && !isSidebar {
                Image(systemName: "chevron.forward")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.tertiary)
                    .accessibilityHidden(true)
            }
        }
        .contentShape(Rectangle())
    }

    private var sidebarSelection: Binding<String?> {
        Binding(get: { model.activeSession?.id }, set: { id in
            guard let id, id != model.activeSession?.id, !model.preparingDevice, !model.setupBusy,
                  let session = model.savedSessions.first(where: { $0.id == id }) else { return }
            Task { await model.reopenSession(session) }
        })
    }
}

/// Creating or joining a session: one spinner and the step, until the session opens.
struct SessionPreparationView: View {
    @ObservedObject var model: AccessModel

    var body: some View {
        // HIG (Progress indicators): a spinner throughout; never switched for a bar.
        VStack(spacing: 18) {
            ProgressView().controlSize(.large)
            VStack(spacing: 6) {
                Text(model.setupStage?.title ?? "Collegamento al server…")
                    .font(.headline)
                if let stage = model.setupStage, let step = SetupStepProgress.step(of: stage) {
                    UploadObserver(monitor: model.keyUploadMonitor) { upload in
                        TimelineView(.periodic(from: .now, by: 1)) { context in
                            Text(SetupStepProgress.caption(step: step, upload: upload,
                                                           stageStartedAt: model.setupStageStartedAt, now: context.date))
                                .font(.subheadline).foregroundStyle(.secondary).monospacedDigit()
                        }
                    }
                }
                Text("Mantieni Varco aperto fino al termine.")
                    .font(.subheadline).foregroundStyle(.secondary)
            }
            .multilineTextAlignment(.center)
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .accessibilityElement(children: .combine)
    }
}

/// The sidebar style beside the session, an inset list elsewhere. `isSidebar` changes only when
/// the window crosses between regular and compact width, where the list is laid out anew anyway.
private struct RecentsListStyle: ViewModifier {
    let isSidebar: Bool

    func body(content: Content) -> some View {
        if isSidebar {
            content.listStyle(.sidebar)
        } else {
            content.listStyle(.insetGrouped)
        }
    }
}

// MARK: - Defaults

/// Editable defaults for the session forms, derived without permissions or network.
enum SessionDefaults {
    /// «Scade tra 2 ore», recomputed as time passes.
    static func expiry(_ date: Date, now: Date) -> String {
        date > now ? "Scade \(date.formatted(.relative(presentation: .named, unitsStyle: .wide)))" : "Scaduta"
    }

    /// For example «Sessione del 21 ottobre».
    static func roomName(on date: Date = .now) -> String {
        "Sessione del \(date.formatted(.dateTime.day().month(.wide).locale(Locale(identifier: "it_IT"))))"
    }

    /// The marketing model, such as «iPhone 17 Pro». iOS returns only a generic device name to
    /// apps, so the hardware identifier is mapped here; unknown models fall back to «iPhone»/«iPad».
    static let deviceName: String = {
        let identifier = ProcessInfo.processInfo.environment["SIMULATOR_MODEL_IDENTIFIER"] ?? {
            var system = utsname()
            uname(&system)
            return withUnsafeBytes(of: system.machine) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
        }()
        return marketingNames[identifier] ?? UIDevice.current.model
    }()

    /// SF Symbol for a device name, matching the web demo's silhouettes.
    static func symbol(forDevice name: String) -> String {
        let words = Set(name.lowercased().split(whereSeparator: { !$0.isLetter && !$0.isNumber }).map(String.init))
        if words.contains("ipad") || words.contains("tablet") || name.lowercased().contains("galaxy tab") { return "ipad" }
        if words.contains("iphone") { return "iphone" }
        if !words.isDisjoint(with: ["pixel", "android", "galaxy", "samsung", "oneplus", "xiaomi", "redmi",
                                    "huawei", "motorola", "moto", "oppo", "vivo", "nothing"]) { return "smartphone" }
        if !words.isDisjoint(with: ["mac", "macbook", "laptop", "computer", "pc"]) { return "laptopcomputer" }
        return "iphone"
    }

    // From Xcode's simulator device profiles (`modelIdentifier`), October 2026.
    private static let marketingNames: [String: String] = [
        "iPhone13,1": "iPhone 12 mini",
        "iPhone13,2": "iPhone 12",
        "iPhone13,3": "iPhone 12 Pro",
        "iPhone13,4": "iPhone 12 Pro Max",
        "iPhone14,2": "iPhone 13 Pro",
        "iPhone14,3": "iPhone 13 Pro Max",
        "iPhone14,4": "iPhone 13 mini",
        "iPhone14,5": "iPhone 13",
        "iPhone14,6": "iPhone SE",
        "iPhone14,7": "iPhone 14",
        "iPhone14,8": "iPhone 14 Plus",
        "iPhone15,2": "iPhone 14 Pro",
        "iPhone15,3": "iPhone 14 Pro Max",
        "iPhone15,4": "iPhone 15",
        "iPhone15,5": "iPhone 15 Plus",
        "iPhone16,1": "iPhone 15 Pro",
        "iPhone16,2": "iPhone 15 Pro Max",
        "iPhone17,1": "iPhone 16 Pro",
        "iPhone17,2": "iPhone 16 Pro Max",
        "iPhone17,3": "iPhone 16",
        "iPhone17,4": "iPhone 16 Plus",
        "iPhone17,5": "iPhone 16e",
        "iPhone18,1": "iPhone 17 Pro",
        "iPhone18,2": "iPhone 17 Pro Max",
        "iPhone18,3": "iPhone 17",
        "iPhone18,4": "iPhone Air",
        "iPhone18,5": "iPhone 17e",
        "iPad14,9": "iPad Air 11\"",
        "iPad14,11": "iPad Air 13\"",
        "iPad15,3": "iPad Air 11\"",
        "iPad15,5": "iPad Air 13\"",
        "iPad15,7": "iPad",
        "iPad16,2": "iPad mini",
        "iPad16,4": "iPad Pro 11\"",
        "iPad16,6": "iPad Pro 13\"",
        "iPad16,9": "iPad Air 11\"",
        "iPad16,11": "iPad Air 13\"",
        "iPad17,2": "iPad Pro 11\"",
        "iPad17,4": "iPad Pro 13\"",
    ]
}

// MARK: - Create

struct CreateSessionSheet: View {
    @ObservedObject var model: AccessModel
    @Binding var deviceName: String
    @State private var roomName = SessionDefaults.roomName()
    @State private var selectedPreset = ""
    @State private var serverExpanded = false
    @State private var confirmingDiscard = false
    @State private var initialDeviceName: String?
    @FocusState private var focusedField: Field?
    @Environment(\.dismiss) private var dismiss

    private enum Field: Hashable { case room, device, server, code }

    /// Edits worth protecting: anything beyond the prefilled defaults.
    private var hasEdits: Bool {
        roomName != SessionDefaults.roomName() || !selectedPreset.isEmpty
            || (initialDeviceName.map { $0 != deviceName } ?? false)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    LabeledContent("Nome") {
                        TextField("Per esempio, Studio", text: $roomName)
                            .multilineTextAlignment(.trailing)
                            .accessibilityIdentifier("session.name")
                            .textInputAutocapitalization(.sentences)
                            .focused($focusedField, equals: .room)
                            .submitLabel(.next)
                            .onSubmit { focusedField = .device }
                    }
                    LabeledContent("Questo dispositivo") {
                        TextField("Nome del dispositivo", text: $deviceName)
                            .multilineTextAlignment(.trailing)
                            .accessibilityIdentifier("session.device")
                            .focused($focusedField, equals: .device)
                            // HIG (Virtual keyboards): Return performs the form's action when it can.
                            .submitLabel(canCreate ? .go : .done)
                            .onSubmit { if canCreate { createSession() } else { focusedField = nil } }
                    }
                } footer: {
                    if let problem = SessionRules.labelProblem(roomName).map({ "Nome: \($0)" })
                        ?? SessionRules.labelProblem(deviceName).map({ "Dispositivo: \($0)" }) {
                        Label(problem, systemImage: "exclamationmark.circle").foregroundStyle(.red)
                    } else {
                        Text("Il dispositivo verrà preparato automaticamente.")
                    }
                }

                Section {
                    Picker("Galleria", selection: $selectedPreset) {
                        Text("Galleria vuota").tag("")
                        ForEach(model.serviceCapabilities?.presets ?? []) { preset in
                            Text(preset.name).tag(preset.id)
                        }
                    }
                    .pickerStyle(.menu)
                    .accessibilityIdentifier("session.preset")
                    .disabled(model.serviceCapabilities == nil)
                } header: {
                    Text("Galleria di partenza")
                } footer: {
                    presetFooter
                }

                serverSection

                if let message = model.setupMessage, !model.setupBusy {
                    Section { SessionMessage(message: message, inList: true) }
                }
            }
            .scrollDismissesKeyboard(.interactively)
            .navigationTitle("Nuova sessione")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Annulla", systemImage: "xmark", role: .cancel) {
                        focusedField = nil
                        if hasEdits { confirmingDiscard = true } else { dismiss() }
                    }
                    .keyboardShortcut(.cancelAction)
                    .disabled(model.setupBusy)
                    .varcoToolbarSymbol()
                    // HIG (Sheets): confirm before discarding edits.
                    .confirmationDialog("Annullare la nuova sessione?", isPresented: $confirmingDiscard,
                                        titleVisibility: .visible) {
                        Button("Elimina modifiche", role: .destructive) { dismiss() }
                        Button("Continua a modificare", role: .cancel) {}
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    if model.setupBusy {
                        ProgressView()
                    } else {
                        Button(action: createSession) { VarcoConfirmLabel(title: "Crea sessione", systemImage: "checkmark") }
                            .varcoProminent()
                            .disabled(!canCreate)
                            .accessibilityIdentifier("session.create.confirm")
                    }
                }
            }
            // HIG (Sheets): with edits, a swipe down asks before discarding them, like Annulla.
            .interactiveDismissDisabled(model.setupBusy || hasEdits)
            .background {
                DismissAttemptObserver {
                    if hasEdits && !model.setupBusy { focusedField = nil; confirmingDiscard = true }
                }
            }
            .onAppear { if initialDeviceName == nil { initialDeviceName = deviceName } }
            .task { await model.loadCapabilities() }
            // HIG (Entering data): check an edited address as soon as editing ends.
            .onChange(of: focusedField) { old, new in
                if old == .server, new != .server, model.serviceCapabilities == nil, !model.loadingCapabilities {
                    Task { await model.loadCapabilities() }
                }
            }
            .onChange(of: model.serviceCapabilities?.publicCreation) { _, isPublic in
                if isPublic == false && model.creationCode.isEmpty { serverExpanded = true }
            }
        }
    }

    @ViewBuilder private var presetFooter: some View {
        if selectedPreset.isEmpty {
            Text("Inizia senza volti. Potrai registrarli nella sessione.")
        } else if let preset = model.serviceCapabilities?.presets.first(where: { $0.id == selectedPreset }) {
            VStack(alignment: .leading, spacing: 6) {
                Text(preset.description ?? "\(preset.count) volti già disponibili nella galleria.")
                if let url = preset.creditsURL(address: model.serverAddress) {
                    Link("Fonti e licenze dei ritratti", destination: url)
                }
            }
        }
    }

    private var serverSection: some View {
        Section {
            LabeledContent("Server") {
                HStack(spacing: 8) {
                    if model.loadingCapabilities {
                        ProgressView().controlSize(.small)
                    } else if model.serviceCapabilities != nil {
                        Image(systemName: "checkmark.circle.fill").foregroundStyle(VarcoTheme.accent)
                            .accessibilityLabel("Collegato")
                    }
                    Text(URL(string: model.serverAddress)?.host ?? model.serverAddress)
                        .textSelection(.enabled)
                }
            }
            if let error = model.capabilitiesError {
                SessionMessage(message: error, inList: true)
                Button("Riprova") { reloadCapabilities() }
            }
            DisclosureGroup("Opzioni server", isExpanded: $serverExpanded) {
                // HIG (Text fields): a label besides the placeholder.
                LabeledContent("Indirizzo") {
                    TextField("https://…", text: $model.serverAddress)
                        .multilineTextAlignment(.trailing)
                        .keyboardType(.URL).textContentType(.URL)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                        .focused($focusedField, equals: .server)
                        .submitLabel(.next)
                        .onSubmit { focusedField = .code }
                        .onChange(of: model.serverAddress) { _, _ in
                            model.invalidateCapabilities()
                            model.restoreCreationCode()
                            selectedPreset = ""
                        }
                }
                LabeledContent("Codice") {
                    SecureField("Se richiesto", text: $model.creationCode)
                        .multilineTextAlignment(.trailing)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                        .focused($focusedField, equals: .code)
                        .submitLabel(.done)
                        .onSubmit { focusedField = nil }
                }
                Button("Verifica server") { reloadCapabilities() }
            }
        } footer: {
            if let capabilities = model.serviceCapabilities, !capabilities.publicCreation && model.creationCode.isEmpty {
                Text("Questo server richiede un codice di creazione: inseriscilo nel campo «Codice» qui sopra.")
            }
        }
    }

    private var canCreate: Bool {
        guard let capabilities = model.serviceCapabilities else { return false }
        return !model.loadingCapabilities
            && SessionRules.isValidLabel(roomName)
            && SessionRules.isValidLabel(deviceName)
            && (capabilities.publicCreation || !model.creationCode.isEmpty)
    }

    private func createSession() {
        focusedField = nil
        Task {
            await model.createRoom(name: roomName.trimmingCharacters(in: .whitespacesAndNewlines),
                deviceName: deviceName.trimmingCharacters(in: .whitespacesAndNewlines),
                presetId: selectedPreset.isEmpty ? nil : selectedPreset)
        }
    }

    private func reloadCapabilities() {
        focusedField = nil
        Task { await model.loadCapabilities() }
    }
}

// MARK: - Join

struct JoinSessionSheet: View {
    @ObservedObject var model: AccessModel
    @Binding var deviceName: String
    let startsWithScanner: Bool
    @State private var path: [Step]
    @State private var parsedInvite: ParsedRoomInvite?
    @Environment(\.dismiss) private var dismiss

    init(model: AccessModel, deviceName: Binding<String>, startsWithScanner: Bool) {
        self.model = model
        _deviceName = deviceName
        self.startsWithScanner = startsWithScanner
        // The manual form is the root when it is the starting point, so no camera opens.
        _path = State(initialValue: [])
    }

    private enum Step: Hashable {
        case manual
        case confirm(address: String)
    }

    var body: some View {
        NavigationStack(path: $path) {
            // HIG (Sheets): the first screen offers Cancel; Back only leads to a previous step.
            Group {
                if startsWithScanner { scanner } else { manualForm }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Annulla", systemImage: "xmark", role: .cancel) { dismiss() }
                        .keyboardShortcut(.cancelAction)
                        .varcoToolbarSymbol()
                }
            }
            .navigationDestination(for: Step.self) { step in
                switch step {
                case .manual:
                    ManualInvitationForm { invite in
                        parsedInvite = invite
                        path.append(.confirm(address: invite.address))
                    }
                case .confirm:
                    if let parsedInvite {
                        JoinConfirmationForm(model: model, invite: parsedInvite, deviceName: $deviceName)
                    }
                }
            }
        }
        .interactiveDismissDisabled(model.setupBusy)
    }

    private var manualForm: some View {
        ManualInvitationForm { invite in
            parsedInvite = invite
            path.append(.confirm(address: invite.address))
        }
    }

    private var scanner: some View {
        QRScannerView { value in
            guard let invite = try? ParsedRoomInvite(value.trimmingCharacters(in: .whitespacesAndNewlines)) else {
                // HIG (Writing): say what to do, not only what went wrong.
                return "Questo QR non è un invito Varco. Inquadra il QR nel foglio di invito dell’host."
            }
            parsedInvite = invite
            path.append(.confirm(address: invite.address))
            return nil
        }
        .navigationTitle("Scansiona QR")
        .navigationBarTitleDisplayMode(.inline)
        .safeAreaBar(edge: .bottom) {
            Button {
                path.append(.manual)
            } label: {
                Label("Inserisci un invito", systemImage: "link")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.glass)
            .varcoBarControl()
            .padding(.horizontal, 24)
            .padding(.bottom, 8)
        }
    }
}

private struct ManualInvitationForm: View {
    let onValid: (ParsedRoomInvite) -> Void
    @State private var invitationText = ""
    @State private var invitationError: String?
    @FocusState private var focused: Bool

    var body: some View {
        Form {
            Section {
                TextField("Incolla il link di invito", text: editableInvitation, axis: .vertical)
                    .keyboardType(.URL)
                    .lineLimit(2...5)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                    .focused($focused)
                    .submitLabel(.go)
                    .onSubmit {
                        if invitationText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { focused = false }
                        else { validate() }
                    }
                if UIPasteboard.general.hasStrings || UIPasteboard.general.hasURLs {
                    PasteButton(payloadType: String.self) { values in
                        if let value = values.first { invitationText = value; validate() }
                    }
                }
            } header: {
                Text("Link")
            } footer: {
                if let invitationError {
                    Label(invitationError, systemImage: "exclamationmark.circle")
                        .foregroundStyle(.red)
                } else {
                    Text("L’host può condividere il link dal foglio di invito.")
                }
            }
        }
        .scrollDismissesKeyboard(.interactively)
        .navigationTitle("Invito")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button(action: validate) { VarcoConfirmLabel(title: "Verifica invito", systemImage: "arrow.right") }
                    .varcoProminent()
                    .disabled(invitationText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
    }

    private var editableInvitation: Binding<String> {
        Binding(get: { invitationText }, set: { value in
            // A link is one line: in this wrapping field Return ("Vai") would add a line break, so
            // it submits instead, as its label says (HIG Virtual keyboards).
            if value.contains("\n") {
                invitationText = value.replacingOccurrences(of: "\n", with: "")
                if invitationText.trimmingCharacters(in: .whitespaces).isEmpty { focused = false } else { validate() }
                return
            }
            invitationText = value
            invitationError = nil
        })
    }

    private func validate() {
        focused = false
        do {
            onValid(try ParsedRoomInvite(invitationText.trimmingCharacters(in: .whitespacesAndNewlines)))
            invitationError = nil
        } catch {
            invitationError = error.userMessage
        }
    }
}

private struct JoinConfirmationForm: View {
    @ObservedObject var model: AccessModel
    let invite: ParsedRoomInvite
    @Binding var deviceName: String
    @FocusState private var focused: Bool

    var body: some View {
        Form {
            Section {
                LabeledContent("Server") {
                    Text(URL(string: invite.address)?.host ?? invite.address)
                        .textSelection(.enabled)
                }
            } footer: {
                Text("Continua solo se riconosci questo server. L’host dovrà approvare il tuo accesso.")
            }
            Section {
                LabeledContent("Questo dispositivo") {
                    TextField("Nome del dispositivo", text: $deviceName)
                        .multilineTextAlignment(.trailing)
                        .accessibilityIdentifier("session.device")
                        .focused($focused)
                        .submitLabel(SessionRules.isValidLabel(deviceName) && !model.setupBusy ? .go : .done)
                        .onSubmit {
                            if SessionRules.isValidLabel(deviceName) && !model.setupBusy { requestAccess() }
                            else { focused = false }
                        }
                }
            } footer: {
                if let problem = SessionRules.labelProblem(deviceName) {
                    Label(problem, systemImage: "exclamationmark.circle").foregroundStyle(.red)
                } else {
                    Text("L’host vedrà questo nome nella richiesta di accesso.")
                }
            }
            if let message = model.setupMessage, !model.setupBusy {
                Section { SessionMessage(message: message, inList: true) }
            }
        }
        .scrollDismissesKeyboard(.interactively)
        .navigationTitle("Richiedi accesso")
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(model.setupBusy)
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                if model.setupBusy {
                    ProgressView()
                } else {
                    Button(action: requestAccess) {
                        VarcoConfirmLabel(title: "Richiedi accesso", systemImage: "checkmark")
                    }
                    .varcoProminent()
                    .disabled(!SessionRules.isValidLabel(deviceName))
                }
            }
        }
    }

    private func requestAccess() {
        focused = false
        Task {
            await model.joinRoom(invite, deviceName: deviceName.trimmingCharacters(in: .whitespacesAndNewlines))
        }
    }
}

// MARK: - Session home

struct SessionHomeView: View {
    @ObservedObject var model: AccessModel
    @AppStorage(VarcoPreferences.technicalDetails) private var showsDetails = true
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @ScaledMetric(relativeTo: .body) private var portraitSide: CGFloat = 96
    @ScaledMetric(relativeTo: .title3) private var iconWidth: CGFloat = 30
    @State private var creatingInvite = false
    @State private var enrolling = false
    @State private var enrollmentName = ""
    @State private var confirmingClose = false
    @State private var removingMember: RoomMember?
    @State private var rejectingMember: RoomMember?
    @State private var removingIdentity: RoomIdentity?
    /// Rows removed in the list before the server confirms; they come back if it refuses.
    @State private var hiddenIdentities: Set<String> = []
    @State private var hiddenMembers: Set<String> = []
    @State private var showingCrypto = false
    @State private var gallerySearch = ""
    @FocusState private var gallerySearchFocused: Bool
    /// The gallery page (iPad): Select to remove several faces, and a face to scroll to.
    @State private var selectingFaces = false
    @State private var selectedFaces: Set<String> = []
    @State private var confirmingSelectionRemoval = false
    @State private var revealedFace: String?
    @State private var confirmation: String?
    /// Requests being approved, each with a spinner in its own button.
    @State private var approving: Set<String> = []
    @State private var retryingOpen = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.sessionsInSidebar) private var sessionsInSidebar

    var body: some View {
        Group {
            if model.sessionUnavailable {
                unavailableSession
            } else if let room = model.room {
                sessionContent(room)
            } else if model.setupBusy || model.setupMessage == nil {
                openingSession
            } else {
                openingFailure
            }
        }
        .task(id: model.activeSession?.id) {
            while !Task.isCancelled && !model.sessionUnavailable {
                await model.refreshSession()
                guard !model.sessionUnavailable else { return }
                do { try await Task.sleep(for: .seconds(4)) } catch { break }
            }
        }
        .sheet(isPresented: $enrolling) {
            EnrollmentNameSheet(name: $enrollmentName,
                                existingNames: Set(model.room?.gallery.map(\.name) ?? [])) { name in
                enrolling = false
                model.startEnrollment(name: name)
                enrollmentName = ""
            }
            .presentationDetents([.medium, .large])
            .presentationDragIndicator(.visible)
            .onAppear { model.formSheetOpen = true }
            .onDisappear { model.formSheetOpen = false }
        }
        // HIG (Alerts): an uncommon destructive action that can't be undone gets an alert, in case
        // it was chosen by mistake. Centered, not a popover pointing at the menu that is gone.
        .alert(model.isHost ? "Chiudere la sessione per tutti?" : "Uscire dalla sessione?",
               isPresented: $confirmingClose) {
            // HIG (Alerts): not the destructive style, since it carries out what was just chosen
            // from the menu, where the item is already red.
            Button(model.isHost ? "Chiudi sessione" : "Esci") {
                Task { await model.leaveRoom(close: model.isHost) }
            }
            Button("Annulla", role: .cancel) {}
        } message: {
            Text(model.isHost
                 ? "Tutti i dispositivi escono e la galleria viene eliminata dal server. Non si può annullare."
                 : "Per rientrare servirà un nuovo invito dall’host.")
        }
        // HIG (Alerts): a host action that failed is reported where the person acted.
        .alert(model.actionFailure?.title ?? "",
               isPresented: Binding(get: { model.actionFailure != nil }, set: { if !$0 { model.actionFailure = nil } }),
               presenting: model.actionFailure) { _ in
            Button("OK") {}
        } message: { failure in
            Text(failure.message)
        }
    }

    private func sessionContent(_ room: RoomSnapshot) -> some View {
        ScrollViewReader { proxy in
            sessionList(room)
                .onChange(of: model.enrolledName, initial: true) { _, name in
                    guard let name else { return }
                    model.acknowledgeEnrollment()
                    confirm("Volto registrato: \(name)")
                    reveal(name, in: room, with: proxy)
                }
        }
    }

    /// Scrolls to a face just registered, so it is seen landing in the gallery.
    private func reveal(_ name: String, in room: RoomSnapshot, with proxy: ScrollViewProxy) {
        guard let identity = model.room?.gallery.first(where: { $0.name == name }) else { return }
        gallerySearch = ""
        gallerySearchFocused = false
        Task {
            // After the capture screen has gone.
            try? await Task.sleep(for: .milliseconds(600))
            // With the gallery on its own page, that page scrolls to it while it is open.
            if usesGalleryPage { revealedFace = identity.id; return }
            withAnimation(reduceMotion ? nil : .default) { proxy.scrollTo(identity.id, anchor: .center) }
        }
    }

    private func sessionList(_ room: RoomSnapshot) -> some View {
        List {
            statusSection(room)
            if model.isHost, let pending = room.pending, !pending.isEmpty {
                pendingRequests(pending.filter { !hiddenMembers.contains($0.id) })
            }
            Group {
                devices(room)
                gallery(room)
            }
            .disabled(inviteIsSheet)
        }
        .listStyle(.insetGrouped)
        .scrollDismissesKeyboard(.interactively)
        .refreshable { await model.refreshSession() }
        .navigationTitle(room.name)
        .navigationSubtitle(summary(room))
        .navigationBarTitleDisplayMode(.large)
        .onChange(of: !usesGalleryPage && (!room.gallery.isEmpty || !gallerySearch.isEmpty)) { _, available in
            if !available { gallerySearchFocused = false }
        }
        .toolbar {
            if model.isHost {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    inviteButton.varcoToolbarSymbol()
                    enrollmentButton.varcoToolbarSymbol()
                }
                ToolbarSpacer(.fixed, placement: .topBarTrailing)
            }
            ToolbarItem(placement: .topBarTrailing) { sessionMenu(room).disabled(inviteIsSheet) }
        }
        .safeAreaBar(edge: .bottom) {
            if !gallerySearchFocused { primaryAction(room) }
        }
        .navigationDestination(isPresented: $showingCrypto) { CryptoDetailsView(model: model) }
        // Not while the enrollment form, Settings or the capture covers this screen.
        .focusedSceneValue(\.varcoSession, enrolling || model.presentsModal ? nil : commands(room))
        .pencilSqueezePalette(enrolling || model.presentsModal ? [] : paletteActions(commands(room)))
        .onChange(of: room.gallery.map(\.identityId), initial: true) { _, ids in
            LocalPortraitStore.prune(roomID: room.roomId, keeping: Set(ids))
        }
        .overlay(alignment: .top) { confirmationToast }
        .onChange(of: model.sessionNotice, initial: true) { _, notice in
            guard let notice else { return }
            model.acknowledgeSessionNotice()
            confirm(notice)
        }
    }

    @ViewBuilder private var confirmationToast: some View {
        if let confirmation {
            Label {
                Text(confirmation)
            } icon: {
                Image(systemName: "checkmark.circle.fill")
                    .symbolRenderingMode(.palette)
                    .foregroundStyle(VarcoTheme.night, VarcoTheme.mint)
            }
            .font(.subheadline.weight(.semibold))
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            // HIG (Materials): status, not a control, so a standard material, not Liquid Glass.
            .background(.regularMaterial, in: .capsule)
            .padding(.top, 8)
            .onTapGesture { withAnimation(reduceMotion ? nil : .snappy) { self.confirmation = nil } }
            .accessibilityAddTraits(.isStaticText)
            .transition(.move(edge: .top).combined(with: .opacity))
        }
    }

    // MARK: Status

    @ViewBuilder private func statusSection(_ room: RoomSnapshot) -> some View {
        // While busy the model reports progress here too; the stage row below already shows it.
        if let message = model.setupMessage, !model.setupBusy {
            Section { SessionMessage(message: message, inList: true) }
        }
        if room.currentMember?.approved != true {
            Section {
                Label {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("In attesa dell’host").font(.headline)
                        Text("L’host deve approvare questo dispositivo prima di continuare.")
                            .font(.subheadline).foregroundStyle(.secondary)
                    }
                } icon: {
                    Image(systemName: "hourglass").foregroundStyle(VarcoTheme.accent)
                        .symbolEffect(.pulse, options: .repeating, isActive: !reduceMotion)
                }
                if let memberId = model.activeSession?.memberId {
                    LabeledContent("Codice richiesta") {
                        Text(String(memberId.suffix(6)).uppercased())
                            .font(.body.monospaced().weight(.semibold))
                            .speechSpellsOutCharacters()
                            .foregroundStyle(.primary)
                            .textSelection(.enabled)
                    }
                }
            } footer: {
                Text("Comunica il codice all’host: lo vedrà accanto alla tua richiesta.")
            }
        } else if model.preparingDevice {
            Section {
                // One row: title, step and explanation are a single piece of information.
                VStack(alignment: .leading, spacing: 12) {
                    HStack(spacing: 14) {
                        ProgressView()
                        Text(model.setupStage?.title ?? "Aggiornamento della sessione…")
                    }
                    if let stage = model.setupStage {
                        UploadObserver(monitor: model.keyUploadMonitor) { upload in
                            SetupStepProgress(stage: stage, upload: upload, stageStartedAt: model.setupStageStartedAt)
                        }
                    }
                    if showsDetails, let stage = model.setupStage {
                        Text(stage.technicalDetail)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(.vertical, 4)
                // HIG (Progress indicators): minutes of work can be halted; what is done is kept.
                Button("Interrompi preparazione", role: .cancel) { model.stopPreparation() }
            } footer: {
                // HIG (Feedback): also why changing or closing the session waits.
                Text(model.preparationContinuesInBackground
                     ? "Puoi uscire da Varco: la preparazione continua e il suo avanzamento resta visibile. Per cambiare o chiudere la sessione, attendi il termine o interrompila."
                     : "Mantieni Varco aperto fino al termine. Per cambiare o chiudere la sessione, attendi il termine o interrompila.")
            }
        } else if !needsPreparation(room) && !room.ready && !room.gallery.isEmpty {
            Section {
                Label {
                    Text("Sincronizzazione della galleria")
                } icon: {
                    Image(systemName: "arrow.triangle.2.circlepath")
                        .symbolEffect(.rotate, options: .repeating, isActive: !reduceMotion)
                }
            }
            .foregroundStyle(.secondary)
        }
    }

    /// Also when the server lost this device's key: the room still lists it as received.
    private func needsPreparation(_ room: RoomSnapshot) -> Bool {
        !model.keysReady || !model.modelsReady || room.currentMember?.keyReady != true || model.keyLostOnServer
    }

    // MARK: Toolbar

    /// One primary action per state, always at the bottom within thumb reach.
    @ViewBuilder private func primaryAction(_ room: RoomSnapshot) -> some View {
        if room.currentMember?.approved == true && !model.sessionUnavailable {
            Group {
                if needsPreparation(room) && !model.preparingDevice {
                    Button {
                        Task { await model.retrySessionPreparation() }
                    } label: {
                        Label("Completa preparazione", systemImage: "arrow.clockwise")
                            .frame(maxWidth: .infinity)
                    }
                    .disabled(model.setupBusy)
                } else if model.isHost && room.gallery.isEmpty {
                    Button {
                        enrolling = true
                    } label: {
                        Label("Registra un volto", systemImage: "person.crop.rectangle.badge.plus")
                            .frame(maxWidth: .infinity)
                    }
                    .disabled(model.setupBusy || needsPreparation(room))
                } else {
                    Button {
                        model.startRecognition()
                    } label: {
                        // HIG (Branding): Apple trademarks, such as the Face ID symbol, stay out of apps.
                        Label("Prova riconoscimento", systemImage: "person.fill.viewfinder")
                            .frame(maxWidth: .infinity)
                    }
                    .disabled(!room.ready || model.setupBusy || needsPreparation(room))
                }
            }
            .varcoProminent()
            .varcoBarControl()
            .frame(maxWidth: 520)
            .padding(.horizontal, 24)
            .padding(.bottom, 8)
        }
    }

    private var enrollmentButton: some View {
        Button("Registra un volto", systemImage: "plus") { enrolling = true }
            .disabled(!model.keysReady || !model.modelsReady || !model.keyOnServer || model.setupBusy
                      || model.preparingDevice || inviteIsSheet || model.room?.isGalleryFull == true)
            .accessibilityIdentifier("session.enroll")
    }

    private func openInvite() {
        creatingInvite = true
        Task {
            do {
                try await model.createInvite()
                if model.sessionInviteURL != nil { model.showingInvite = true }
            } catch {
                model.actionFailure = ActionFailure(title: "Impossibile creare l’invito", message: error.userMessage)
            }
            creatingInvite = false
        }
    }

    /// On iPhone the invite is a sheet over the session, and a dialog or form presented from beneath
    /// it would not appear; on iPad it is a column, and the session stays usable beside it (HIG, Sheets:
    /// a nonmodal view lets people act on the parent).
    private var inviteIsSheet: Bool { model.showingInvite && horizontalSizeClass == .compact }

    private var canInvite: Bool {
        model.isHost && !model.setupBusy && !creatingInvite && !model.showingInvite && model.room?.isFull != true
    }

    private var canEnroll: Bool {
        model.isHost && model.keysReady && model.modelsReady && model.keyOnServer && !model.setupBusy
            && !model.preparingDevice && !inviteIsSheet && model.room?.isGalleryFull != true
    }

    private func canRecognize(_ room: RoomSnapshot) -> Bool {
        room.currentMember?.approved == true && room.ready && !model.setupBusy && !needsPreparation(room)
            && !model.sessionUnavailable
    }

    /// The same actions as the buttons, for the menu bar and the keyboard on iPad.
    private func commands(_ room: RoomSnapshot) -> SessionCommands {
        SessionCommands(invite: canInvite ? { openInvite() } : nil,
                        enroll: canEnroll ? { enrolling = true } : nil,
                        recognize: canRecognize(room) ? { model.startRecognition() } : nil,
                        refresh: { Task { await model.refreshSession() } },
                        crypto: room.currentMember?.approved == true ? { showingCrypto = true } : nil,
                        switchSession: waitsForPreparation ? nil : { Task { await model.chooseAnotherSession() } },
                        leave: waitsForPreparation ? nil : { confirmingClose = true },
                        isHost: model.isHost)
    }

    /// The same commands, for the Apple Pencil Pro palette (all nondestructive).
    private func paletteActions(_ commands: SessionCommands) -> [PaletteAction] {
        [commands.recognize.map { PaletteAction(title: "Prova riconoscimento", symbol: "person.fill.viewfinder", action: $0) },
         commands.enroll.map { PaletteAction(title: "Registra un volto", symbol: "person.crop.rectangle.badge.plus", action: $0) },
         commands.invite.map { PaletteAction(title: "Invita con QR", symbol: "qrcode", action: $0) },
         commands.refresh.map { PaletteAction(title: "Aggiorna", symbol: "arrow.clockwise", action: $0) },
         commands.crypto.map { PaletteAction(title: "Crittografia", symbol: "lock.shield", action: $0) }]
            .compactMap { $0 }
    }

    private var inviteButton: some View {
        Button {
            openInvite()
        } label: {
            if creatingInvite {
                ProgressView().accessibilityLabel("Creazione dell’invito")
            } else {
                Label("Invita con QR", systemImage: "qrcode")
            }
        }
        .disabled(model.setupBusy || creatingInvite || model.showingInvite || model.room?.isFull == true)
    }

    private func sessionMenu(_ room: RoomSnapshot) -> some View {
        // The colour goes on the symbol only: a tint on the menu would also recolour its items,
        // and destructive ones must stay red (HIG Menus).
        // HIG (Menus): related items in sections, the most used first, the destructive one last.
        Menu {
            Section {
                Button("Crittografia", systemImage: "lock.shield") { showingCrypto = true }
                    .disabled(room.currentMember?.approved != true)
                Toggle("Dettagli tecnici", systemImage: "cpu", isOn: $showsDetails)
            }
            if model.activeSession?.demoURL != nil || portraitCreditsURL(room) != nil {
                Section {
                    if let demoURL = model.activeSession?.demoURL {
                        ShareLink(item: demoURL) {
                            Label("Condividi demo web", systemImage: "square.and.arrow.up")
                        }
                    }
                    if let url = portraitCreditsURL(room) {
                        Link(destination: url) {
                            Label("Fonti e licenze dei ritratti", systemImage: "photo.on.rectangle")
                        }
                    }
                }
            }
            // Beside the sidebar these are already there: its Settings button and its session list.
            if !sessionsInSidebar {
                Section {
                    Button("Impostazioni", systemImage: "gearshape") { model.presentSettings() }
                    Button("Cambia sessione", systemImage: "arrow.left.arrow.right") {
                        Task { await model.chooseAnotherSession() }
                    }
                    .disabled(waitsForPreparation)
                }
            }
            Button(model.isHost ? "Chiudi sessione" : "Esci dalla sessione",
                   systemImage: model.isHost ? "xmark.circle" : "rectangle.portrait.and.arrow.right",
                   role: .destructive) {
                confirmingClose = true
            }
            .disabled(waitsForPreparation)
        } label: {
            Label {
                Text("Sessione")
            } icon: {
                Image(systemName: "ellipsis").foregroundStyle(.primary)
            }
        }
    }

    /// Switching or closing waits for the preparation, which writes into this session's keys.
    private var waitsForPreparation: Bool { model.setupBusy || model.preparingDevice }

    // MARK: Sections

    private func pendingRequests(_ members: [RoomMember]) -> some View {
        Section {
            ForEach(members) { member in
                // HIG (Typography): one line while everything fits unwrapped, otherwise the buttons
                // go under the device, side by side or, at the largest sizes, stacked.
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 12) {
                        requestInfo(member)
                        Spacer(minLength: 8)
                        requestButtons(member)
                    }
                    VStack(alignment: .leading, spacing: 10) {
                        requestInfo(member)
                        ViewThatFits(in: .horizontal) {
                            HStack(spacing: 8) { requestButtons(member) }
                            VStack(alignment: .leading, spacing: 8) { requestButtons(member) }
                        }
                    }
                }
                .swipeActions(edge: .trailing) {
                    Button("Rifiuta", systemImage: "xmark") { rejectingMember = member }
                        .tint(.red)
                }
            }
        } header: {
            Text("Richieste di accesso")
        } footer: {
            Text("Approva solo i dispositivi che riconosci, confrontando il codice. Rifiuta le richieste che non aspettavi.")
        }
        .disabled(model.setupBusy)
    }

    private func requestInfo(_ member: RoomMember) -> some View {
        HStack(spacing: 12) {
            Image(systemName: "iphone.badge.exclamationmark")
                .font(.title3).foregroundStyle(VarcoTheme.accent)
                .frame(width: iconWidth)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(member.deviceName)
                Text("Codice \(String(member.memberId.suffix(6)).uppercased())")
                    .font(.footnote.monospaced()).foregroundStyle(.secondary)
                    .speechSpellsOutCharacters()
            }
        }
        .accessibilityElement(children: .combine)
    }

    /// HIG (Accessibility › Mobility): visible buttons outside the combined element, named after
    /// the device so Voice Control and VoiceOver tell requests apart.
    @ViewBuilder private func requestButtons(_ member: RoomMember) -> some View {
        Group {
            // The list tint is the app's accent, so the destructive red is set explicitly.
            Button("Rifiuta", role: .destructive) { rejectingMember = member }
                .tint(.red)
                .accessibilityLabel("Rifiuta \(member.deviceName)")
                // On the button, so the popover points at it, also when the swipe asked.
                .itemConfirmation("Rifiutare la richiesta di «\(member.deviceName)»?", for: member,
                                  selection: $rejectingMember) {
                    Button("Rifiuta", role: .destructive) {
                        rejectingMember = nil
                        hide(member) {
                            if await model.rejectMember(member) {
                                AccessibilityNotification.Announcement("Richiesta di \(member.deviceName) rifiutata").post()
                            }
                        }
                    }
                } message: {
                    Text("Il dispositivo non entra nella sessione. Per riprovare servirà un nuovo invito.")
                }
            // HIG (Progress indicators): the wait shows in the button that started it.
            Button { approve(member) } label: {
                Text("Approva")
                    .opacity(approving.contains(member.id) ? 0 : 1)
                    .overlay { if approving.contains(member.id) { ProgressView() } }
            }
            .accessibilityLabel("Approva \(member.deviceName)")
        }
        .buttonStyle(.bordered)
        .fixedSize()
        .disabled(approving.contains(member.id))
    }

    private func devices(_ room: RoomSnapshot) -> some View {
        let approved = room.members.filter { $0.approved && !hiddenMembers.contains($0.id) }
        return Section {
            ForEach(approved) { member in
                let isCurrent = member.memberId == model.activeSession?.memberId
                let canRemove = model.isHost && member.role != "host"
                let stacked = dynamicTypeSize.isAccessibilitySize
                HStack(spacing: 12) {
                    // HIG (Typography): at accessibility sizes the row stacks instead of truncating.
                    let layout = stacked
                        ? AnyLayout(VStackLayout(alignment: .leading, spacing: 6)) : AnyLayout(HStackLayout(spacing: 12))
                    layout {
                        if !stacked {
                            Image(systemName: SessionDefaults.symbol(forDevice: member.deviceName))
                                .font(.title3).foregroundStyle(.secondary)
                                .frame(width: iconWidth)
                                .accessibilityHidden(true)
                        }
                        VStack(alignment: .leading, spacing: 2) {
                            Text(member.deviceName)
                            Text(isCurrent ? "Questo dispositivo" : (member.role == "host" ? "Host" : "Partecipante"))
                                .font(.footnote).foregroundStyle(.secondary)
                        }
                        if !stacked { Spacer(minLength: 8) }
                        Label {
                            Text(member.ready ? "Pronto" : "In preparazione")
                        } icon: {
                            Image(systemName: member.ready ? "checkmark.circle.fill" : "clock")
                                .contentTransition(.symbolEffect(.replace))
                        }
                        .labelStyle(StatusLabelStyle(iconOnly: !stacked))
                        .font(stacked ? .footnote : .body)
                        .foregroundStyle(member.ready ? AnyShapeStyle(VarcoTheme.accent) : AnyShapeStyle(.secondary))
                        .animation(reduceMotion ? nil : .default, value: member.ready)
                    }
                    .accessibilityElement(children: .combine)
                    // HIG (Accessibility › Mobility): a visible control besides the swipe, outside the
                    // combined element so Voice Control can target it. One action, so a button, not a menu.
                    if canRemove {
                        Button("Rimuovi \(member.deviceName)", systemImage: "trash", role: .destructive) {
                            removingMember = member
                        }
                        .labelStyle(.iconOnly)
                        .buttonStyle(.borderless)
                        .frame(minWidth: 44, minHeight: 44)
                        .contentShape(Rectangle())
                        // On the button, so the popover points at it, also from the swipe or menu.
                        .itemConfirmation("Rimuovere «\(member.deviceName)» dalla sessione?", for: member,
                                          selection: $removingMember) {
                            Button("Rimuovi", role: .destructive) {
                                removingMember = nil
                                hide(member) {
                                    if await model.revokeMember(member) {
                                        AccessibilityNotification.Announcement("\(member.deviceName) rimosso dalla sessione").post()
                                    }
                                }
                            }
                        } message: {
                            Text("Il dispositivo non potrà più usare la sessione. Per rientrare servirà un nuovo invito.")
                        }
                    }
                }
                .swipeActions(edge: .trailing) {
                    if canRemove {
                        Button("Rimuovi", systemImage: "trash") { removingMember = member }
                            .tint(.red)
                    }
                }
                .contextMenu {
                    if canRemove {
                        Button("Rimuovi dalla sessione", systemImage: "trash", role: .destructive) {
                            removingMember = member
                        }
                    }
                }
            }
        } header: {
            Text("Dispositivi")
        } footer: {
            if model.isHost && room.isFull {
                Text("Sessione completa: \(room.memberLimit) dispositivi. Rimuovi un dispositivo per invitarne un altro.")
            }
        }
        .disabled(model.setupBusy)
    }

    private func gallery(_ room: RoomSnapshot) -> some View {
        let identities = filteredGallery(room)
        return Section {
            if !usesGalleryPage && (!room.gallery.isEmpty || !gallerySearch.isEmpty) {
                galleryFilter
            }
            if identities.isEmpty && gallerySearch.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Nessun volto registrato").font(.headline)
                    if !model.isHost {
                        Text("I volti registrati dall’host compariranno qui.")
                            .font(.subheadline).foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 6)
            } else if usesGalleryPage {
                // HIG (Collections), like People in Photos: on a wide screen the portraits get a
                // grid page of their own. Inside a List row a grid would share one context menu,
                // the first portrait's, so a long press anywhere would act on that face.
                NavigationLink {
                    galleryPage
                } label: {
                    galleryPreview(room)
                }
                .accessibilityIdentifier("gallery.all")
            } else if identities.isEmpty {
                Text("Nessun volto corrisponde alla ricerca.")
                    .foregroundStyle(.secondary)
            } else {
                ForEach(identities) { identity in
                    HStack(spacing: 12) {
                        HStack(spacing: 14) {
                            // A new version may carry a new thumbnail for the same identity.
                            IdentityPortraitView(identity: identity, presetID: room.presetId, size: 44, roomID: room.roomId)
                                .id(room.galleryVersion)
                            Text(identity.name)
                            Spacer(minLength: 0)
                        }
                        .accessibilityElement(children: .combine)
                        .accessibilityIdentifier("gallery.identity.\(identity.identityId)")
                        // HIG (Accessibility › Mobility): the swipe also has an onscreen control. A
                        // preset portrait has only removal, so a button, as for devices.
                        if model.isHost && canReenroll(identity, room: room) {
                            Menu {
                                identityActions(identity, room: room)
                            } label: {
                                Label("Azioni per \(identity.name)", systemImage: "ellipsis.circle")
                                    .labelStyle(.iconOnly)
                                    .foregroundStyle(.secondary)
                                    .frame(minWidth: 44, minHeight: 44)
                                    .contentShape(Rectangle())
                            }
                            .buttonStyle(.borderless)
                        } else if model.isHost {
                            Button("Rimuovi \(identity.name)", systemImage: "trash", role: .destructive) {
                                removingIdentity = identity
                            }
                            .labelStyle(.iconOnly)
                            .buttonStyle(.borderless)
                            .frame(minWidth: 44, minHeight: 44)
                            .contentShape(Rectangle())
                        }
                    }
                    .modifier(identityRemoval(identity))
                    .swipeActions(edge: .trailing) {
                        if model.isHost {
                            Button("Rimuovi", systemImage: "trash") { removingIdentity = identity }
                                .tint(.red)
                        }
                    }
                    .id(identity.id)
                    .modifier(PortraitPreviewMenu(isEnabled: model.isHost) {
                        identityActions(identity, room: room, inContextMenu: true)
                    } preview: {
                        // HIG (Context menus): a preview of the item the menu acts on.
                        VStack(spacing: 12) {
                            IdentityPortraitView(identity: identity, presetID: room.presetId, size: 220, roomID: room.roomId)
                            Text(identity.name).font(.headline)
                        }
                        .padding(20)
                    })
                }
            }
        } header: {
            Text("Galleria")
        } footer: {
            VStack(alignment: .leading, spacing: 6) {
                if model.isHost && room.isGalleryFull {
                    Text("Galleria completa: \(room.galleryLimit) volti.")
                }
                if let url = portraitCreditsURL(room) {
                    Link("Fonti e licenze dei ritratti", destination: url)
                }
            }
        }
        .disabled(model.setupBusy)
    }

    /// This filter belongs to the gallery, directly above the names it filters.
    private var galleryFilter: some View {
        HStack(spacing: 10) {
            Image(systemName: "magnifyingglass")
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            TextField("Cerca un volto", text: $gallerySearch)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .submitLabel(.search)
                .focused($gallerySearchFocused)
                .onSubmit { gallerySearchFocused = false }
                .accessibilityLabel("Cerca un volto")
                .accessibilityIdentifier("gallery.search")
        }
        .frame(minHeight: 44)
    }

    /// iPad: the gallery on its own page; on a narrow screen or with the largest text the
    /// faces stay rows in the session.
    private var usesGalleryPage: Bool {
        horizontalSizeClass == .regular && !dynamicTypeSize.isAccessibilitySize
    }

    /// The row that opens the gallery page: its first portraits and how many there are.
    private func galleryPreview(_ room: RoomSnapshot) -> some View {
        let shown = room.gallery.filter { !hiddenIdentities.contains($0.id) }
        return VStack(alignment: .leading, spacing: 10) {
            LabeledContent("Tutti i volti") {
                Text(shown.count, format: .number)
            }
            HStack(spacing: 8) {
                ForEach(shown.prefix(6)) { identity in
                    IdentityPortraitView(identity: identity, presetID: room.presetId, size: 52, roomID: room.roomId)
                        .id(room.galleryVersion)
                }
            }
            .accessibilityHidden(true)
        }
        .padding(.vertical, 4)
    }

    /// HIG (Collections): the portraits as a grid, each with its context menu; Select, as in
    /// Photos, removes several at once and is the visible way to the actions of the menu.
    @ViewBuilder private var galleryPage: some View {
        if let room = model.room {
            let identities = filteredGallery(room)
            Group {
                if identities.isEmpty {
                    if gallerySearch.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        ContentUnavailableView("Nessun volto registrato", systemImage: "person.crop.rectangle.stack")
                    } else {
                        ContentUnavailableView.search(text: gallerySearch)
                    }
                } else {
                    ScrollViewReader { proxy in
                        ScrollView {
                            LazyVGrid(columns: [GridItem(.adaptive(minimum: portraitSide + 40, maximum: portraitSide + 90), spacing: 12)],
                                      spacing: 16) {
                                ForEach(identities) { identity in galleryCell(identity, room: room) }
                            }
                            .padding(.horizontal)
                            .padding(.vertical, 8)
                            galleryFooter(room)
                        }
                        .onChange(of: revealedFace, initial: true) { _, id in
                            guard let id else { return }
                            revealedFace = nil
                            withAnimation(reduceMotion ? nil : .default) { proxy.scrollTo(id, anchor: .center) }
                        }
                    }
                }
            }
            .searchable(text: $gallerySearch, prompt: "Cerca un volto")
            .navigationTitle(selectingFaces ? selectionTitle : "Galleria")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if model.isHost {
                    ToolbarItem(placement: .topBarTrailing) {
                        if selectingFaces {
                            // Esc belongs to the invite's Close while it is open beside the gallery.
                            Button("Annulla") { endSelection() }
                                .keyboardShortcut(model.showingInvite ? nil : .cancelAction)
                        } else {
                            Button("Seleziona") {
                                withAnimation(reduceMotion ? nil : .snappy) { selectingFaces = true }
                            }
                            .disabled(identities.isEmpty || model.setupBusy)
                        }
                    }
                    if !selectingFaces {
                        ToolbarItem(placement: .topBarTrailing) { enrollmentButton.varcoToolbarSymbol() }
                    } else {
                        // As in Photos on iPad: the actions on the selection beside Cancel. Re-registering
                        // is here too, for one face, so the grid's context menu is not its only way
                        // (HIG, Context menus).
                        if let face = singleSelectedFace(room), canReenroll(face, room: room) {
                            ToolbarItem(placement: .topBarTrailing) {
                                Button("Registra di nuovo", systemImage: "camera") {
                                    endSelection()
                                    model.startEnrollment(name: face.name, identityId: face.identityId)
                                }
                                .disabled(!(model.keysReady && model.modelsReady && model.keyOnServer
                                            && !model.preparingDevice))
                            }
                        }
                        ToolbarItem(placement: .topBarTrailing) {
                            Button("Rimuovi", systemImage: "trash", role: .destructive) {
                                confirmingSelectionRemoval = true
                            }
                            .disabled(selectedFaces.isEmpty)
                            // HIG (Action sheets): a popover from the button that asked for it.
                            .confirmationDialog(selectedFaces.count == 1 ? "Rimuovere il volto dalla galleria?"
                                                    : "Rimuovere \(selectedFaces.count) volti dalla galleria?",
                                                isPresented: $confirmingSelectionRemoval, titleVisibility: .visible) {
                                Button("Rimuovi", role: .destructive) { removeSelectedFaces() }
                            } message: {
                                Text("I loro dati vengono eliminati dal server per tutti i dispositivi della sessione.")
                            }
                        }
                    }
                }
            }
            .overlay(alignment: .top) { confirmationToast }
            .onChange(of: room.gallery.map(\.id)) { _, ids in selectedFaces.formIntersection(ids) }
            .onDisappear {
                selectingFaces = false
                selectedFaces = []
            }
        }
    }

    private var selectionTitle: String {
        switch selectedFaces.count {
        case 0: "Seleziona volti"
        case 1: "1 volto selezionato"
        default: "\(selectedFaces.count) volti selezionati"
        }
    }

    @ViewBuilder private func galleryFooter(_ room: RoomSnapshot) -> some View {
        VStack(spacing: 6) {
            if model.isHost && room.isGalleryFull {
                Text("Galleria completa: \(room.galleryLimit) volti.")
            }
            if let url = portraitCreditsURL(room) {
                Link("Fonti e licenze dei ritratti", destination: url)
            }
        }
        .font(.footnote)
        .foregroundStyle(.secondary)
        .padding(.vertical, 16)
    }

    private func galleryCell(_ identity: RoomIdentity, room: RoomSnapshot) -> some View {
        let selected = selectedFaces.contains(identity.id)
        // HIG (Collections): the portrait uncovered, its name below; the actions are in its
        // context menu and, for VoiceOver, among its actions.
        return VStack(spacing: 6) {
            // A new version may carry a new thumbnail for the same identity.
            IdentityPortraitView(identity: identity, presetID: room.presetId, size: portraitSide, roomID: room.roomId)
                .id(room.galleryVersion)
                .overlay(alignment: .bottomTrailing) {
                    // As in Photos: in Select each item carries its selection state.
                    if selectingFaces {
                        Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                            .font(.title2)
                            .symbolRenderingMode(.palette)
                            .foregroundStyle(.white, selected ? Color.accentColor : .black.opacity(0.25))
                            .shadow(color: .black.opacity(0.3), radius: 2)
                            .padding(6)
                            .transition(.opacity)
                    }
                }
            Text(identity.name)
                .font(.subheadline)
                .multilineTextAlignment(.center)
                .lineLimit(2, reservesSpace: true)
        }
        .frame(width: portraitSide + 24)
        .frame(maxWidth: .infinity)
        .padding(.vertical, 10)
        .padding(.horizontal, 6)
        .contentShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
        .onTapGesture {
            guard selectingFaces else { return }
            toggleSelection(identity)
        }
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("gallery.identity.\(identity.identityId)")
        .accessibilityAddTraits(selectingFaces ? (selected ? [.isButton, .isSelected] : .isButton) : [])
        .accessibilityAction(.default) { if selectingFaces { toggleSelection(identity) } }
        .accessibilityActions {
            if model.isHost && !selectingFaces { identityActions(identity, room: room, inContextMenu: true) }
        }
        // HIG (Pointing devices): the pointer highlights the item its context menu acts on.
        .contentShape(.hoverEffect, RoundedRectangle(cornerRadius: 18, style: .continuous))
        .hoverEffect(.highlight)
        .contentShape(.contextMenuPreview, RoundedRectangle(cornerRadius: 18, style: .continuous))
        .modifier(identityRemoval(identity))
        .id(identity.id)
        .modifier(PortraitPreviewMenu(isEnabled: model.isHost && !selectingFaces) {
            identityActions(identity, room: room, inContextMenu: true)
        } preview: {
            VStack(spacing: 12) {
                IdentityPortraitView(identity: identity, presetID: room.presetId, size: 220, roomID: room.roomId)
                Text(identity.name).font(.headline)
            }
            .padding(20)
        })
    }

    private func singleSelectedFace(_ room: RoomSnapshot) -> RoomIdentity? {
        guard selectedFaces.count == 1 else { return nil }
        return room.gallery.first { selectedFaces.contains($0.id) }
    }

    private func toggleSelection(_ identity: RoomIdentity) {
        if selectedFaces.contains(identity.id) {
            selectedFaces.remove(identity.id)
        } else {
            selectedFaces.insert(identity.id)
        }
    }

    private func endSelection() {
        withAnimation(reduceMotion ? nil : .snappy) {
            selectingFaces = false
            selectedFaces = []
        }
    }

    /// Removes the selected faces one at a time; at the first refusal the rest come back.
    private func removeSelectedFaces() {
        guard let room = model.room else { return }
        let faces = room.gallery.filter { selectedFaces.contains($0.id) }
        endSelection()
        withAnimation(reduceMotion ? nil : .default) { hiddenIdentities.formUnion(faces.map(\.id)) }
        Task {
            var removed = 0
            for face in faces {
                guard await model.removeIdentity(face) else { break }
                removed += 1
            }
            withAnimation(reduceMotion ? nil : .default) { hiddenIdentities.subtract(faces.map(\.id)) }
            if removed > 0 {
                AccessibilityNotification.Announcement(removed == 1 ? "1 volto rimosso dalla galleria"
                                                       : "\(removed) volti rimossi dalla galleria").post()
            }
        }
    }

    /// Asks before removing a face, from the list row or the grid cell it acts on.
    private func identityRemoval(_ identity: RoomIdentity) -> ItemConfirmation<RoomIdentity> {
        ItemConfirmation(title: "Rimuovere il volto dalla galleria?", item: identity, selection: $removingIdentity,
                         message: "I dati del volto di «\(identity.name)» vengono eliminati dal server per tutti i dispositivi della sessione.") {
            removingIdentity = nil
            withAnimation(reduceMotion ? nil : .default) { _ = hiddenIdentities.insert(identity.id) }
            Task {
                if await model.removeIdentity(identity) {
                    AccessibilityNotification.Announcement("\(identity.name) rimosso dalla galleria").post()
                }
                withAnimation(reduceMotion ? nil : .default) { _ = hiddenIdentities.remove(identity.id) }
            }
        }
    }

    /// Re-registering keeps the identity and its name, replacing the template on the server.
    /// It is offered for faces enrolled from this phone, not for portraits of a preset.
    @ViewBuilder private func identityActions(_ identity: RoomIdentity, room: RoomSnapshot,
                                              inContextMenu: Bool = false) -> some View {
        if canReenroll(identity, room: room) {
            let available = model.keysReady && model.modelsReady && model.keyOnServer && !model.preparingDevice
            // HIG (Context menus): an unavailable item is hidden there; the visible pull-down dims it.
            if available || !inContextMenu {
                Button("Registra di nuovo", systemImage: "camera") {
                    model.startEnrollment(name: identity.name, identityId: identity.identityId)
                }
                .disabled(!available)
            }
        }
        Button("Rimuovi dalla galleria", systemImage: "trash", role: .destructive) {
            removingIdentity = identity
        }
    }

    private func canReenroll(_ identity: RoomIdentity, room: RoomSnapshot) -> Bool {
        LocalPortraitStore.hasImage(identityID: identity.identityId, roomID: room.roomId)
    }

    // MARK: Opening states

    /// HIG (Loading): the shape of the session instead of a lone spinner, under the name already
    /// known on this phone.
    private var openingSession: some View {
        SessionLoadingView(title: model.activeSession?.name ?? "") { model.cancelOpening() }
    }

    private var unavailableSession: some View {
        ContentUnavailableView {
            Label("Sessione non disponibile", systemImage: "door.left.hand.closed")
        } description: {
            Text("\(model.sessionUnavailableReason) Per continuare crea una sessione o chiedi un nuovo invito all’host.")
        } actions: {
            Button("Torna alle sessioni") {
                Task { await model.chooseAnotherSession() }
            }
            .varcoProminentInContent()
            .controlSize(.large)
            .disabled(model.preparingDevice)
        }
        .accessibilityIdentifier("session.unavailable")
    }

    private var openingFailure: some View {
        ContentUnavailableView {
            Label("Impossibile aprire la sessione", systemImage: "wifi.exclamationmark")
        } description: {
            Text(model.setupMessage ?? "Controlla la connessione e riprova.").textSelection(.enabled)
        } actions: {
            Button {
                retryingOpen = true
                Task {
                    await model.retryOpening()
                    retryingOpen = false
                }
            } label: {
                Text("Riprova")
                    .opacity(retryingOpen ? 0 : 1)
                    .overlay { if retryingOpen { ProgressView() } }
            }
            .varcoProminentInContent()
            .controlSize(.large)
            .disabled(retryingOpen)
            Button("Torna alle sessioni") { Task { await model.chooseAnotherSession() } }
        }
        .accessibilityIdentifier("session.opening-error")
    }

    // MARK: Helpers

    /// A completed step shown briefly and announced, as a transient confirmation rather than a
    /// list row: an enrolled face, an approval, a device that finished preparing.
    /// A short confirmation of something already visible in the list (HIG Feedback). It stays a
    /// few seconds and goes earlier on a tap (HIG Accessibility: limit time-boxed elements).
    private func confirm(_ text: String) {
        withAnimation(reduceMotion ? nil : .snappy) { confirmation = text }
        Task {
            // After a closing camera screen, whose focus change would cut the announcement off.
            try? await Task.sleep(for: .milliseconds(600))
            AccessibilityNotification.Announcement(text).post()
            try? await Task.sleep(for: .seconds(4))
            guard confirmation == text else { return }
            withAnimation(reduceMotion ? nil : .snappy) { confirmation = nil }
        }
    }

    private func approve(_ member: RoomMember) {
        guard !approving.contains(member.id) else { return }
        approving.insert(member.id)
        Task {
            if await model.approveMember(member) {
                AccessibilityNotification.Announcement("\(member.deviceName) approvato").post()
            }
            approving.remove(member.id)
        }
    }

    /// Removes a row at once and brings it back if the server refused.
    private func hide(_ member: RoomMember, _ action: @escaping () async -> Void) {
        withAnimation(reduceMotion ? nil : .default) { _ = hiddenMembers.insert(member.id) }
        Task {
            await action()
            withAnimation(reduceMotion ? nil : .default) { _ = hiddenMembers.remove(member.id) }
        }
    }

    private func filteredGallery(_ room: RoomSnapshot) -> [RoomIdentity] {
        let query = gallerySearch.trimmingCharacters(in: .whitespacesAndNewlines)
        let shown = room.gallery.filter { !hiddenIdentities.contains($0.id) }
        if query.isEmpty { return shown }
        return shown.filter { $0.name.localizedStandardContains(query) }
    }

    private func portraitCreditsURL(_ room: RoomSnapshot) -> URL? {
        let publicPresets = ["public-12", "public-32", "public-64", "public-120", "public-128"]
        guard let presetId = room.presetId, publicPresets.contains(presetId),
              let address = model.activeSession?.address,
              var components = URLComponents(string: address), components.scheme == "https",
              components.host != nil, components.user == nil, components.password == nil else { return nil }
        components.path = "/public-gallery-credits.html"
        components.query = nil
        components.fragment = nil
        return components.url
    }

    /// What the session holds; progress and problems are shown in the list itself.
    private func summary(_ room: RoomSnapshot) -> String {
        if room.currentMember?.approved != true { return "In attesa di approvazione" }
        let faces = switch room.gallery.count {
        case 0: "Nessun volto"
        case 1: "1 volto"
        default: "\(room.gallery.count) volti"
        }
        let deviceCount = room.members.filter(\.approved).count
        return "\(faces) · \(deviceCount == 1 ? "1 dispositivo" : "\(deviceCount) dispositivi")"
    }
}

/// A context menu with a preview, only where there are actions to offer.
private struct PortraitPreviewMenu<Actions: View, Preview: View>: ViewModifier {
    let isEnabled: Bool
    @ViewBuilder let actions: () -> Actions
    @ViewBuilder let preview: () -> Preview

    func body(content: Content) -> some View {
        if isEnabled {
            content.contextMenu(menuItems: actions, preview: preview)
        } else {
            content
        }
    }
}

/// Icon only beside the name; icon and title when the row is stacked.
private struct StatusLabelStyle: LabelStyle {
    let iconOnly: Bool

    func makeBody(configuration: Configuration) -> some View {
        if iconOnly {
            IconOnlyLabelStyle().makeBody(configuration: configuration)
        } else {
            TitleAndIconLabelStyle().makeBody(configuration: configuration)
        }
    }
}

/// The invite beside the session: a trailing column on iPad, a half sheet on iPhone. It is
/// attached outside the navigation stack: inside a split view's detail stack an inspector hides
/// that column's navigation bar.
struct InviteInspector: ViewModifier {
    @ObservedObject var model: AccessModel
    static let width: CGFloat = 380
    /// Narrowest window where the system puts the inspector beside the content, not over it:
    /// observed beside at 834 pt (iPad 11" portrait) and over it at 744 pt (iPad mini).
    static let besideMinimumWindow: CGFloat = 790

    /// Open only with an invite to show: iPadOS restores a window's columns on relaunch and would
    /// otherwise bring back an empty inspector from a previous run.
    private var presented: Binding<Bool> {
        Binding(get: { model.showingInvite && model.sessionInviteURL != nil },
                set: { model.showingInvite = $0 && model.sessionInviteURL != nil })
    }

    func body(content: Content) -> some View {
        content.inspector(isPresented: presented) {
            Group {
                if let url = model.sessionInviteURL, let expiry = model.sessionInviteExpiry {
                    InvitationSheet(url: url, expiry: expiry, onRenew: { try await model.createInvite() },
                                    onClose: { model.showingInvite = false })
                } else {
                    ProgressView()
                }
            }
            // HIG (Sheets, Inspectors): nonmodal either way, so the host can approve the request
            // that arrives while the QR is shown. On iPad a trailing column; on iPhone a half sheet.
            .inspectorColumnWidth(min: 320, ideal: Self.width, max: 460)
            .presentationDetents([.custom(InviteDetent.self), .large])
            // HIG (Sheets): a resizable sheet shows its grabber (also for VoiceOver).
            .presentationDragIndicator(.visible)
            .presentationBackgroundInteraction(.enabled(upThrough: .custom(InviteDetent.self)))
        }
    }
}

/// Half the screen, but tall enough for a scannable QR, its caption and the share bar: on a short
/// screen such as the closed iPhone Duo, half would hide the title under the bar.
private struct InviteDetent: CustomPresentationDetent {
    static func height(in context: Context) -> CGFloat? {
        min(context.maxDetentValue, max(context.maxDetentValue * 0.5, 430))
    }
}

// MARK: - Sheets

struct EnrollmentNameSheet: View {
    @Binding var name: String
    /// Names already in the gallery; the server rejects an exact duplicate after trimming.
    var existingNames: Set<String> = []
    let onRegister: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @FocusState private var focused: Bool

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Nome", text: $name)
                        .textContentType(.name).textInputAutocapitalization(.words)
                        .autocorrectionDisabled()
                        .focused($focused)
                        .submitLabel(.continue)
                        .onSubmit(confirm)
                } header: {
                    Text("Nome del volto")
                } footer: {
                    if let problem = nameProblem {
                        Label(problem, systemImage: "exclamationmark.circle")
                            .foregroundStyle(.red)
                    } else {
                        // HIG (Privacy): say what leaves the phone and what stays on it.
                        Label("Il server conserva in chiaro una rappresentazione numerica del volto (template) nella galleria della sessione. Le foto non vengono inviate; una miniatura resta solo su questo dispositivo.",
                              systemImage: "info.circle")
                    }
                }
            }
            .navigationTitle("Nuovo volto")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Annulla", systemImage: "xmark", role: .cancel) { focused = false; dismiss() }
                        .keyboardShortcut(.cancelAction)
                        .varcoToolbarSymbol()
                }
                // HIG (Sheets, Writing): the camera step follows, so not the checkmark of a finished
                // task: the camera symbol, and a label that says what follows for VoiceOver.
                ToolbarItem(placement: .confirmationAction) {
                    Button(action: confirm) { VarcoConfirmLabel(title: "Continua con la fotocamera", systemImage: "camera") }
                        .varcoProminent()
                        .disabled(trimmedName.isEmpty || nameProblem != nil)
                        .accessibilityIdentifier("enrollment.confirm")
                }
            }
            .onAppear { focused = true }
        }
    }

    private var trimmedName: String { name.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var nameProblem: String? {
        if existingNames.contains(trimmedName) { return "«\(trimmedName)» è già nella galleria. Scegli un altro nome." }
        return SessionRules.labelProblem(name)
    }

    private func confirm() {
        guard !trimmedName.isEmpty, nameProblem == nil else { return }
        focused = false
        let selectedName = trimmedName
        dismiss()
        onRegister(selectedName)
    }
}

/// The device preparation step as determinate progress («Passo 2 di 4»). The bar shows the
/// completed steps, so it never runs ahead of the work (HIG Progress indicators: be accurate).
/// Observes only the key upload, so its frequent updates stay inside `content`.
struct UploadObserver<Content: View>: View {
    @ObservedObject var monitor: KeyUploadMonitor
    @ViewBuilder let content: (KeyUploadProgress?) -> Content

    var body: some View { content(monitor.progress) }
}

struct SetupStepProgress: View {
    let stage: AccessModel.SetupStage
    /// While the evaluation key uploads, the last step fills with the bytes actually sent.
    var upload: KeyUploadProgress? = nil
    var stageStartedAt: Date? = nil
    /// The stages of a session preparation.
    private static let stages: [AccessModel.SetupStage] = [.integrity, .keys, .models, .registration]
    static var total: Int { stages.count }
    static func step(of stage: AccessModel.SetupStage) -> Int? { stages.firstIndex(of: stage).map { $0 + 1 } }

    /// «Passo 2 di 4 · in corso da 1:12» on a long step; «Passo 4 di 4 · 120 MB di 322 MB · circa 2 min»
    /// while the key uploads, then the server check once every byte is sent.
    /// HIG (Progress indicators): say how long a long task has taken or has left.
    static func caption(step: Int, upload: KeyUploadProgress?, stageStartedAt: Date? = nil, now: Date = .now) -> String {
        let base = "Passo \(step) di \(total)"
        guard let upload else {
            guard let start = stageStartedAt, now.timeIntervalSince(start) >= 5 else { return base }
            let elapsed = Duration.seconds(Int(now.timeIntervalSince(start)))
            return base + " · in corso da \(elapsed.formatted(.time(pattern: .minuteSecond)))"
        }
        if upload.sent >= upload.total { return base + " · il server controlla la chiave" }
        let format = ByteCountFormatStyle(style: .file)
        let sizes = base + " · \(upload.sent.formatted(format)) di \(upload.total.formatted(format))"
        guard let remaining = upload.remaining(at: now) else { return sizes }
        return sizes + (remaining < 60 ? " · meno di 1 min" : " · circa \(Int((remaining / 60).rounded(.up))) min")
    }

    var body: some View {
        if let step = Self.step(of: stage) {
            let upload = stage == .registration ? upload : nil
            TimelineView(.periodic(from: .now, by: 1)) { context in
                let caption = Self.caption(step: step, upload: upload, stageStartedAt: stageStartedAt, now: context.date)
                VStack(alignment: .leading, spacing: 6) {
                    ProgressView(value: Double(step - 1) + (upload?.fraction ?? 0), total: Double(Self.total))
                    Text(caption)
                        .font(.caption).foregroundStyle(.secondary).monospacedDigit()
                }
                .accessibilityElement(children: .ignore)
                .accessibilityLabel("Preparazione del dispositivo")
                .accessibilityValue(caption)
            }
        }
    }
}

struct SessionMessage: View {
    let message: String
    var inList = false

    var body: some View {
        Label {
            Text(message).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
        } icon: {
            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
        }
        .font(.subheadline)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(inList ? 0 : 16)
        .background {
            if !inList {
                RoundedRectangle(cornerRadius: 20, style: .continuous).fill(.fill.quinary)
            }
        }
        .accessibilityElement(children: .combine)
    }
}

struct InvitationSheet: View {
    let url: URL
    let expiry: Date
    var onRenew: (() async throws -> Void)? = nil
    /// Closes the inspector that hosts the sheet; without it the presentation is dismissed.
    var onClose: (() -> Void)? = nil
    @State private var renewing = false
    @State private var renewalError: String?
    /// Heights of the timer with the title, and of the hint under them; both wrap more in a
    /// narrow sheet. The hint is measured even when hidden, so hiding it never changes the choice.
    @State private var captionHeight: CGFloat = 60
    @State private var hintHeight: CGFloat = 44
    /// Made once per link: the timeline below redraws every second.
    @State private var qrImage: UIImage?
    @Environment(\.dismiss) private var dismiss

    private var hint: some View {
        Text("La richiesta compare nella sessione: puoi approvarla senza chiudere questo foglio.")
            .foregroundStyle(.secondary)
            .multilineTextAlignment(.center)
            .fixedSize(horizontal: false, vertical: true)
    }

    var body: some View {
        NavigationStack {
            TimelineView(.periodic(from: .now, by: 1)) { timeline in
                GeometryReader { geometry in
                    // At half height the QR takes what the caption and the share bar leave (20 pt
                    // spacing, 24 pt padding, about 76 pt of bar over the content), so everything
                    // fits without scrolling; 140 pt still scans. On a short screen, such as the
                    // closed iPhone Duo, the hint goes first: the title and the timer matter more.
                    let room = geometry.size.height - captionHeight - 120
                    let showsHint = room - hintHeight - 8 >= 140
                    let side = min(280, max(140, room - (showsHint ? hintHeight + 8 : 0)))
                    ScrollView {
                        VStack(spacing: 20) {
                            if timeline.date < expiry {
                                if let image = qrImage {
                                    Image(uiImage: image).interpolation(.none).resizable().scaledToFit()
                                        .padding(18)
                                        .background(.white, in: RoundedRectangle(cornerRadius: 28, style: .continuous))
                                        .overlay(alignment: .center) {
                                            VarcoAppIcon(size: 44)
                                                .padding(4)
                                                .background(.white, in: RoundedRectangle(cornerRadius: 13, style: .continuous))
                                        }
                                        .frame(maxWidth: side)
                                        .shadow(color: .black.opacity(0.12), radius: 24, y: 8)
                                        .accessibilityLabel("QR di invito alla sessione")
                                }
                                VStack(spacing: 20) {
                                    Label {
                                        Text("Scade tra \(Text(timerInterval: timeline.date...expiry, countsDown: true))")
                                    } icon: {
                                        Image(systemName: "timer")
                                    }
                                    .font(.subheadline.monospacedDigit())
                                    .foregroundStyle(.secondary)
                                    Text("Scansiona con Varco su un altro dispositivo.")
                                        .font(.headline)
                                        .multilineTextAlignment(.center)
                                }
                                .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { captionHeight = $0 }
                                .background(alignment: .top) {
                                    hint.hidden()
                                        .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { hintHeight = $0 }
                                }
                                if showsHint {
                                    hint.padding(.top, -12)
                                }
                            } else {
                                ContentUnavailableView {
                                    Label("Invito scaduto", systemImage: "clock")
                                } description: {
                                    Text("Gli inviti valgono pochi minuti. Creane uno nuovo per continuare.")
                                    if let renewalError {
                                        Text(renewalError).foregroundStyle(.red).textSelection(.enabled)
                                    }
                                } actions: {
                                    // HIG (Writing): a button for the fix, not a description of it.
                                    if let onRenew {
                                        Button {
                                            renewing = true
                                            renewalError = nil
                                            Task {
                                                do { try await onRenew() } catch { renewalError = error.userMessage }
                                                renewing = false
                                            }
                                        } label: {
                                            if renewing { ProgressView() } else { Text("Crea nuovo invito") }
                                        }
                                        .varcoProminentInContent()
                                        .controlSize(.large)
                                        .disabled(renewing)
                                    }
                                }
                            }
                        }
                        .frame(maxWidth: 480)
                        .padding(.horizontal, 24)
                        .padding(.vertical, 12)
                        .frame(maxWidth: .infinity)
                    }
                }
                .safeAreaBar(edge: .bottom) {
                    if timeline.date < expiry {
                        ShareLink(item: url) {
                            Label("Condividi invito", systemImage: "square.and.arrow.up")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.glass)
                        .varcoBarControl()
                        .padding(.horizontal, 24)
                        .padding(.bottom, 8)
                    }
                }
            }
            .navigationTitle("Invita")
            .navigationBarTitleDisplayMode(.inline)
            .task(id: url) { qrImage = Self.qrImage(for: url) }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Chiudi", systemImage: "xmark", role: .close) {
                        if let onClose { onClose() } else { dismiss() }
                    }
                    .keyboardShortcut(.cancelAction)
                    .varcoToolbarSymbol()
                }
            }
        }
    }

    private static func qrImage(for url: URL) -> UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(url.absoluteString.utf8)
        // High correction keeps the code readable under the centred mark.
        filter.correctionLevel = "H"
        guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 8, y: 8)),
              let image = CIContext().createCGImage(output, from: output.extent) else { return nil }
        return UIImage(cgImage: image)
    }
}

// MARK: - QR scanner

private final class QRScannerEngine: NSObject, AVCaptureMetadataOutputObjectsDelegate, @unchecked Sendable {
    let session = AVCaptureSession()
    var onCode: (@Sendable (String) -> Void)?
    private let queue = DispatchQueue(label: "dev.giorgiobrullo.varco.qr")
    private var delivered = false
    private var configured = false
    func start() async throws {
        let granted: Bool
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized: granted = true
        case .notDetermined: granted = await AVCaptureDevice.requestAccess(for: .video)
        // Restricted (Screen Time, a management profile): Settings can't change it here.
        case .restricted: throw ClientFailure.cameraRestricted
        default: granted = false
        }
        guard granted else { throw ClientFailure.cameraDenied }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            queue.async {
                do {
                    if !self.configured {
                        guard let camera = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back) else { throw ClientFailure.cameraUnavailable }
                        let input = try AVCaptureDeviceInput(device: camera)
                        let output = AVCaptureMetadataOutput()
                        self.session.beginConfiguration()
                        defer { self.session.commitConfiguration() }
                        guard self.session.canAddInput(input), self.session.canAddOutput(output) else { throw ClientFailure.cameraUnavailable }
                        self.session.addInput(input)
                        self.session.addOutput(output)
                        output.setMetadataObjectsDelegate(self, queue: self.queue)
                        output.metadataObjectTypes = [.qr]
                        self.configured = true
                    }
                    self.delivered = false
                    self.session.startRunning()
                    continuation.resume()
                } catch { continuation.resume(throwing: error) }
            }
        }
    }
    func stop() { queue.async { if self.session.isRunning { self.session.stopRunning() } } }
    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
        guard !delivered, let code = objects.compactMap({ ($0 as? AVMetadataMachineReadableCodeObject)?.stringValue }).first else { return }
        delivered = true
        session.stopRunning()
        onCode?(code)
    }
}

@MainActor private final class QRScannerModel: ObservableObject {
    let engine = QRScannerEngine()
    @Published var error: String?
    private(set) var active = false
    func start(onCode: @escaping (String) -> Void) async {
        active = true
        error = nil
        engine.onCode = { [weak self] code in
            Task { @MainActor in
                guard self?.active == true else { return }
                onCode(code)
            }
        }
        do {
            try await engine.start()
            if !active || Task.isCancelled { engine.stop() }
        } catch {
            if active && !Task.isCancelled { self.error = error.userMessage }
        }
    }
    func stop() { active = false; engine.stop() }
}

/// Live QR scanning. `onCode` returns an error message to show and resume scanning, or nil to stop.
private struct QRScannerView: View {
    let onCode: (String) -> String?
    @StateObject private var model = QRScannerModel()
    @State private var rejection: String?
    @Environment(\.openURL) private var openURL

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            if let error = model.error {
                ContentUnavailableView {
                    Label("Fotocamera non disponibile", systemImage: "camera")
                } description: {
                    Text(error).textSelection(.enabled)
                } actions: {
                    // HIG (Writing): link to the setting instead of describing where it is.
                    if error == ClientFailure.cameraDenied.errorDescription {
                        Button("Apri Impostazioni") {
                            if let url = URL(string: UIApplication.openSettingsURLString) { openURL(url) }
                        }
                        .varcoProminentInContent()
                    }
                }
                // Under the bars too, like the black behind the camera it replaces.
                .background { Color(uiColor: .systemBackground).ignoresSafeArea() }
            } else {
                QRCameraPreview(session: model.engine.session).ignoresSafeArea()
                ScannerReticle()
                    .ignoresSafeArea()
                    .accessibilityHidden(true)
                VStack {
                    Text(rejection ?? "Inquadra il QR mostrato dall’host")
                        .font(.headline)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 18)
                        .padding(.vertical, 12)
                        // HIG (Materials): status, not a control, so a standard material rather than glass.
                        .background(.ultraThinMaterial, in: .capsule)
                        .padding(.top, 16)
                        .padding(.horizontal, 24)
                    Spacer()
                }
                .environment(\.colorScheme, .dark)
            }
        }
        .toolbarColorScheme(model.error == nil ? .dark : nil, for: .navigationBar)
        .onAppear { Task { await start() } }
        .onDisappear { model.stop() }
    }

    private func start() async {
        await model.start { code in
            if let message = onCode(code) {
                rejection = message
                UINotificationFeedbackGenerator().notificationOccurred(.error)
                AccessibilityNotification.Announcement(message).post()
                Task {
                    try? await Task.sleep(for: .seconds(1.5))
                    // Not if the scanner was left meanwhile (Inserisci un invito, Annulla): the
                    // camera would come back on behind another screen.
                    guard model.active else { return }
                    await start()
                }
                Task {
                    // The usual instruction comes back once the message has been read.
                    try? await Task.sleep(for: .seconds(5))
                    if rejection == message { rejection = nil }
                }
            } else {
                rejection = nil
                UINotificationFeedbackGenerator().notificationOccurred(.success)
            }
        }
    }
}

private struct ScannerReticle: View {
    var body: some View {
        GeometryReader { geometry in
            let side = min(geometry.size.width * 0.68, 300)
            let rect = CGRect(x: (geometry.size.width - side) / 2, y: (geometry.size.height - side) / 2 - 20,
                              width: side, height: side)
            ZStack {
                Path { path in
                    path.addRect(CGRect(origin: .zero, size: geometry.size))
                    path.addRoundedRect(in: rect, cornerSize: CGSize(width: 32, height: 32), style: .continuous)
                }
                .fill(.black.opacity(0.45), style: FillStyle(eoFill: true))
                CornerBrackets(radius: 32, length: side * 0.16)
                    .stroke(.white, style: StrokeStyle(lineWidth: 5, lineCap: .round, lineJoin: .round))
                    .frame(width: rect.width, height: rect.height)
                    .position(x: rect.midX, y: rect.midY)
            }
        }
    }
}

/// Four rounded corners of a square viewfinder.
private struct CornerBrackets: Shape {
    let radius: CGFloat
    let length: CGFloat

    func path(in rect: CGRect) -> Path {
        var path = Path()
        let corners: [(CGPoint, CGFloat, CGFloat)] = [
            (CGPoint(x: rect.minX, y: rect.minY), 1, 1),
            (CGPoint(x: rect.maxX, y: rect.minY), -1, 1),
            (CGPoint(x: rect.maxX, y: rect.maxY), -1, -1),
            (CGPoint(x: rect.minX, y: rect.maxY), 1, -1),
        ]
        for (corner, dx, dy) in corners {
            path.move(to: CGPoint(x: corner.x, y: corner.y + dy * (radius + length)))
            path.addLine(to: CGPoint(x: corner.x, y: corner.y + dy * radius))
            path.addQuadCurve(to: CGPoint(x: corner.x + dx * radius, y: corner.y), control: corner)
            path.addLine(to: CGPoint(x: corner.x + dx * (radius + length), y: corner.y))
        }
        return path
    }
}

/// The back camera feed for the QR scanner; independent of the face capture preview.
private struct QRCameraPreview: UIViewRepresentable {
    let session: AVCaptureSession

    func makeUIView(context: Context) -> Surface {
        let view = Surface()
        view.previewLayer.session = session
        view.previewLayer.videoGravity = .resizeAspectFill
        return view
    }

    func updateUIView(_ uiView: Surface, context: Context) {}

    final class Surface: UIView {
        override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }
        var previewLayer: AVCaptureVideoPreviewLayer { layer as! AVCaptureVideoPreviewLayer }
        private var rotation: PreviewRotation?
        private var started: NSObjectProtocol?

        // HIG (Camera): the preview turns with the interface instead of keeping the sensor's angle.
        override func didMoveToWindow() {
            super.didMoveToWindow()
            guard window != nil, rotation == nil,
                  let camera = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back) else { return }
            rotation = PreviewRotation(device: camera, layer: previewLayer)
            // The connection exists only once the scanner has configured the session.
            started = NotificationCenter.default.addObserver(forName: AVCaptureSession.didStartRunningNotification,
                                                             object: previewLayer.session, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.rotation?.apply() }
            }
        }
    }
}

/// HIG (Sheets): «If people have unsaved changes in the sheet when they begin swiping to dismiss it,
/// use an action sheet to let them confirm». SwiftUI reports no swipe attempt, so this wraps the
/// sheet's presentation delegate, handles the attempt and forwards every other call to SwiftUI.
private struct DismissAttemptObserver: UIViewControllerRepresentable {
    let onAttempt: () -> Void

    func makeUIViewController(context: Context) -> Host { Host() }
    func updateUIViewController(_ host: Host, context: Context) {
        host.proxy.onAttempt = onAttempt
        host.install()
    }

    final class Host: UIViewController {
        let proxy = Proxy()
        override func viewDidAppear(_ animated: Bool) {
            super.viewDidAppear(animated)
            install()
        }
        func install() {
            guard let controller = presentationController, controller.delegate !== proxy else { return }
            proxy.original = controller.delegate
            controller.delegate = proxy
        }
    }

    final class Proxy: NSObject, UIAdaptivePresentationControllerDelegate {
        weak var original: UIAdaptivePresentationControllerDelegate?
        var onAttempt: () -> Void = {}

        func presentationControllerDidAttemptToDismiss(_ controller: UIPresentationController) {
            original?.presentationControllerDidAttemptToDismiss?(controller)
            onAttempt()
        }
        override func responds(to selector: Selector!) -> Bool {
            super.responds(to: selector) || (original?.responds(to: selector) ?? false)
        }
        override func forwardingTarget(for selector: Selector!) -> Any? {
            (original?.responds(to: selector) ?? false) ? original : super.forwardingTarget(for: selector)
        }
    }
}

/// A session being opened: its name and a redacted outline of the list, from launch until the
/// server answers, so there is a single loading state (HIG Launching, Loading).
struct SessionLoadingView: View {
    let title: String
    /// Leaves the opening for the list of sessions.
    var onCancel: (() -> Void)? = nil
    @ScaledMetric(relativeTo: .title3) private var iconWidth: CGFloat = 30

    var body: some View {
        List {
            Section {
                HStack(spacing: 14) {
                    ProgressView()
                    Text("Apertura della sessione…").foregroundStyle(.secondary)
                }
                // HIG (Progress indicators): opening can wait up to a request timeout; a way out. In
                // the content, since Close in the bar is for modal views (HIG, Toolbars).
                if let onCancel {
                    Button("Annulla apertura", action: onCancel)
                        .keyboardShortcut(.cancelAction)
                }
            }
            Group {
                Section("Dispositivi") {
                    ForEach(0..<2, id: \.self) { _ in
                        HStack(spacing: 12) {
                            Image(systemName: "iphone").font(.title3).frame(width: iconWidth)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("iPhone di esempio")
                                Text("Partecipante").font(.footnote)
                            }
                        }
                    }
                }
                Section("Galleria") {
                    ForEach(0..<4, id: \.self) { _ in
                        HStack(spacing: 14) {
                            RoundedRectangle(cornerRadius: 12, style: .continuous).fill(.fill.secondary)
                                .frame(width: 44, height: 44)
                            Text("Nome e cognome")
                        }
                    }
                }
            }
            .redacted(reason: .placeholder)
            .accessibilityHidden(true)
            .allowsHitTesting(false)
        }
        .listStyle(.insetGrouped)
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(.large)
        .accessibilityIdentifier("session.loading")
    }
}
