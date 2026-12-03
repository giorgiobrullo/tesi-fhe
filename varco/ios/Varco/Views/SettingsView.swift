import SwiftUI
import UniformTypeIdentifiers

struct SettingsView: View {
    @ObservedObject var model: AccessModel
    @Environment(\.dismiss) private var dismiss
    @State private var keyInfo: KeyInfo?
    @AppStorage(VarcoPreferences.technicalDetails) private var showsDetails = true

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    HStack(spacing: 16) {
                        VarcoAppIcon(size: 60)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Varco").font(.title2.bold())
                            Text("Prototipo di ricerca · \(version)")
                                .font(.subheadline).foregroundStyle(.secondary)
                        }
                    }
                    .accessibilityElement(children: .combine)
                }
                .listRowBackground(Color.clear)
                .listRowInsets(EdgeInsets(top: 4, leading: 4, bottom: 4, trailing: 4))

                if let session = model.activeSession {
                    Section("Sessione") {
                        LabeledContent("Nome", value: session.name)
                        LabeledContent("Server", value: URL(string: session.address)?.host ?? session.address)
                    }
                }

                // About the open session's device: without one there is nothing to connect or prepare.
                if model.activeSession != nil {
                    Section("Dispositivo") {
                        // The key on the server, not a ready gallery: a session without faces is connected too.
                        StatusRow(title: "Connessione", ready: model.keyOnServer,
                                  readyText: "Collegato", pendingText: "Non collegato")
                        StatusRow(title: "Preparazione", ready: model.keysReady && model.modelsReady,
                                  readyText: "Completata", pendingText: "Da completare")
                    }
                }

                if showsDetails, let keyInfo {
                    Section {
                        LabeledContent("Chiave privata") {
                            Text(keyInfo.clientKeyBytes.formatted(.byteCount(style: .file)))
                        }
                        LabeledContent("Chiave di valutazione") {
                            Text(keyInfo.evaluationKeyBytes.formatted(.byteCount(style: .file)))
                        }
                        // Shortened with an ellipsis; copying gives the whole digest, as in Crittografia.
                        // HIG (Context menus): the menu's copy is also a visible button.
                        HStack {
                            LabeledContent("Impronta") {
                                Text(String(keyInfo.evaluationKeySha256.prefix(16)) + "…")
                                    .font(.body.monospaced())
                            }
                            Button("Copia impronta", systemImage: "doc.on.doc") {
                                UIPasteboard.general.string = keyInfo.evaluationKeySha256
                            }
                            .labelStyle(.iconOnly)
                            .buttonStyle(.borderless)
                        }
                        .contextMenu {
                            Button("Copia impronta", systemImage: "doc.on.doc") {
                                UIPasteboard.general.string = keyInfo.evaluationKeySha256
                            }
                        }
                    } header: {
                        Text("Chiavi TFHE")
                    } footer: {
                        Text("La chiave privata resta su questo dispositivo e decifra gli esiti. Il server riceve solo la chiave di valutazione, riconosciuta da questa impronta SHA-256.")
                    }
                }

                SettingsStatus(model: model)

                Section {
                    Toggle("Dettagli tecnici", systemImage: "cpu", isOn: $showsDetails)
                } footer: {
                    Text("Mostra cosa succede a ogni passaggio: chiavi, dimensioni dei dati cifrati e tempi.")
                }

                Section {
                    NavigationLink {
                        AdvancedSettingsView(model: model)
                    } label: {
                        Label("Opzioni avanzate", systemImage: "slider.horizontal.3")
                    }
                    .disabled(model.setupBusy)
                    NavigationLink {
                        PushedIntroduction()
                    } label: {
                        Label("Informazioni su Varco", systemImage: "info.circle")
                    }
                    .disabled(model.setupBusy)
                }
            }
            .navigationTitle("Impostazioni")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                // HIG (Sheets, Toolbars): nothing to confirm here, so a plain Close on the leading edge.
                // It stays available while preparation runs; progress continues in the session.
                ToolbarItem(placement: .cancellationAction) {
                    Button("Chiudi", systemImage: "xmark", role: .close) { dismiss() }
                    // HIG (Keyboards): Esc cancels, as in the capture and invite screens.
                    .keyboardShortcut(.cancelAction)
                    .varcoToolbarSymbol()
                }
            }
            .task(id: model.keysReady) { keyInfo = await model.keyInfo() }
        }
    }

    private var version: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.1"
    }
}

private struct StatusRow: View {
    let title: String
    let ready: Bool
    let readyText: String
    let pendingText: String

    var body: some View {
        LabeledContent(title) {
            Label(ready ? readyText : pendingText,
                  systemImage: ready ? "checkmark.circle.fill" : "circle.dashed")
                .labelStyle(StatusLabelStyle(tint: ready ? VarcoTheme.accent : .secondary))
        }
    }
}

/// Text first, symbol trailing, as in system status rows.
private struct StatusLabelStyle: LabelStyle {
    let tint: Color

    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 6) {
            configuration.title
            configuration.icon.foregroundStyle(tint)
        }
    }
}

private struct AdvancedSettingsView: View {
    @ObservedObject var model: AccessModel
    @State private var importing = false

    var body: some View {
        Form {
            // Keys are made per session, automatically; the pre-session generate/import controls are gone.
            Section {
                // They ship with the app and load with a session (HIG Writing: say what is true).
                LabeledContent("Stato", value: model.modelsReady ? "Caricati" : "Si caricano con la sessione")
                Button("Importa modelli…", systemImage: "square.and.arrow.down") { importing = true }
            } header: {
                Text("Modelli di riconoscimento")
            } footer: {
                Text("I modelli sono inclusi nell’app. L’importazione manuale richiede manifest.json, detector.onnx e recognition.onnx.")
            }

            SettingsStatus(model: model)
        }
        .disabled(model.setupBusy)
        .navigationTitle("Opzioni avanzate")
        .navigationBarTitleDisplayMode(.inline)
        .fileImporter(isPresented: $importing, allowedContentTypes: [.data, .json], allowsMultipleSelection: true) { result in
            switch result {
            case .success(let files): Task { await model.importModels(files) }
            // HIG (Feedback): a failed pick is reported where the status is shown.
            case .failure(let error): model.reportImportFailure(error)
            }
        }
    }
}

/// Progress and problems from `setupMessage`, completed steps from `setupNotice`.
private struct SettingsStatus: View {
    @ObservedObject var model: AccessModel

    var body: some View {
        if let message = model.setupMessage {
            Section { SettingsMessage(message: message, isBusy: model.setupBusy) }
        }
        if let notice = model.setupNotice {
            Section {
                Label {
                    Text(notice).textSelection(.enabled)
                } icon: {
                    Image(systemName: "checkmark.circle.fill").foregroundStyle(VarcoTheme.accent)
                }
            }
        }
    }
}

private struct SettingsMessage: View {
    let message: String
    let isBusy: Bool

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            if isBusy { ProgressView() }
            Text(message).font(.callout).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
        }
        .padding(.vertical, 4)
    }
}

/// The introduction pushed from Settings: its last page and its back button both pop it.
private struct PushedIntroduction: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        // HIG (Toolbars): the system navigation bar with its Back button and edge swipe stays;
        // the introduction leaves out its own top bar here.
        ResearchIntroductionView(completionTitle: "Fine", isPushed: true) { dismiss() }
            .navigationTitle("Informazioni su Varco")
            .navigationBarTitleDisplayMode(.inline)
    }
}
