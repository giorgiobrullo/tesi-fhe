import SwiftUI
import UIKit

/// What the cryptography of a session looks like on this device: the keys, how the evaluation key
/// reaches the server, the gallery it computes on and the last encrypted exchange. Every value is
/// read from this phone, the server or the protocol bundled with the app; nothing is illustrative.
struct CryptoDetailsView: View {
    @ObservedObject var model: AccessModel
    @State private var keyInfo: KeyInfo?
    @State private var serverStatus: ServerKeyStatus?
    @State private var serverError: String?
    private let protocolInfo = ProtocolInfo.bundled

    var body: some View {
        List {
            keys
            delivery
            if let room = model.room { gallery(room) }
            lastExchange
            parameters
        }
        .listStyle(.insetGrouped)
        .navigationTitle("Crittografia")
        .navigationBarTitleDisplayMode(.inline)
        // Read again when the keys or the server change (HIG Progress indicators: keep data fresh),
        // so opened during the upload it shows the key once it has arrived.
        .task(id: "\(model.keysReady) \(model.serverReady) \(model.preparingDevice)") { await load() }
        .refreshable { await load() }
    }

    // MARK: Sections

    private var keys: some View {
        Section {
            CryptoRow(symbol: "lock.fill", title: "Chiave privata",
                      detail: "Cifra le richieste e decifra gli esiti, e non lascia mai questo dispositivo.",
                      value: keyInfo.map { bytes($0.clientKeyBytes) })
            CryptoRow(symbol: "key.horizontal", title: "Chiave di valutazione",
                      detail: "La riceve il server, che grazie a questa può fare i calcoli sui dati cifrati senza però riuscire a leggerli.",
                      value: keyInfo.map { bytes($0.evaluationKeyBytes) })
        } header: {
            Text("Chiavi di questo dispositivo")
        } footer: {
            Text("Il dispositivo le ha create apposta per questa sessione, e ogni altro dispositivo ha le sue.")
        }
    }

    private var delivery: some View {
        Section {
            HandOffDiagram(size: keyInfo.map { bytes($0.evaluationKeyBytes) })
            Fingerprint(title: "Impronta calcolata sul dispositivo", value: keyInfo?.evaluationKeySha256)
            Fingerprint(title: "Impronta calcolata dal server", value: serverStatus?.fingerprint,
                        placeholder: serverError
                            ?? (serverStatus == nil ? "Lettura dal server…" : "Nessuna chiave sul server"))
            // HIG (Feedback): a visible way to try again, not only the pull gesture.
            if serverError != nil && !model.sessionUnavailable {
                Button("Riprova", systemImage: "arrow.clockwise") { Task { await load() } }
            }
            if let verdict = fingerprintVerdict {
                Label {
                    Text(verdict.text)
                } icon: {
                    Image(systemName: verdict.matches ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                        .foregroundStyle(verdict.matches ? AnyShapeStyle(VarcoTheme.accent) : AnyShapeStyle(.orange))
                }
                .font(.subheadline.weight(.semibold))
            }
        } header: {
            Text("Consegna della chiave")
        } footer: {
            Text("Più che uno scambio è una consegna, perché la chiave viaggia in un solo verso e una volta sola per sessione. Il server calcola l’impronta SHA-256 di quello che ha ricevuto, e prima di mandare qualsiasi richiesta il dispositivo controlla che sia uguale alla sua.")
        }
    }

    private func gallery(_ room: RoomSnapshot) -> some View {
        Section {
            LabeledContent("Volti registrati", value: "\(room.gallery.count)")
            LabeledContent("Versione della galleria", value: "\(room.galleryVersion)")
            if let revision = serverStatus?.revision {
                LabeledContent("Revisione usata dal server", value: "\(revision)")
            }
        } header: {
            Text("Galleria sul server")
        } footer: {
            Text("I volti registrati stanno sul server in chiaro, ognuno come \(protocolInfo.dimension) numeri da \(protocolInfo.bits) bit, perché la cifratura protegge la richiesta e non la galleria. A ogni modifica cambia anche la revisione, e un esito calcolato sulla versione precedente viene scartato.")
        }
        .monospacedDigit()
        .textSelection(.enabled)
    }

    @ViewBuilder private var lastExchange: some View {
        Section {
            if let exchange = model.lastExchange, exchange.sessionID == model.activeSession?.id,
               let stats = exchange.outcome.exchange {
                ExchangeTranscript(outcome: exchange.outcome, stats: stats, outputs: protocolInfo.outputCiphertexts)
            } else {
                Text("Dopo il prossimo riconoscimento qui vedrai cosa si sono scambiati dispositivo e server.")
                    .foregroundStyle(.secondary)
            }
        } header: {
            Text("Ultimo riconoscimento")
        }
    }

    private var parameters: some View {
        Section {
            LabeledContent("Libreria", value: protocolInfo.library)
            LabeledContent("Dimensione LWE", value: protocolInfo.lweDimension.map(String.init) ?? "—")
            LabeledContent("Versione del protocollo", value: protocolInfo.wireVersion.map(String.init) ?? "—")
            VStack(alignment: .leading, spacing: 4) {
                Text("Parametri")
                Text(protocolInfo.parametersID).font(.footnote.monospaced()).foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
            .accessibilityElement(children: .combine)
            Fingerprint(title: "Circuito (SHA-256)", value: protocolInfo.circuitSHA256)
        } header: {
            Text("Parametri crittografici")
        } footer: {
            Text("Sono valori inclusi nell’app. Il server li ripete in ogni risposta, e se non corrispondono il dispositivo la scarta.")
        }
        .monospacedDigit()
        .textSelection(.enabled)
    }

    // MARK: Data

    private var fingerprintVerdict: (matches: Bool, text: String)? {
        guard let local = keyInfo?.evaluationKeySha256, let remote = serverStatus?.fingerprint else { return nil }
        return local == remote
            ? (true, "Le due impronte coincidono, quindi il server sta usando proprio la chiave di questo dispositivo.")
            : (false, "Le impronte sono diverse, quindi il server ha una chiave che non viene da questo dispositivo.")
    }

    private func load() async {
        keyInfo = await model.keyInfo()
        do {
            serverStatus = try await model.serverKeyStatus()
            serverError = nil
        } catch where error.isCancellation {
        } catch {
            serverError = error.userMessage
        }
    }

    private func bytes(_ value: UInt64) -> String {
        Int64(clamping: value).formatted(.byteCount(style: .file))
    }
}

// MARK: - Parts

private struct CryptoRow: View {
    let symbol: String
    let title: String
    let detail: String
    let value: String?
    @ScaledMetric private var symbolWidth: CGFloat = 24
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Image(systemName: symbol)
                .foregroundStyle(VarcoTheme.accent)
                .frame(width: symbolWidth)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                Text(detail).font(.subheadline).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                // HIG (Typography): at accessibility sizes the value goes under the text, not beside it.
                if let value, dynamicTypeSize.isAccessibilitySize {
                    Text(value).foregroundStyle(.secondary).monospacedDigit().textSelection(.enabled)
                }
            }
            Spacer(minLength: 8)
            if let value, !dynamicTypeSize.isAccessibilitySize {
                Text(value).foregroundStyle(.secondary).monospacedDigit().textSelection(.enabled)
            }
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
    }
}

/// Phone → server, with what travels and what never does.
private struct HandOffDiagram: View {
    let size: String?
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @ScaledMetric(relativeTo: .title2) private var nodeSide: CGFloat = 48

    var body: some View {
        let layout = dynamicTypeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(spacing: 8)) : AnyLayout(HStackLayout(spacing: 8))
        layout {
            node(symbol: VarcoDevice.symbol, title: "Dispositivo", detail: "chiave privata + chiave di valutazione")
            VStack(spacing: 4) {
                Image(systemName: dynamicTypeSize.isAccessibilitySize ? "arrow.down" : "arrow.right")
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(VarcoTheme.accent)
                Text(size ?? "—").font(.caption.monospacedDigit()).foregroundStyle(.secondary)
            }
            .frame(minWidth: 72)
            node(symbol: "server.rack", title: "Server", detail: "solo la chiave di valutazione")
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 8)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Il dispositivo invia al server solo la chiave di valutazione\(size.map { ", \($0)" } ?? ""). La chiave privata resta sul dispositivo.")
    }

    private func node(symbol: String, title: String, detail: String) -> some View {
        VStack(spacing: 6) {
            Image(systemName: symbol)
                .font(.title2)
                .foregroundStyle(.secondary)
                .frame(width: nodeSide, height: nodeSide)
                .background(.fill.tertiary, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            Text(title).font(.subheadline.weight(.semibold))
            Text(detail).font(.caption).foregroundStyle(.secondary).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity)
    }
}

/// A SHA-256 hex digest in groups of four for reading. Copying gives the 64 characters without
/// the spaces, ready to compare with `sha256sum` or the server log.
private struct Fingerprint: View {
    let title: String
    let value: String?
    var placeholder = "—"

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            VStack(alignment: .leading, spacing: 4) {
                Text(title)
                // Only a fingerprint is monospaced; a status or an error is plain text.
                Text(value.map(Self.grouped) ?? placeholder)
                    .font(value == nil ? .footnote : .footnote.monospaced())
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .accessibilityElement(children: .combine)
            // HIG (Context menus): the menu's copy is also a visible button.
            if let value {
                Button("Copia impronta", systemImage: "doc.on.doc") { UIPasteboard.general.string = value }
                    .labelStyle(.iconOnly)
                    .buttonStyle(.borderless)
                    // Two of these sit together: each says which fingerprint it copies.
                    .accessibilityLabel("Copia \(title.lowercased())")
            }
        }
        .contentShape(Rectangle())
        .contextMenu {
            if let value {
                Button("Copia impronta", systemImage: "doc.on.doc") { UIPasteboard.general.string = value }
            }
        }
    }

    static func grouped(_ hex: String) -> String {
        stride(from: 0, to: hex.count, by: 4).map { offset -> String in
            let start = hex.index(hex.startIndex, offsetBy: offset)
            return String(hex[start..<(hex.index(start, offsetBy: 4, limitedBy: hex.endIndex) ?? hex.endIndex)])
        }.joined(separator: " ")
    }
}

/// The last recognition as a transcript of what each side saw.
private struct ExchangeTranscript: View {
    let outcome: AccessOutcome
    let stats: ExchangeStats
    let outputs: Int?
    @ScaledMetric private var stepSymbolWidth: CGFloat = 24

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            step(VarcoDevice.symbol, "Sul dispositivo",
                 "Il volto viene ridotto a un template di numeri interi e poi cifrato con la chiave privata, per \(size(stats.sentBytes)) in tutto.")
            VStack(alignment: .leading, spacing: 6) {
                step("eye.slash", "Cosa riceve il server", "Ecco i primi \(stats.ciphertextPrefix.count) byte della richiesta. È tutto ciò che il server vede del tuo volto.")
                if !stats.ciphertextPrefix.isEmpty {
                    Text(hexDump(stats.ciphertextPrefix))
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(.fill.quinary, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                        .textSelection(.enabled)
                        .accessibilityLabel("Byte cifrati, illeggibili senza la chiave privata")
                }
            }
            step("server.rack", "Sul server", serverDetail)
            step("arrow.down.doc", "Risposta",
                 "Tornano indietro " + (outputs.map { "\($0) testi cifrati LWE" } ?? "dei testi cifrati") + ", \(size(stats.receivedBytes)) in tutto, che il server non è in grado di leggere.")
            step("lock.open", "Decifrato sul dispositivo", decryptedDetail)
        }
        .padding(.vertical, 6)
    }

    private var serverDetail: String {
        var cost: [String] = []
        if let ms = stats.serverMilliseconds {
            cost.append((ms / 1000).formatted(.number.precision(.fractionLength(1))) + " s")
        }
        if let pbs = stats.bootstraps { cost.append("\(pbs.formatted()) bootstrap (PBS)") }
        let base = "Confronta la richiesta con tutta la galleria senza mai decifrarla."
        return cost.isEmpty ? base : base + " Ci sono voluti " + cost.joined(separator: " e ") + "."
    }

    private var decryptedDetail: String {
        guard outcome.code > 0 else { return "Il dispositivo decifra l’esito e ottiene 0, cioè nessun volto sopra la soglia." }
        let who = outcome.identity.map { "a \($0)" } ?? "alla posizione \(outcome.code) della galleria"
        return "Il dispositivo decifra l’esito e ottiene il codice \(outcome.code), che nella revisione \(stats.galleryRevision) corrisponde \(who)."
    }

    private func step(_ symbol: String, _ title: String, _ detail: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Image(systemName: symbol).foregroundStyle(VarcoTheme.accent).frame(width: stepSymbolWidth)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.subheadline.weight(.semibold))
                Text(detail).font(.subheadline).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .accessibilityElement(children: .combine)
    }

    private func size(_ value: Int) -> String { value.formatted(.byteCount(style: .file)) }

    private func hexDump(_ data: Data) -> String {
        let bytes = Array(data)
        return stride(from: 0, to: bytes.count, by: 8).map { start in
            bytes[start..<min(start + 8, bytes.count)].map { String(format: "%02x", $0) }.joined(separator: " ")
        }.joined(separator: "\n") + " …"
    }
}

/// The protocol constants bundled with the core (`protocolInfoJson`).
private struct ProtocolInfo {
    let parametersID: String
    let lweDimension: Int?
    let wireVersion: Int?
    let circuitSHA256: String?
    let outputCiphertexts: Int?
    let dimension: Int
    let bits: Int

    /// «TFHE-rs 1.8.1» from «tfhe-rs-1.8.1-…».
    var library: String {
        let parts = parametersID.split(separator: "-")
        guard parts.count > 2, parts[0] == "tfhe", parts[1] == "rs" else { return "TFHE-rs" }
        return "TFHE-rs \(parts[2])"
    }

    static let bundled: ProtocolInfo = {
        let root = (try? JSONSerialization.jsonObject(with: Data(protocolInfoJson().utf8))) as? [String: Any] ?? [:]
        let contract = root["contratto"] as? [String: Any] ?? [:]
        return ProtocolInfo(parametersID: contract["params_id"] as? String ?? "—",
                            lweDimension: contract["small_lwe_dimension"] as? Int,
                            wireVersion: contract["wire_version"] as? Int,
                            circuitSHA256: contract["circuit_sha256"] as? String,
                            outputCiphertexts: contract["output_lwes"] as? Int,
                            dimension: root["dim"] as? Int ?? 512,
                            bits: root["bit"] as? Int ?? 3)
    }()
}
