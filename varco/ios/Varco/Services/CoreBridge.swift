import Foundation

/// Actor isolation keeps synchronous UniFFI work away from the main actor.
/// The generated bindings and static Rust library are supplied by build-ios.sh.
actor CoreBridge {
    private var client: MobileClient?

    func load(directory: URL) throws {
        do { client = try MobileClient(directory: directory.path) }
        catch { throw ClientFailure.transport("Non è possibile aprire le chiavi salvate su questo dispositivo. La configurazione esistente è stata conservata.") }
    }

    func validate(directory: URL) throws {
        do { _ = try MobileClient(directory: directory.path) }
        catch { throw ClientFailure.transport("Le chiavi non sono compatibili con la configurazione di Varco.") }
    }

    func generate(directory: URL) throws -> KeyInfo {
        do { return try generateKeypair(directory: directory.path) }
        catch { throw ClientFailure.transport("La preparazione delle chiavi non è riuscita. Mantieni Varco aperto e riprova.") }
    }

    func keyInfo() throws -> KeyInfo {
        guard let client else { throw ClientFailure.keysMissing }
        return client.keyInfo()
    }

    func prepare(embeddings: [Float], frames: UInt32, scale: Double, status: Data) throws -> PreparedRequest {
        guard let client else { throw ClientFailure.keysMissing }
        guard let json = String(data: status, encoding: .utf8) else { throw ClientFailure.invalidResponse }
        let vector: [Int64]
        do { vector = try quantizeEmbeddings(embeddings: embeddings, frameCount: frames, scale: scale) }
        catch { throw ClientFailure.transport("Non riesco a preparare una richiesta valida da queste immagini. Riprova inquadrando il volto.") }
        do { return try client.prepareRequest(vector: vector, statusJson: json) }
        catch { throw ClientFailure.transport("La configurazione del server non è compatibile con questo dispositivo. Aggiorna Varco o chiedi all’host un nuovo invito.") }
    }

    func finish(requestID: String, body: Data, headers: [String: String]) throws -> AccessResult {
        guard let client else { throw ClientFailure.keysMissing }
        let json = try JSONSerialization.data(withJSONObject: headers, options: [.sortedKeys])
        do {
            return try client.completeResponse(
                requestId: requestID,
                ciphertext: body,
                headersJson: String(decoding: json, as: UTF8.self)
            )
        } catch MobileError.Protocol(let detail) where Self.galleryMoved(detail) {
            // Another device enrolled or removed a face between the request and the answer.
            throw ClientFailure.transport(ServerErrorCode.galleryChanged.message)
        } catch { throw ClientFailure.invalidResponse }
    }

    /// The core's details for an answer computed on another gallery snapshot: its revision, or
    /// the operation counts that follow from the gallery size. Other contract errors (an
    /// incompatible server, a proxy stripping headers) stay an invalid response.
    private static func galleryMoved(_ detail: String) -> Bool {
        detail.contains("different gallery snapshot")
            || detail.range(of: #"response header x-(pbs|ks|marginals|pfks|initial-samples) differs"#,
                            options: .regularExpression) != nil
    }

    func cancel(requestID: String) {
        try? client?.cancelRequest(requestId: requestID)
    }
}

enum ClientFailure: LocalizedError {
    case keysMissing
    case modelsMissing
    case invalidServerURL
    case invalidResponse
    case invalidKeySelection
    case unsupportedKeySize
    case cameraUnavailable
    case cameraDenied
    case cameraRestricted
    case noFace
    case multipleFaces
    case invalidModel(String)
    case transport(String)

    var errorDescription: String? {
        switch self {
        case .keysMissing: return "Le chiavi di questo dispositivo non sono pronte. Completa la preparazione della sessione."
        case .modelsMissing: return "I modelli di riconoscimento non sono disponibili. Reinstalla Varco o importa un pacchetto di modelli."
        case .invalidServerURL: return "Inserisci un indirizzo HTTPS completo del server."
        case .invalidResponse: return "La risposta del server non è valida e nessun accesso è stato autorizzato. Riprova; se si ripete, controlla l’indirizzo del server."
        case .invalidKeySelection: return "Seleziona insieme client.key, server.key e pair.json del pacchetto del dispositivo."
        case .unsupportedKeySize: return "Uno dei file delle chiavi ha una dimensione non supportata. Seleziona i file originali del pacchetto."
        case .cameraUnavailable: return "La fotocamera non è disponibile. Chiudi le altre app che la usano e riprova."
        case .cameraDenied: return "Varco non ha accesso alla fotocamera. Consentilo nelle Impostazioni per continuare."
        case .cameraRestricted: return "L’uso della fotocamera è limitato su questo dispositivo, ad esempio da Tempo di utilizzo o da un profilo di gestione."
        case .noFace: return "Non trovo un volto ben inquadrato. Riprova guardando la fotocamera."
        case .multipleFaces: return "Inquadra una persona alla volta."
        case .invalidModel(let reason): return "Il pacchetto dei modelli non è valido: \(reason)"
        case .transport(let message): return message
        }
    }
}
