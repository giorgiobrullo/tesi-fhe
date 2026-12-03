import CryptoKit
import Foundation

struct GalleryPreset: Decodable, Identifiable {
    let id: String
    let name: String
    let count: Int
    let description: String?
    let creditsPath: String?
    func creditsURL(address: String) -> URL? {
        guard creditsPath == "/public-gallery-credits.html",
              var components = URLComponents(string: address) else { return nil }
        components.path = "/public-gallery-credits.html"
        components.query = nil
        components.fragment = nil
        return components.url
    }
}
struct ServiceCapabilities: Decodable {
    let publicCreation: Bool
    let presets: [GalleryPreset]
}

struct SessionCredentials: Codable, Identifiable {
    let address: String
    let roomId: String
    let memberId: String
    let memberToken: String
    let name: String
    let demoToken: String?
    /// When the server closes the session (seconds since 1970); absent in sessions saved by
    /// older builds until the next snapshot.
    var expiresAt: Double? = nil
    var id: String {
        SHA256.hash(data: Data("\(address)\n\(roomId)\n\(memberId)".utf8))
            .map { String(format: "%02x", $0) }.joined()
    }
    var demoURL: URL? {
        guard let demoToken, var url = URLComponents(string: address) else { return nil }
        url.path = "/demo"
        url.fragment = "token=\(demoToken)"
        return url.url
    }
}

struct RoomMember: Decodable, Identifiable {
    let memberId: String
    let deviceName: String
    let role: String
    let approved: Bool
    let keyReady: Bool
    let ready: Bool
    var id: String { memberId }
}
struct RoomIdentity: Decodable, Identifiable {
    let identityId: String
    let name: String
    var id: String { identityId }
}
struct RoomSnapshot: Decodable {
    let roomId: String
    let name: String
    let memberId: String?
    let role: String?
    let closed: Bool
    let galleryVersion: Int
    let presetId: String?
    let expiresAt: Double?
    let ready: Bool
    let members: [RoomMember]
    let gallery: [RoomIdentity]
    let pending: [RoomMember]?
    /// Server limits; absent on servers older than these fields.
    let maxGallery: Int?
    let maxMembers: Int?
    var currentMember: RoomMember? { members.first { $0.memberId == memberId } }
}
struct SessionAdmission: Decodable {
    let roomId: String
    let memberId: String
    let memberToken: String
    let role: String
    let demoToken: String?
    let session: RoomSnapshot
}
struct RoomInvite: Decodable {
    let invite: String
    let expiresAt: Double
    let roomId: String
}

/// An invitation is a short-lived capability, never a member bearer or a private key.
struct ParsedRoomInvite {
    let address: String
    let invite: String
    init(_ value: String) throws {
        guard value.utf8.count <= 2048,
              let url = URLComponents(string: value),
              let scheme = url.scheme?.lowercased(), let host = url.host,
              url.user == nil, url.password == nil, url.query == nil,
              url.path.isEmpty || url.path == "/",
              scheme == "https" || (scheme == "http" && ["localhost", "127.0.0.1", "::1"].contains(host)),
              let fragment = url.fragment, fragment.hasPrefix("varco-invite=") else {
            throw ClientFailure.transport("Questo non è un invito Varco. Scansiona il QR o copia il link dal foglio di invito dell’host.")
        }
        let token = String(fragment.dropFirst("varco-invite=".count))
        guard (32...256).contains(token.count), token.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_" || $0 == "-") }) else {
            throw ClientFailure.transport("L’invito è incompleto. Copia di nuovo il link o scansiona di nuovo il QR.")
        }
        var origin = url
        origin.path = ""
        origin.fragment = nil
        guard let address = origin.url?.absoluteString else { throw ClientFailure.invalidServerURL }
        self.address = address
        invite = token
    }
}

enum SessionStore {
    private static func bootstrapAccount(address: String) throws -> String {
        let origin = try Gateway(address: address, token: "origin-validation").baseURL.absoluteString
        let id = SHA256.hash(data: Data(origin.utf8)).map { String(format: "%02x", $0) }.joined()
        return "bootstrap.\(id)"
    }
    static func creationCode(address: String) -> String {
        guard let account = try? bootstrapAccount(address: address) else { return "" }
        return TokenStore.load(account: account)
    }
    static func saveCreationCode(_ code: String, address: String) throws {
        try TokenStore.save(code, account: bootstrapAccount(address: address))
    }
    static func save(_ value: SessionCredentials) throws {
        let data = try JSONEncoder().encode(value)
        try TokenStore.save(String(decoding: data, as: UTF8.self), account: "session.\(value.id)")
        var ids = UserDefaults.standard.stringArray(forKey: "sessionIds") ?? []
        if !ids.contains(value.id) { ids.append(value.id) }
        UserDefaults.standard.set(ids, forKey: "sessionIds")
        UserDefaults.standard.set(value.id, forKey: "activeSessionId")
    }
    static func saved() -> [SessionCredentials] {
        (UserDefaults.standard.stringArray(forKey: "sessionIds") ?? []).compactMap { id in
            let data = Data(TokenStore.load(account: "session.\(id)").utf8)
            return try? JSONDecoder().decode(SessionCredentials.self, from: data)
        }
    }
    static func active() -> SessionCredentials? {
        let activeId = UserDefaults.standard.string(forKey: "activeSessionId")
        return saved().first { $0.id == activeId }
    }
    /// Rewrites a saved session, for example to add its expiry, without making it active.
    static func update(_ value: SessionCredentials) {
        guard (UserDefaults.standard.stringArray(forKey: "sessionIds") ?? []).contains(value.id),
              let data = try? JSONEncoder().encode(value) else { return }
        try? TokenStore.save(String(decoding: data, as: UTF8.self), account: "session.\(value.id)")
    }
    /// Items saved by earlier builds could be read only while unlocked; a preparation in the
    /// background needs them with the phone locked too. Once per install.
    static func upgradeAccessibility() {
        let key = "keychainAfterFirstUnlock"
        guard !UserDefaults.standard.bool(forKey: key) else { return }
        let ids = UserDefaults.standard.stringArray(forKey: "sessionIds") ?? []
        guard ids.allSatisfy({ TokenStore.makeAvailableAfterFirstUnlock(account: "session.\($0)") }),
              TokenStore.makeAvailableAfterFirstUnlock(account: "bearer") else { return }
        UserDefaults.standard.set(true, forKey: key)
    }
    static func clearActive() { UserDefaults.standard.removeObject(forKey: "activeSessionId") }
    /// Drops a session from the recent list and deletes its member token from the keychain.
    static func remove(_ id: String) {
        let ids = (UserDefaults.standard.stringArray(forKey: "sessionIds") ?? []).filter { $0 != id }
        UserDefaults.standard.set(ids, forKey: "sessionIds")
        if UserDefaults.standard.string(forKey: "activeSessionId") == id { clearActive() }
        TokenStore.delete(account: "session.\(id)")
    }
}

struct SessionService {
    let baseURL: URL
    let token: String?
    init(address: String, token: String? = nil) throws {
        // Reuse the transport's HTTPS/origin validation; joining has no bearer yet.
        baseURL = try Gateway(address: address, token: token ?? "invitation").baseURL
        self.token = token
    }
    func capabilities() async throws -> ServiceCapabilities { try await json("capabilities") }
    func create(name: String, deviceName: String, presetId: String? = nil) async throws -> SessionAdmission {
        var body: [String: Any] = ["name": name, "device_name": deviceName]
        if let presetId, !presetId.isEmpty { body["preset_id"] = presetId }
        return try await json("sessions", body: body)
    }
    func join(invite: String, deviceName: String) async throws -> SessionAdmission {
        try await json("sessions/join", body: ["invite": invite, "device_name": deviceName])
    }
    func snapshot() async throws -> RoomSnapshot { try await json("session") }
    func invitation() async throws -> RoomInvite { try await json("session/invites", body: [:]) }
    func approve(_ id: String) async throws -> RoomSnapshot { try await json("session/approve", body: ["member_id": id]) }
    func revoke(_ id: String) async throws -> RoomSnapshot { try await json("session/revoke", body: ["member_id": id]) }
    func enroll(identityId: String, name: String, vector: [Int64]) async throws -> RoomSnapshot {
        try await json("session/enroll", body: ["identity_id": identityId, "name": name, "vector": vector])
    }
    func unenroll(identityId: String) async throws -> RoomSnapshot {
        try await json("session/unenroll", body: ["identity_id": identityId])
    }
    func leave() async throws { _ = try await raw("session/leave", body: [:]) }
    func close() async throws { _ = try await raw("session/close", body: [:]) }

    private func json<T: Decodable>(_ path: String, body: [String: Any]? = nil) async throws -> T {
        let data = try await raw(path, body: body)
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(T.self, from: data)
    }
    private func raw(_ path: String, body: [String: Any]?) async throws -> Data {
        var request = URLRequest(url: baseURL.appendingPathComponent(path))
        request.httpMethod = body == nil ? "GET" : "POST"
        request.timeoutInterval = 60
        request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        if let token { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        if let body {
            request.httpBody = try JSONSerialization.data(withJSONObject: body)
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        return try await BoundedTransfer.run(request, upload: nil, maximum: 1_048_576).data
    }
}
