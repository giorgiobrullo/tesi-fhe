import Foundation
import Security

actor KeyStorage {
    /// Readable after the first unlock since boot, like Android's credential-encrypted storage: the
    /// preparation keeps generating, loading and uploading keys in the background, also once the
    /// phone is locked, when `.complete` files can be neither opened nor created. Still excluded
    /// from backup and kept to this device.
    static let protection = FileProtectionType.completeUntilFirstUserAuthentication

    private let manager = FileManager.default
    let root: URL
    let keys: URL
    let models: URL

    init(scope: String? = nil) {
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let base = support.appendingPathComponent("Varco", isDirectory: true)
        root = scope.map { base.appendingPathComponent("Sessions", isDirectory: true).appendingPathComponent($0, isDirectory: true) } ?? base
        keys = root.appendingPathComponent("Keys", isDirectory: true)
        models = base.appendingPathComponent("Models", isDirectory: true)
    }

    func prepare() throws {
        try protectedDirectory(root)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        var directory = root
        try directory.setResourceValues(values)
        // Keys and imported models from an earlier version were `.complete`; both are read during a
        // background preparation.
        for name in ["client.key", "server.key", "pair.json"] {
            try? protect(keys.appendingPathComponent(name))
        }
        if let current = try? manager.attributesOfItem(atPath: models.path)[.protectionKey] as? FileProtectionType,
           current != Self.protection {
            // The directory's class marks the migration done, so it changes only once every file has
            // (a locked phone refuses `.complete` files; the next preparation tries again).
            var migrated = true
            if let items = manager.enumerator(at: models, includingPropertiesForKeys: nil) {
                for case let item as URL in items where (try? protect(item)) == nil { migrated = false }
            } else { migrated = false }
            if migrated { try? protect(models) }
        }
    }

    func hasKeyDirectory() -> Bool { manager.fileExists(atPath: keys.path) }

    /// Deletes a session's key family. Only for scoped storage; the shared models stay.
    func removeAll() {
        guard root.deletingLastPathComponent().lastPathComponent == "Sessions" else { return }
        try? manager.removeItem(at: root)
    }

    func hasKeys() -> Bool {
        manager.fileExists(atPath: keys.appendingPathComponent("client.key").path)
            && manager.fileExists(atPath: keys.appendingPathComponent("server.key").path)
            && manager.fileExists(atPath: keys.appendingPathComponent("pair.json").path)
    }

    /// Removes key families a previous run left half made (closed, or out of background time,
    /// during the minutes of generation): each holds a full evaluation key. Only while no
    /// generation runs in this storage.
    func discardIncoming() {
        guard let items = try? manager.contentsOfDirectory(at: root, includingPropertiesForKeys: nil) else { return }
        // Rust stages under ".Incoming-…" and then publishes "Incoming-…".
        for item in items where item.lastPathComponent.hasPrefix("Incoming-") || item.lastPathComponent.hasPrefix(".Incoming-") {
            try? manager.removeItem(at: item)
        }
    }

    /// Let Rust publish a new family atomically at a fresh destination.
    func newKeyGenerationDirectory() throws -> URL {
        try prepare()
        return root.appendingPathComponent("Incoming-\(UUID().uuidString)", isDirectory: true)
    }

    func newStagingDirectory() throws -> URL {
        try prepare()
        let result = root.appendingPathComponent("Incoming-\(UUID().uuidString)", isDirectory: true)
        try protectedDirectory(result)
        return result
    }

    /// Commit only after Rust has validated the pair in its staging directory.
    func commitKeys(from stage: URL) throws {
        guard !manager.fileExists(atPath: keys.path) else {
            throw ClientFailure.transport("Questo dispositivo ha già un pacchetto di chiavi. Le chiavi esistenti sono state conservate.")
        }
        for name in ["client.key", "server.key", "pair.json"] { try protect(stage.appendingPathComponent(name)) }
        try manager.moveItem(at: stage, to: keys)
    }

    func discard(_ stage: URL) {
        if stage.deletingLastPathComponent() == root { try? manager.removeItem(at: stage) }
    }

    func importModels(_ selected: [URL]) throws {
        let names = Set(selected.map(\.lastPathComponent))
        guard names.contains("manifest.json") else { throw ClientFailure.invalidModel("manca manifest.json") }
        let stage = try newStagingDirectory()
        do {
            try protectedDirectory(stage.appendingPathComponent("assets", isDirectory: true))
            for source in selected {
                let access = source.startAccessingSecurityScopedResource()
                defer { if access { source.stopAccessingSecurityScopedResource() } }
                let values = try source.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
                let maximum = source.lastPathComponent == "manifest.json" ? 65_536 : 800_000_000
                guard values.isRegularFile == true, let size = values.fileSize, size > 0, size <= maximum else {
                    throw ClientFailure.invalidModel("dimensione file non supportata")
                }
                let name = source.lastPathComponent
                guard ["manifest.json", "detector.onnx", "recognition.onnx"].contains(name) else {
                    throw ClientFailure.invalidModel("file inatteso")
                }
                let destination = stage.appendingPathComponent(name == "manifest.json" ? name : "assets/\(name)")
                guard !manager.fileExists(atPath: destination.path) else { throw ClientFailure.invalidModel("nomi duplicati") }
                try manager.copyItem(at: source, to: destination)
                try protect(destination)
            }
            try ModelManifest.validateFiles(at: stage)
            try replaceDirectory(models, with: stage)
        } catch {
            try? manager.removeItem(at: stage)
            throw error
        }
    }

    private func replaceDirectory(_ destination: URL, with stage: URL) throws {
        let old = root.appendingPathComponent("Previous-\(UUID().uuidString)", isDirectory: true)
        let existed = manager.fileExists(atPath: destination.path)
        if existed { try manager.moveItem(at: destination, to: old) }
        do {
            try manager.moveItem(at: stage, to: destination)
        } catch {
            if existed { try? manager.moveItem(at: old, to: destination) }
            throw error
        }
        if existed { try? manager.removeItem(at: old) }
    }

    private func protectedDirectory(_ url: URL) throws {
        try manager.createDirectory(at: url, withIntermediateDirectories: true,
            attributes: [.protectionKey: Self.protection, .posixPermissions: 0o700])
        try protect(url)
    }

    private func protect(_ url: URL) throws {
        try manager.setAttributes([.protectionKey: Self.protection], ofItemAtPath: url.path)
    }
}

enum TokenStore {
    private static let service = "dev.giorgiobrullo.varco.gateway"

    static func load(account: String = "bearer") -> String {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service, kSecAttrAccount as String: account,
            kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data else { return "" }
        return String(decoding: data, as: UTF8.self)
    }

    static func delete(account: String) {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service, kSecAttrAccount as String: account]
        SecItemDelete(query as CFDictionary)
    }

    /// False only when the item exists and could not be changed (for example, while locked).
    static func makeAvailableAfterFirstUnlock(account: String) -> Bool {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service, kSecAttrAccount as String: account]
        let attributes: [String: Any] = [kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }

    static func save(_ token: String, account: String = "bearer") throws {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service, kSecAttrAccount as String: account]
        let attributes: [String: Any] = [kSecValueData as String: Data(token.utf8),
            // After first unlock: a preparation in the background reads the session while the phone is locked.
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            var entry = query
            attributes.forEach { entry[$0] = $1 }
            guard SecItemAdd(entry as CFDictionary, nil) == errSecSuccess else {
                throw ClientFailure.transport("Impossibile salvare la credenziale sul dispositivo.")
            }
        } else if status != errSecSuccess {
            throw ClientFailure.transport("Impossibile aggiornare la credenziale sul dispositivo.")
        }
    }
}
