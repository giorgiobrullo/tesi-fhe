import Foundation

/// Rules the session server enforces (`mobile/server/sessions.py`), checked before a request so
/// the app can explain them instead of showing a rejection afterwards.
enum SessionRules {
    /// Server defaults, used when an older server does not report its limits.
    static let defaultMaxGallery = 256
    static let defaultMaxMembers = 16
    static let maxLabelLength = 80

    /// `label()`: after trimming, 1…80 code points and no control characters. An empty value
    /// returns nil, since forms disable their action until something is typed.
    static func labelProblem(_ value: String) -> String? {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return nil }
        // Python's len() counts code points, not grapheme clusters.
        if trimmed.unicodeScalars.count > maxLabelLength {
            return "Usa al massimo \(maxLabelLength) caratteri."
        }
        if trimmed.unicodeScalars.contains(where: { $0.value < 32 || $0.value == 127 }) {
            return "Rimuovi gli a capo e i caratteri di controllo."
        }
        return nil
    }

    static func isValidLabel(_ value: String) -> Bool {
        !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && labelProblem(value) == nil
    }

    /// `enroll()`: 512 integers in -3…3, not all zero, squared norm at most 1024.
    static func templateIsInDomain(_ vector: [Int64]) -> Bool {
        vector.count == 512
            && vector.allSatisfy { (-3...3).contains($0) }
            && vector.contains { $0 != 0 }
            && vector.reduce(0) { $0 + $1 * $1 } <= 1024
    }
}

extension RoomSnapshot {
    var galleryLimit: Int { maxGallery ?? SessionRules.defaultMaxGallery }
    var memberLimit: Int { maxMembers ?? SessionRules.defaultMaxMembers }
    var isGalleryFull: Bool { gallery.count >= galleryLimit }
    /// The server counts every non-revoked member, pending requests included.
    var isFull: Bool { members.count >= memberLimit }
}
