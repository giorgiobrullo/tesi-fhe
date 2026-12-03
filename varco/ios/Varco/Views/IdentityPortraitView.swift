import CryptoKit
import ImageIO
import SwiftUI
import UIKit

/// The adjacent identity name supplies the accessible label for this decoration.
@MainActor
struct IdentityPortraitView: View {
    let identity: RoomIdentity
    let presetID: String?
    var size: CGFloat = 56
    /// Room of a face enrolled from this device, whose local thumbnail replaces the initials.
    var roomID: String? = nil

    @Environment(\.displayScale) private var displayScale

    private var dimension: CGFloat { max(1, size) }
    private var shape: RoundedRectangle {
        RoundedRectangle(cornerRadius: dimension * 0.28, style: .continuous)
    }
    private var initials: String {
        let words = identity.name.split(whereSeparator: \.isWhitespace)
        let selected = words.count > 1 ? [words[0], words[words.count - 1]] : Array(words.prefix(1))
        return selected.compactMap(\.first).map(String.init).joined().uppercased()
    }

    var body: some View {
        Group {
            if let image = PortraitLibrary.image(
                for: identity, presetID: presetID,
                maximumPixels: Int(min(1024, ceil(dimension * displayScale)))
            ) ?? roomID.flatMap({ LocalPortraitStore.image(identityID: identity.identityId, roomID: $0) }) {
                Image(uiImage: image)
                    .resizable()
                    .interpolation(.high)
                    .scaledToFill()
            } else {
                ZStack {
                    VarcoTheme.accent.opacity(0.14)
                    Text(initials.isEmpty ? "?" : initials)
                        .font(.system(size: dimension * 0.34, weight: .semibold, design: .rounded))
                        .foregroundStyle(VarcoTheme.accent)
                }
            }
        }
        .frame(width: dimension, height: dimension)
        .clipShape(shape)
        .overlay(shape.strokeBorder(.primary.opacity(0.08), lineWidth: 0.5))
        .accessibilityHidden(true)
    }
}

@MainActor
private enum PortraitLibrary {
    // The index binds each public UUID, source label, original JPEG hash and credit.
    private static let resourceIndexSHA256 = "751a16f74053cdc2972b64bd8d170f0cbb9ce701dadf1f981013340ae095ab37"
    private static let presetSizes = [
        "public-12": 12, "public-32": 32, "public-64": 64,
        "public-120": 120, "public-128": 128,
    ]
    private static let indexURL = Bundle.main.url(
        forResource: "index", withExtension: "json", subdirectory: "Portraits")
    private static let entries: [String: Entry] = {
        guard let indexURL,
              let data = try? Data(contentsOf: indexURL),
              data.count <= 256 * 1024,
              hash(data) == resourceIndexSHA256,
              let index = try? JSONDecoder().decode(Index.self, from: data),
              index.schema == "varco-portrait-bundle", index.version == 1,
              index.entries.count == 128,
              Set(index.entries.map(\.identityID)).count == 128,
              Set(index.entries.map(\.position)) == Set(1...128),
              index.entries.allSatisfy({ entry in
                  UUID(uuidString: entry.identityID)?.uuidString.lowercased() == entry.identityID
                      && entry.filename == entry.identityID + ".jpg"
              }) else { return [:] }
        return Dictionary(uniqueKeysWithValues: index.entries.map { ($0.identityID, $0) })
    }()
    private static let images: NSCache<NSString, UIImage> = {
        let cache = NSCache<NSString, UIImage>()
        cache.countLimit = 128
        cache.totalCostLimit = 8 * 1024 * 1024
        return cache
    }()

    static func image(for identity: RoomIdentity, presetID: String?, maximumPixels: Int) -> UIImage? {
        guard let presetID, let count = presetSizes[presetID],
              let entry = entries[identity.identityId],
              entry.name == identity.name, entry.position <= count,
              let directory = indexURL?.deletingLastPathComponent() else { return nil }
        let pixels = max(1, maximumPixels)
        let cacheKey = "\(entry.identityID)@\(pixels)" as NSString
        if let cached = images.object(forKey: cacheKey) { return cached }
        guard let data = try? Data(contentsOf: directory.appendingPathComponent(entry.filename)),
              data.count <= 256 * 1024, hash(data) == entry.photoSHA256,
              let source = CGImageSourceCreateWithData(
                data as CFData, [kCGImageSourceShouldCache: false] as CFDictionary)
        else { return nil }
        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: pixels,
            kCGImageSourceShouldCacheImmediately: true,
        ]
        guard let thumbnail = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary)
        else { return nil }
        let image = UIImage(cgImage: thumbnail)
        images.setObject(image, forKey: cacheKey, cost: thumbnail.bytesPerRow * thumbnail.height)
        return image
    }

    private static func hash(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private struct Index: Decodable {
        let schema: String
        let version: Int
        let entries: [Entry]
    }

    private struct Entry: Decodable {
        let identityID: String
        let name: String
        let position: Int
        let filename: String
        let photoSHA256: String

        enum CodingKeys: String, CodingKey {
            case identityID = "identity_id"
            case name, position, filename
            case photoSHA256 = "photo_sha256"
        }
    }
}
