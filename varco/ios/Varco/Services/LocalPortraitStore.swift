import Foundation
import ImageIO
import UIKit
import UniformTypeIdentifiers
import Vision

/// Face thumbnails of identities enrolled from this device, shown only here. They never leave the
/// phone: complete file protection, excluded from backup, one folder per room, removed with it.
@MainActor
enum LocalPortraitStore {
    nonisolated private static let pixelSize = 384
    private static let cache: NSCache<NSString, UIImage> = {
        let cache = NSCache<NSString, UIImage>()
        cache.countLimit = 64
        return cache
    }()

    /// Crops the face from an upright enrollment frame and stores a small JPEG.
    static func save(frame: Data, identityID: String, roomID: String) async {
        guard let url = fileURL(identityID: identityID, roomID: roomID) else { return }
        let jpeg = await Task.detached(priority: .utility) { thumbnail(from: frame) }.value
        guard let jpeg else { return }
        do {
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true)
            try jpeg.write(to: url, options: [.atomic, .completeFileProtection])
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            var mutableURL = url
            try mutableURL.setResourceValues(values)
            cache.removeObject(forKey: url.path as NSString)
        } catch {
            try? FileManager.default.removeItem(at: url)
        }
    }

    static func image(identityID: String, roomID: String) -> UIImage? {
        guard let url = fileURL(identityID: identityID, roomID: roomID) else { return nil }
        if let cached = cache.object(forKey: url.path as NSString) { return cached }
        guard let data = try? Data(contentsOf: url), let image = UIImage(data: data) else { return nil }
        cache.setObject(image, forKey: url.path as NSString)
        return image
    }

    /// Whether this phone enrolled the identity: only then does it keep a thumbnail.
    static func hasImage(identityID: String, roomID: String) -> Bool {
        guard let url = fileURL(identityID: identityID, roomID: roomID) else { return false }
        return FileManager.default.fileExists(atPath: url.path)
    }

    /// Removes thumbnails of identities that are no longer in the room's gallery.
    static func prune(roomID: String, keeping identityIDs: Set<String>) {
        guard let folder = roomFolder(roomID),
              let files = try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)
        else { return }
        for file in files where !identityIDs.contains(file.deletingPathExtension().lastPathComponent) {
            try? FileManager.default.removeItem(at: file)
        }
    }

    static func removeRoom(_ roomID: String) {
        guard let folder = roomFolder(roomID) else { return }
        try? FileManager.default.removeItem(at: folder)
        cache.removeAllObjects()
    }

    // MARK: Files

    private static var baseFolder: URL? {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
            .appendingPathComponent("EnrolledPortraits", isDirectory: true)
    }

    /// Room folders are hashed so server-chosen identifiers never become path components.
    private static func roomFolder(_ roomID: String) -> URL? {
        guard !roomID.isEmpty else { return nil }
        let name = roomID.utf8.reduce(into: UInt64(14_695_981_039_346_656_037)) { hash, byte in
            hash = (hash ^ UInt64(byte)) &* 1_099_511_628_211
        }
        return baseFolder?.appendingPathComponent(String(name, radix: 16), isDirectory: true)
    }

    private static func fileURL(identityID: String, roomID: String) -> URL? {
        // Enrollment identifiers are lowercase UUIDs; anything else is not a local enrollment.
        guard UUID(uuidString: identityID)?.uuidString.lowercased() == identityID else { return nil }
        return roomFolder(roomID)?.appendingPathComponent(identityID + ".jpg")
    }

    // MARK: Thumbnail

    nonisolated private static func thumbnail(from frame: Data) -> Data? {
        guard let source = CGImageSourceCreateWithData(frame as CFData, nil),
              let image = CGImageSourceCreateImageAtIndex(source, 0, nil) else { return nil }
        let width = CGFloat(image.width), height = CGFloat(image.height)
        var crop = CGRect(x: (width - min(width, height)) / 2, y: (height - min(width, height)) / 2,
                          width: min(width, height), height: min(width, height))
        let request = VNDetectFaceRectanglesRequest()
        if (try? VNImageRequestHandler(cgImage: image).perform([request])) != nil,
           let face = request.results?.max(by: { $0.boundingBox.width < $1.boundingBox.width }) {
            // Vision boxes are normalized with a bottom-left origin.
            let box = face.boundingBox
            let side = min(max(box.width * width, box.height * height) * 1.9, min(width, height))
            let center = CGPoint(x: box.midX * width, y: (1 - box.midY) * height)
            crop = CGRect(x: min(max(0, center.x - side / 2), width - side),
                          y: min(max(0, center.y - side / 2 - side * 0.04), height - side),
                          width: side, height: side)
        }
        guard let cropped = image.cropping(to: crop.integral) else { return nil }
        let size = CGSize(width: pixelSize, height: pixelSize)
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        let scaled = UIGraphicsImageRenderer(size: size, format: format).image { _ in
            UIImage(cgImage: cropped).draw(in: CGRect(origin: .zero, size: size))
        }
        return scaled.jpegData(compressionQuality: 0.8)
    }
}
