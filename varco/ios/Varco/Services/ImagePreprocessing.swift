import CoreGraphics
import Foundation
import ImageIO

enum ImagePreprocessingError: LocalizedError {
    case invalidImage
    var errorDescription: String? { "Il fotogramma o i punti del volto non sono validi. Riprova inquadrando il viso." }
}

struct RGBImage {
    let width: Int
    let height: Int
    var rgba: [UInt8]

    /// Longest side accepted for processing. Larger images (for example full-resolution photographs) are
    /// first scaled down to this size by ImageIO, keeping the aspect ratio, so that they go through the
    /// same detector and alignment as smaller ones instead of being rejected.
    static let maximumSide = 4096

    init(encoded: Data) throws {
        guard let source = CGImageSourceCreateWithData(encoded as CFData, nil),
              let image = RGBImage.decode(source),
              image.width > 0, image.height > 0,
              image.width <= RGBImage.maximumSide, image.height <= RGBImage.maximumSide else {
            throw ImagePreprocessingError.invalidImage
        }
        let pixelWidth = image.width, pixelHeight = image.height
        var pixelsRGBA = [UInt8](repeating: 0, count: pixelWidth * pixelHeight * 4)
        let ok = pixelsRGBA.withUnsafeMutableBytes { pixels -> Bool in
            guard let context = CGContext(data: pixels.baseAddress, width: pixelWidth, height: pixelHeight,
                bitsPerComponent: 8, bytesPerRow: pixelWidth * 4,
                space: CGColorSpaceCreateDeviceRGB(),
                bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue | CGBitmapInfo.byteOrder32Big.rawValue) else { return false }
            context.draw(image, in: CGRect(x: 0, y: 0, width: pixelWidth, height: pixelHeight))
            return true
        }
        guard ok else { throw ImagePreprocessingError.invalidImage }
        width = pixelWidth
        height = pixelHeight
        rgba = pixelsRGBA
    }

    /// Decodes the first image upright. A stored EXIF orientation (a photograph taken with the phone turned)
    /// is applied, so the face is upright as the person sees it. Camera frames are encoded without one and an
    /// upright picture within the size limit takes the plain decoding path, which keeps its pixels unchanged.
    private static func decode(_ source: CGImageSource) -> CGImage? {
        let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any]
        let width = properties?[kCGImagePropertyPixelWidth] as? Int ?? 0
        let height = properties?[kCGImagePropertyPixelHeight] as? Int ?? 0
        let orientation = (properties?[kCGImagePropertyOrientation] as? NSNumber)?.uint32Value ?? 1
        let longer = max(width, height)
        guard longer > maximumSide || orientation != 1 else { return CGImageSourceCreateImageAtIndex(source, 0, nil) }
        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceThumbnailMaxPixelSize: min(longer, maximumSide),
            kCGImageSourceCreateThumbnailWithTransform: true,
        ]
        return CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary)
    }

    init(width: Int, height: Int) {
        self.width = width
        self.height = height
        rgba = [UInt8](repeating: 0, count: width * height * 4)
    }

    func pixel(_ x: Int, _ y: Int, _ channel: Int) -> Int {
        guard x >= 0, x < width, y >= 0, y < height else { return 0 }
        return Int(rgba[(y * width + x) * 4 + channel])
    }

    func detectorTensor() -> (values: [Float], scale: Double) {
        let aspect = Double(height) / Double(width)
        let newWidth: Int
        let newHeight: Int
        if aspect > 1 { newHeight = 160; newWidth = max(1, Int(160 / aspect)) }
        else { newWidth = 160; newHeight = max(1, Int(160 * aspect)) }
        var result = [Float](repeating: (0 - 127.5) / 128, count: 3 * 160 * 160)
        // OpenCV's 8-bit INTER_LINEAR path uses float32 coordinates, 11-bit
        // coefficients and a truncated separable vertical kernel. A final
        // floating-point bilinear round differs at some integer pixels.
        // Reference: opencv/modules/imgproc/src/resize.cpp, HResizeLinear and
        // VResizeLinear<uchar,int,short,...>; exact 2x uses the area fast path.
        func coefficients(_ coordinate: Int, source: Int, destination: Int, horizontal: Bool)
            -> (first: Int, second: Int, a: Int, b: Int) {
            let position = Float((Double(coordinate) + 0.5) * Double(source) / Double(destination) - 0.5)
            var base = Int(floor(Double(position)))
            var fraction = position - Float(base)
            if horizontal && base < 0 { base = 0; fraction = 0 }
            if horizontal && base >= source - 1 { base = source - 1; fraction = 0 }
            let first = min(source - 1, max(0, base))
            let second = min(source - 1, max(0, base + 1))
            let a = Int(((Float(1) - fraction) * 2048).rounded(.toNearestOrEven))
            let b = Int((fraction * 2048).rounded(.toNearestOrEven))
            return (first, second, a, b)
        }
        let xCoefficients = (0..<newWidth).map {
            coefficients($0, source: width, destination: newWidth, horizontal: true)
        }
        let yCoefficients = (0..<newHeight).map {
            coefficients($0, source: height, destination: newHeight, horizontal: false)
        }
        let exactDoubleDownsample = width == newWidth * 2 && height == newHeight * 2
        for y in 0..<newHeight {
            let row = yCoefficients[y]
            for x in 0..<newWidth {
                let column = xCoefficients[x]
                for c in 0..<3 {
                    let value: Int
                    if exactDoubleDownsample {
                        let sx = x * 2, sy = y * 2
                        value = (pixel(sx, sy, c) + pixel(sx + 1, sy, c)
                            + pixel(sx, sy + 1, c) + pixel(sx + 1, sy + 1, c) + 2) >> 2
                    } else {
                        let top = pixel(column.first, row.first, c) * column.a
                            + pixel(column.second, row.first, c) * column.b
                        let bottom = pixel(column.first, row.second, c) * column.a
                            + pixel(column.second, row.second, c) * column.b
                        let upper = (row.a * (top >> 4)) >> 16
                        let lower = (row.b * (bottom >> 4)) >> 16
                        value = (upper + lower + 2) >> 2
                    }
                    result[c * 160 * 160 + y * 160 + x] = (Float(value) - 127.5) / 128
                }
            }
        }
        return (result, Double(newHeight) / Double(height))
    }

    /// Least-squares similarity + inverse OpenCV-style 1/32 interpolation table.
    /// Integer-vector parity is a measured obligation; this source is not a calibration claim.
    func aligned(landmarks: [CGPoint], target: [[Double]]) throws -> RGBImage {
        guard landmarks.count == 5, target.count == 5 else { throw ImagePreprocessingError.invalidImage }
        let targets = target.map { CGPoint(x: Double(Float($0[0])), y: Double(Float($0[1]))) }
        let sx = landmarks.reduce(0) { $0 + $1.x } / 5
        let sy = landmarks.reduce(0) { $0 + $1.y } / 5
        let tx = targets.reduce(0) { $0 + $1.x } / 5
        let ty = targets.reduce(0) { $0 + $1.y } / 5
        var denominator = 0.0, numeratorA = 0.0, numeratorB = 0.0
        for i in 0..<5 {
            let x = landmarks[i].x - sx, y = landmarks[i].y - sy
            let u = targets[i].x - tx, v = targets[i].y - ty
            denominator += x * x + y * y
            numeratorA += x * u + y * v
            numeratorB += x * v - y * u
        }
        guard denominator > 1e-12 else { throw ImagePreprocessingError.invalidImage }
        let a = numeratorA / denominator, b = numeratorB / denominator
        let dx = tx - a * sx + b * sy, dy = ty - b * sx - a * sy
        let determinant = a * a + b * b
        guard determinant.isFinite, determinant > 1e-12 else { throw ImagePreprocessingError.invalidImage }
        let m00 = a / determinant, m01 = b / determinant
        let m10 = -b / determinant, m11 = a / determinant
        let m02 = -(m00 * dx + m01 * dy), m12 = -(m10 * dx + m11 * dy)
        guard [m00, m01, m10, m11, m02, m12].allSatisfy({ $0.isFinite && abs($0) < 1e9 }) else {
            throw ImagePreprocessingError.invalidImage
        }
        var result = RGBImage(width: 112, height: 112)
        for y in 0..<112 {
            let baseX = Int(((m01 * Double(y) + m02) * 1024).rounded(.toNearestOrEven)) + 16
            let baseY = Int(((m11 * Double(y) + m12) * 1024).rounded(.toNearestOrEven)) + 16
            for x in 0..<112 {
                let fixedX = (baseX + Int((m00 * Double(x) * 1024).rounded(.toNearestOrEven))) >> 5
                let fixedY = (baseY + Int((m10 * Double(x) * 1024).rounded(.toNearestOrEven))) >> 5
                let px = fixedX >> 5, py = fixedY >> 5
                let fx = fixedX & 31, fy = fixedY & 31
                for c in 0..<3 {
                    let sum = pixel(px, py, c) * (32 - fx) * (32 - fy)
                        + pixel(px + 1, py, c) * fx * (32 - fy)
                        + pixel(px, py + 1, c) * (32 - fx) * fy
                        + pixel(px + 1, py + 1, c) * fx * fy
                    result.rgba[(y * 112 + x) * 4 + c] = UInt8(clamping: (sum + 512) >> 10)
                }
                result.rgba[(y * 112 + x) * 4 + 3] = 255
            }
        }
        return result
    }

    func recognitionTensor() -> [Float] {
        var output = [Float](repeating: 0, count: 3 * 112 * 112)
        for y in 0..<112 { for x in 0..<112 { for c in 0..<3 {
            output[c * 112 * 112 + y * 112 + x] = (Float(pixel(x, y, c)) - 127.5) / 127.5
        } } }
        return output
    }
}

