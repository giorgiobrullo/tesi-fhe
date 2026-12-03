import ARKit
import AVFoundation
import CoreGraphics
import CoreImage
import CoreML
import Foundation
import ImageIO
import SceneKit
import simd
import SwiftUI
import Vision

// BEGIN VARCO_CAPTURE_HELPERS
enum FaceGuidance: Equatable, Sendable {
    case searching, multipleFaces, moveCloser, moveFarther, centerFace, lookStraight, holdStill, movement
    /// The TrueDepth sensor sees a flat or bent surface where the face is: a print or a screen.
    case flatImage
    /// The TrueDepth sensor cannot read the face: sunlight, a covered sensor, or a glossy screen.
    case depthMissing
    /// The system stopped the camera: Varco is not full screen, or another app took the camera.
    case cameraPaused

    var message: String {
        switch self {
        case .searching: return "Porta il volto nell’ovale"
        case .multipleFaces: return "Una persona per volta"
        case .moveCloser: return "Avvicinati alla fotocamera"
        case .moveFarther: return "Allontanati dalla fotocamera"
        case .centerFace: return "Centra il volto nell’ovale"
        case .lookStraight: return "Guarda la fotocamera e tieni la testa dritta"
        case .holdStill: return "Non muoverti"
        case .movement: return "Movimento rilevato. Non muoverti per continuare."
        // HIG (Machine learning): what failed, never that the person is not real.
        case .flatImage: return "Non riesco a leggere la forma del volto"
        case .depthMissing: return "Non riesco a misurare la profondità del volto"
        case .cameraPaused: return "Fotocamera in pausa"
        }
    }

    /// What to try when the same guidance lasts too long (HIG Feedback: help people recover).
    var tip: String? {
        switch self {
        case .searching: return "Non trovo un volto. Controlla che sia illuminato e non coperto da occhiali da sole, mascherina o capelli."
        case .multipleFaces: return "Nell’inquadratura ci sono altri volti. Chiedi a chi è dietro di te di spostarsi."
        case .moveCloser, .moveFarther: return "Tieni il dispositivo a circa 40 cm dal viso, più o meno la lunghezza di un avambraccio."
        case .centerFace: return "Tieni il dispositivo davanti al viso, con la fotocamera all’altezza degli occhi."
        case .lookStraight: return "Tieni la fotocamera all’altezza degli occhi e guarda dritto lo schermo, senza inclinare la testa."
        case .movement: return "Appoggia i gomiti su un tavolo o tieni il dispositivo con due mani."
        case .flatImage: return "Il sensore frontale misura la forma del volto, quindi foto e schermi non vengono accettati. Se sei davanti alla fotocamera, evita la luce diretta e riprova."
        case .depthMissing: return "Il sensore accanto alla fotocamera frontale non legge il volto. Evita la luce diretta del sole e controlla che il sensore sia pulito e non coperto da una cover."
        case .cameraPaused: return "La fotocamera si ferma quando Varco non è a schermo intero o quando un’altra app la sta usando. Porta Varco a schermo intero per continuare."
        case .holdStill: return nil
        }
    }

    var systemImage: String {
        switch self {
        case .searching, .centerFace: return "viewfinder"
        case .multipleFaces: return "person.2"
        case .moveCloser: return "arrow.up.left.and.arrow.down.right"
        case .moveFarther: return "arrow.down.right.and.arrow.up.left"
        case .lookStraight: return "eye"
        case .holdStill: return "checkmark.circle"
        case .movement: return "hand.raised"
        case .flatImage: return "photo"
        case .depthMissing: return "sun.max.trianglebadge.exclamationmark"
        case .cameraPaused: return "video.slash"
        }
    }

    var isAligned: Bool { self == .holdStill }
}

/// Where the face should be: the oval drawn over the preview. Centring and size are measured
/// against it, capped by the fractions of the screen used on iPhone, so a large iPad keeps a tight
/// target while the iPhone keeps the bands it always had.
enum CaptureGuide {
    static func oval(in size: CGSize) -> CGRect {
        let width = min(size.width * 0.64, 300)
        let height = width * 1.32
        return CGRect(x: (size.width - width) / 2, y: (size.height - height) / 2, width: width, height: height)
    }

    /// Half-widths of the band around the centre where a face counts as centred.
    static func band(in size: CGSize) -> CGSize {
        let oval = oval(in: size)
        return CGSize(width: min(size.width * 0.25, oval.width * 0.39), height: min(size.height * 0.25, oval.height * 0.64))
    }
}

enum FacePositionGuide {
    /// `box` is normalised to `viewport`, origin bottom left.
    static func guidance(faceCount: Int, box: CGRect?, yaw: Double?, roll: Double?, viewport: CGSize) -> FaceGuidance {
        guard faceCount > 0 else { return .searching }
        guard faceCount == 1 else { return .multipleFaces }
        guard let box, !box.isNull, !box.isInfinite,
              [box.origin.x, box.origin.y, box.size.width, box.size.height, box.midX, box.midY].allSatisfy(\.isFinite),
              box.size.width > 0, box.size.height > 0 else { return .searching }
        guard viewport.width > 0, viewport.height > 0 else { return .searching }
        let oval = CaptureGuide.oval(in: viewport), band = CaptureGuide.band(in: viewport)
        let width = box.width * viewport.width, height = box.height * viewport.height
        if width <= min(viewport.width * 0.19, oval.width * 0.30) || height <= min(viewport.height * 0.19, oval.height * 0.49) {
            return .moveCloser
        }
        if width >= min(viewport.width * 0.74, oval.width * 1.16) { return .moveFarther }
        // The face box sits slightly above the oval centre when the face is in it.
        guard abs(box.midX - 0.5) * viewport.width < band.width,
              abs(box.midY - 0.52) * viewport.height < band.height else { return .centerFace }
        guard let yaw, let roll, yaw.isFinite, roll.isFinite, abs(yaw) < 0.25, abs(roll) < 0.25 else {
            return .lookStraight
        }
        return .holdStill
    }
}

enum ARFacePositionGuide {
    static func guidance(faceCount: Int, cameraFromFace: simd_float4x4?, center: CGPoint?,
                         up: CGPoint?, viewport: CGSize) -> FaceGuidance {
        guard faceCount > 0 else { return .searching }
        guard faceCount == 1 else { return .multipleFaces }
        guard let matrix = cameraFromFace, let center, let up,
              viewport.width.isFinite, viewport.height.isFinite, viewport.width > 0, viewport.height > 0,
              [center.x, center.y, up.x, up.y].allSatisfy(\.isFinite),
              (0..<4).allSatisfy({ column in (0..<4).allSatisfy { matrix[column][$0].isFinite } }) else { return .searching }
        let position = SIMD3(matrix.columns.3.x, matrix.columns.3.y, matrix.columns.3.z)
        let axis = SIMD3(matrix.columns.2.x, matrix.columns.2.y, matrix.columns.2.z)
        let distance = simd_length(position), axisLength = simd_length(axis)
        guard distance.isFinite, axisLength.isFinite, distance > 0, axisLength > 0, position.z < 0 else { return .searching }
        if distance < 0.25 { return .moveFarther }
        if distance > 0.80 { return .moveCloser }
        let band = CaptureGuide.band(in: viewport)
        guard abs(center.x - viewport.width / 2) < band.width,
              abs(center.y - viewport.height / 2) < band.height else { return .centerFace }
        let facing = simd_dot(axis / axisLength, -position / distance)
        let angle = acos(Double(max(-1, min(1, facing))))
        let dx = up.x - center.x, dy = center.y - up.y
        guard hypot(dx, dy) > 0.001, angle < 0.30, abs(atan2(dx, dy)) < 0.25 else { return .lookStraight }
        return .holdStill
    }
}

enum CaptureOrientation {
    /// Remove display-space mirroring and recover the physical full-frame quarter rotation.
    static func exifOrientation(displayTransform transform: CGAffineTransform) -> Int32? {
        guard [transform.a, transform.b, transform.c, transform.d, transform.tx, transform.ty].allSatisfy(\.isFinite) else { return nil }
        var a = transform.a, c = transform.c
        let b = transform.b, d = transform.d
        let determinant = a * d - b * c
        guard determinant.isFinite, abs(determinant) > 0.000001 else { return nil }
        if determinant < 0 { a = -a; c = -c }
        let first = hypot(a, b), second = hypot(c, d)
        guard first > 0, second > 0, abs((a * c + b * d) / (first * second)) < 0.001 else { return nil }
        let angle = atan2(b, a), quarter = (angle / (.pi / 2)).rounded()
        guard abs(angle - quarter * (.pi / 2)) < 0.01 else { return nil }
        switch (Int(quarter) % 4 + 4) % 4 {
        case 0: return 1
        case 1: return 6
        case 2: return 3
        default: return 8
        }
    }
}

struct CaptureTiming {
    static let requiredDuration: Double = 8
    static let toleratedInterruption: Double = 0.6
    private(set) var validSeconds: Double = 0
    private var previousTimestamp: Double?
    private var lastValidTimestamp: Double?
    private var wasAligned = false
    private var identity: String?

    mutating func reset() { self = CaptureTiming() }

    /// Returns true when prior samples must be discarded. Invalid intervals never earn time.
    mutating func update(timestamp: Double, aligned: Bool, identity: String?, forceReset: Bool = false) -> Bool {
        let invalidTime = !timestamp.isFinite || timestamp < 0
        let switched = self.identity != nil && identity != nil && self.identity != identity
        let invalidGap = previousTimestamp.map { timestamp <= $0 || timestamp - $0 > Self.toleratedInterruption } ?? false
        let lostValidity = lastValidTimestamp.map { timestamp - $0 > Self.toleratedInterruption } ?? false
        let didReset = forceReset || invalidTime || switched || invalidGap || lostValidity
        if didReset { reset() }
        guard !invalidTime else { return true }
        if aligned {
            if wasAligned, let previousTimestamp {
                validSeconds = min(Self.requiredDuration, validSeconds + timestamp - previousTimestamp)
            }
            lastValidTimestamp = timestamp
            self.identity = identity
        }
        wasAligned = aligned
        previousTimestamp = timestamp
        return didReset
    }
}

enum CaptureFramePolicy {
    static func canCapture(timestamps: [Double], now: Double) -> Bool {
        guard timestamps.count == 3, now.isFinite, now >= 0, timestamps.allSatisfy({ $0.isFinite && $0 >= 0 }),
              timestamps.allSatisfy({ $0 <= now && now - $0 <= 1.5 }) else { return false }
        return zip(timestamps, timestamps.dropFirst()).allSatisfy { pair in pair.1 - pair.0 >= 0.4 }
    }
}
// END VARCO_CAPTURE_HELPERS

// BEGIN VARCO_CAPTURE_IMAGE_HELPER
extension CaptureOrientation {
    static func uprightImage(_ image: CIImage, displayTransform: CGAffineTransform) -> CIImage? {
        guard let orientation = exifOrientation(displayTransform: displayTransform) else { return nil }
        let rotated = image.oriented(forExifOrientation: orientation)
        let extent = rotated.extent
        guard !extent.isEmpty, !extent.isInfinite else { return nil }
        return rotated.transformed(by: CGAffineTransform(translationX: -extent.minX, y: -extent.minY))
    }
}
// END VARCO_CAPTURE_IMAGE_HELPER

/// Presentation attack check on the TrueDepth sensor. It is a deterrent on this phone, not part of
/// the security model: the server only sees an encrypted request and cannot verify it, and a
/// modified client can skip it or inject depth. An infrared projector (DepthFake, IEEE S&P 2023)
/// and 3D masks are out of scope too.
struct FaceDepthSample: Sendable, Equatable {
    /// Spread (10th to 90th percentile) of the depth around the plane that best fits the face, in metres.
    let relief: Double
    /// Correlation between the measured depth and the tracked face shape once the overall curve is
    /// removed: near 1 for a face, near 0 for paper, flat or bent, which curves in one direction only.
    let shape: Double
    /// Share of the face points with a valid depth reading.
    let coverage: Double

    var passes: Bool { relief >= FaceDepth.minimumRelief && shape >= FaceDepth.minimumShape }
}

/// What the depth check saw during one capture, for the outcome details.
struct FaceDepthSummary: Sendable, Equatable {
    let relief: Double
    let shape: Double
    let samples: Int
    let passed: Int
    /// Depth in real distances rather than relative ones (`AVDepthData.Accuracy`).
    let absolute: Bool
    /// Temporally smoothed by the system (`isDepthDataFiltered`).
    let filtered: Bool
    let highQuality: Bool
    /// Projected with the depth map's own calibration rather than the colour camera's.
    let calibrated: Bool
}

/// Depth metadata of the latest TrueDepth frame.
struct FaceDepthSource: Sendable, Equatable {
    var absolute = false, filtered = false, highQuality = false, calibrated = false
}

enum FaceDepth {
    /// A face stands out from the best-fitting plane by centimetres; TrueDepth noise on a face is
    /// about 1 mm RMS, so a print or a screen stays well below this.
    static let minimumRelief: Double = 0.010
    static let minimumShape: Double = 0.5
    /// Below this share of readable points the frame gives no reading: a glossy screen or direct
    /// sunlight leaves holes where the infrared dots should be.
    static let minimumCoverage: Double = 0.6
    /// Share of the readings during a capture that must pass.
    static let passingShare: Double = 0.8
    static let minimumReadings = 5
    /// Without a reading for this long the capture waits instead of skipping the check.
    static let missingAfter: Double = 1.0

    static func source(_ depth: AVDepthData) -> FaceDepthSource {
        FaceDepthSource(absolute: depth.depthDataAccuracy == .absolute, filtered: depth.isDepthDataFiltered,
                        highQuality: depth.depthDataQuality == .high, calibrated: depth.cameraCalibrationData != nil)
    }

    /// One reading, or nil when too little of the face has a valid depth.
    static func measure(face: ARFaceAnchor, frame: ARFrame, depth: AVDepthData) -> FaceDepthSample? {
        let map = depth.converting(toDepthDataType: kCVPixelFormatType_DepthFloat32).depthDataMap
        CVPixelBufferLockBaseAddress(map, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(map, .readOnly) }
        guard let base = CVPixelBufferGetBaseAddress(map) else { return nil }
        let width = CVPixelBufferGetWidth(map), height = CVPixelBufferGetHeight(map)
        let rowBytes = CVPixelBufferGetBytesPerRow(map)
        guard let camera = intrinsics(depth: depth, frame: frame, width: width, height: height) else { return nil }

        // The mesh says where the face is and what shape a face has: ARKit fits one even to a
        // photo, so the measured depth comes from the sensor only.
        let cameraFromWorld = simd_inverse(frame.camera.transform)
        var points: [(u: Double, v: Double, z: Double, expected: Double)] = []
        var projected = 0
        let vertices = face.geometry.vertices
        for index in stride(from: 0, to: vertices.count, by: 6) {
            let local = cameraFromWorld * face.transform * SIMD4(vertices[index], 1)
            let expected = -Double(local.z)
            guard expected > 0.1 else { continue }
            // ARKit camera space looks down -z with y up; the depth map has y down.
            let u = camera.fx * Double(local.x) / expected + camera.cx
            let v = camera.fy * -Double(local.y) / expected + camera.cy
            guard u.isFinite, v.isFinite else { continue }
            let x = Int(u), y = Int(v)
            guard x >= 0, y >= 0, x < width, y < height else { continue }
            projected += 1
            let z = Double(base.advanced(by: y * rowBytes).assumingMemoryBound(to: Float32.self)[x])
            guard z.isFinite, z > 0.1, z < 1.5 else { continue }
            points.append((u, v, z, expected))
        }
        guard projected >= 40 else { return nil }
        let coverage = Double(points.count) / Double(projected)
        guard coverage >= minimumCoverage else { return nil }
        // Edge vertices can land on hair or the background behind the face.
        let offsets = points.map { $0.z - $0.expected }.sorted()
        let offset = offsets[offsets.count / 2]
        points.removeAll { abs($0.z - $0.expected - offset) > 0.04 }
        guard points.count >= 40 else { return nil }

        let x = points.map { ($0.u - camera.cx) / camera.fx }, y = points.map { ($0.v - camera.cy) / camera.fy }
        let measured = points.map(\.z), expected = points.map(\.expected)
        // A tilted print is still a plane.
        let plane = x.indices.map { i -> [Double] in [1, x[i], y[i]] }
        guard let flat = residuals(measured, basis: plane) else { return nil }
        let spread = flat.sorted()
        let relief = spread[spread.count * 9 / 10] - spread[spread.count / 10]
        // A sheet bent around a cylinder or a cone is fitted by a quadric; a face keeps its nose
        // and eye sockets.
        let quadric = x.indices.map { i -> [Double] in [1, x[i], y[i], x[i] * x[i], x[i] * y[i], y[i] * y[i]] }
        guard let found = residuals(measured, basis: quadric),
              let model = residuals(expected, basis: quadric) else { return nil }
        return FaceDepthSample(relief: relief, shape: correlation(found, model), coverage: coverage)
    }

    private static func intrinsics(depth: AVDepthData, frame: ARFrame, width: Int, height: Int)
        -> (fx: Double, fy: Double, cx: Double, cy: Double)? {
        let matrix: simd_float3x3, reference: CGSize
        if let calibration = depth.cameraCalibrationData {
            matrix = calibration.intrinsicMatrix
            reference = calibration.intrinsicMatrixReferenceDimensions
        } else {
            matrix = frame.camera.intrinsics
            reference = frame.camera.imageResolution
        }
        guard reference.width > 0, reference.height > 0 else { return nil }
        // The depth map covers the reference field of view; a different aspect ratio is centred.
        let scale = min(Double(width) / reference.width, Double(height) / reference.height)
        let offsetX = (Double(width) - reference.width * scale) / 2
        let offsetY = (Double(height) - reference.height * scale) / 2
        let fx = Double(matrix[0][0]) * scale, fy = Double(matrix[1][1]) * scale
        guard fx > 0, fy > 0 else { return nil }
        return (fx, fy, Double(matrix[2][0]) * scale + offsetX, Double(matrix[2][1]) * scale + offsetY)
    }

    /// Least-squares residuals of `values` against the columns of `basis`.
    private static func residuals(_ values: [Double], basis: [[Double]]) -> [Double]? {
        guard let columns = basis.first?.count, values.count > columns * 4 else { return nil }
        // Normal equations [AᵀA | Aᵀb], solved by Gaussian elimination with partial pivoting.
        var system = Array(repeating: Array(repeating: 0.0, count: columns + 1), count: columns)
        for (row, value) in zip(basis, values) {
            for i in 0..<columns {
                for j in 0..<columns { system[i][j] += row[i] * row[j] }
                system[i][columns] += row[i] * value
            }
        }
        for pivot in 0..<columns {
            guard let best = (pivot..<columns).max(by: { abs(system[$0][pivot]) < abs(system[$1][pivot]) }),
                  abs(system[best][pivot]) > 1e-12 else { return nil }
            system.swapAt(pivot, best)
            for row in 0..<columns where row != pivot {
                let factor = system[row][pivot] / system[pivot][pivot]
                for column in pivot...columns { system[row][column] -= factor * system[pivot][column] }
            }
        }
        let coefficients = (0..<columns).map { system[$0][columns] / system[$0][$0] }
        return zip(basis, values).map { row, value in
            value - zip(row, coefficients).reduce(0) { $0 + $1.0 * $1.1 }
        }
    }

    private static func correlation(_ a: [Double], _ b: [Double]) -> Double {
        let meanA = a.reduce(0, +) / Double(a.count), meanB = b.reduce(0, +) / Double(b.count)
        var product = 0.0, squaresA = 0.0, squaresB = 0.0
        for (x, y) in zip(a, b) {
            product += (x - meanA) * (y - meanB)
            squaresA += (x - meanA) * (x - meanA)
            squaresB += (y - meanB) * (y - meanB)
        }
        guard squaresA > 0, squaresB > 0 else { return 0 }
        return product / (squaresA * squaresB).squareRoot()
    }
}

struct CaptureProgress: Sendable {
    let fraction: Double
    let message: String
    let facePresent: Bool
    let secondsRemaining: Int?
    let guidance: FaceGuidance
    /// Too little light for a reliable template; a hint, it does not stop the capture.
    let lowLight: Bool
    /// The latest TrueDepth readings (`FaceDepth`), nil without depth data.
    let depth: FaceDepthSample?

    init(fraction: Double, message: String, facePresent: Bool, secondsRemaining: Int? = nil,
         guidance: FaceGuidance = .searching, lowLight: Bool = false, depth: FaceDepthSample? = nil) {
        self.fraction = fraction
        self.message = message
        self.facePresent = facePresent
        self.secondsRemaining = secondsRemaining
        self.guidance = guidance
        self.lowLight = lowLight
        self.depth = depth
    }
}

struct FaceCapture {
    /// Full camera frames, physically upright and unmirrored; only used for local inference.
    let frames: [Data]
    /// The depth check over the capture; nil without a TrueDepth camera.
    var depth: FaceDepthSummary? = nil
}

final class CameraController: NSObject, AVCaptureVideoDataOutputSampleBufferDelegate, ARSessionDelegate, @unchecked Sendable {
    /// Capture after this much stable, aligned time (at most `CaptureTiming.requiredDuration`).
    /// The template uses the last three frames >= 0.4 s apart, so a longer hold adds nothing.
    static let stabilityDuration: Double = 2
    /// ARKit ambient intensity in lumens (1000 is neutral) and APEX brightness on other cameras,
    /// below which the face is too dark for a reliable template.
    static let dimAmbientIntensity: CGFloat = 300
    static let dimBrightnessValue: Double = 0
    var onProgress: (@Sendable (CaptureProgress) -> Void)?
    var onCapture: (@Sendable (FaceCapture) -> Void)?
    var onError: (@Sendable (Error) -> Void)?

    fileprivate let usesARTracking = ARFaceTrackingConfiguration.isSupported
    /// ARKit also tracks faces on devices without TrueDepth (Neural Engine, iOS 14+), where frames
    /// carry no depth: there the depth check does not exist rather than waiting forever.
    private let checksDepth = AVCaptureDevice.default(.builtInTrueDepthCamera, for: .video, position: .front) != nil
    fileprivate let arSession = ARSession()
    fileprivate let session = AVCaptureSession()
    private let queue = DispatchQueue(label: "dev.giorgiobrullo.varco.camera", qos: .userInitiated)
    private let context = CIContext(options: [.cacheIntermediates: false])
    private var configured = false
    private var running = false
    private var armed = false
    private var captureGeneration: UInt64 = 0
    private var minimumARFrameTimestamp: Double?
    private var viewport = CGSize.zero
    /// The interface orientation of the preview's window: the iPad and iPhone Duo rotate.
    private var interfaceOrientation = UIInterfaceOrientation.portrait
    /// The system stopped the camera; frames resume by themselves when it ends.
    private var interrupted = false
    private var videoDevice: AVCaptureDevice?
    private var videoConnection: AVCaptureConnection?
    private var observers: [NSObjectProtocol] = []
    private var lastCheck: Double?
    private var timing = CaptureTiming()
    private var frames: [(time: Double, data: Data)] = []
    private var lastPosition: SIMD3<Float>?
    private var lastFace: CGRect?
    private var diagnosticGuidance: FaceGuidance?
    private var diagnosticPoseReason: String?
    private var diagnosticOrientationLogged = false
    private var depthReadings: [(time: Double, sample: FaceDepthSample)] = []
    private var depthSource = FaceDepthSource()
    private var singleFaceSince: Double?
    private var lowLight = false

    func requestAccessAndStart() async throws {
        let generation = await withCheckedContinuation { (continuation: CheckedContinuation<UInt64, Never>) in
            queue.async {
                self.captureGeneration &+= 1
                self.armed = false
                self.resetAcquisition()
                continuation.resume(returning: self.captureGeneration)
            }
        }
        #if DEBUG && targetEnvironment(simulator)
        if let portrait = SimulatorPortrait.frames() {
            simulateCapture(portrait, generation: generation)
            return
        }
        #endif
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
                guard self.captureGeneration == generation else {
                    continuation.resume(throwing: CancellationError())
                    return
                }
                do {
                    if !self.configured { try self.configure() }
                    self.resetAcquisition()
                    self.armed = true
                    self.startBackend()
                    continuation.resume()
                } catch { continuation.resume(throwing: error) }
            }
        }
    }

    #if DEBUG && targetEnvironment(simulator)
    /// The simulator has no camera: the hold is replayed over a bundled portrait, then the rest
    /// of the path (embedding, encryption, server, decryption) runs unchanged.
    private func simulateCapture(_ frames: [Data], generation: UInt64) {
        let steps = 8
        for step in 0...steps {
            queue.asyncAfter(deadline: .now() + Self.stabilityDuration * Double(step) / Double(steps)) {
                guard self.captureGeneration == generation else { return }
                guard step == steps else {
                    let remaining = Int(ceil(Self.stabilityDuration * Double(steps - step) / Double(steps)))
                    self.onProgress?(CaptureProgress(fraction: Double(step) / Double(steps),
                        message: FaceGuidance.holdStill.message, facePresent: true,
                        secondsRemaining: remaining, guidance: .holdStill))
                    return
                }
                self.captureGeneration &+= 1
                self.onCapture?(FaceCapture(frames: frames))
            }
        }
    }
    #endif

    func stop() {
        queue.async {
            self.captureGeneration &+= 1
            self.armed = false
            self.resetAcquisition()
            self.pauseBackend()
        }
    }

    func pause() { stop() }

    /// A new window size or orientation restarts the hold: the guides and frames changed meaning.
    fileprivate func updateGeometry(_ size: CGSize, orientation: UIInterfaceOrientation) {
        queue.async {
            let orientation = orientation == .unknown ? self.interfaceOrientation : orientation
            guard size != self.viewport || orientation != self.interfaceOrientation else { return }
            let changed = self.viewport != .zero
            self.viewport = size
            self.interfaceOrientation = orientation
            if changed { self.resetAcquisition() }
        }
    }

    /// The angle that keeps the data output upright as on screen, from the rotation coordinator.
    fileprivate func updateCaptureAngle(_ angle: CGFloat) {
        queue.async {
            guard let connection = self.videoConnection, connection.isVideoRotationAngleSupported(angle),
                  connection.videoRotationAngle != angle else { return }
            connection.videoRotationAngle = angle
            self.resetAcquisition()
        }
    }

    fileprivate var frontCamera: AVCaptureDevice? { videoDevice }
    fileprivate func previewFailed() { queue.async { self.captureFailed(ClientFailure.cameraUnavailable) } }

    private func configure() throws {
        if usesARTracking {
            arSession.delegate = self
            arSession.delegateQueue = queue
        } else {
            guard let camera = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .front) else {
                throw ClientFailure.cameraUnavailable
            }
            let input = try AVCaptureDeviceInput(device: camera)
            videoDevice = camera
            observeInterruptions()
            session.beginConfiguration()
            defer { session.commitConfiguration() }
            session.sessionPreset = .hd1280x720
            guard session.canAddInput(input) else { throw ClientFailure.cameraUnavailable }
            session.addInput(input)
            let output = AVCaptureVideoDataOutput()
            output.alwaysDiscardsLateVideoFrames = true
            output.videoSettings = [kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA]
            output.setSampleBufferDelegate(self, queue: queue)
            guard session.canAddOutput(output) else { throw ClientFailure.cameraUnavailable }
            session.addOutput(output)
            // Portrait until the preview's rotation coordinator reports the interface angle.
            guard let connection = output.connection(with: .video), connection.isVideoRotationAngleSupported(90) else {
                throw ClientFailure.cameraUnavailable
            }
            connection.videoRotationAngle = 90
            videoConnection = connection
            if connection.isVideoMirroringSupported {
                connection.automaticallyAdjustsVideoMirroring = false
                connection.isVideoMirrored = false
            }
        }
        configured = true
        diagnostic("provider=\(usesARTracking ? "arkit" : "vision") depth=\(checksDepth)")
    }

    private func startBackend() {
        if usesARTracking {
            minimumARFrameTimestamp = arSession.currentFrame?.timestamp
            let configuration = ARFaceTrackingConfiguration()
            configuration.maximumNumberOfTrackedFaces = min(3, ARFaceTrackingConfiguration.supportedNumberOfTrackedFaces)
            configuration.isWorldTrackingEnabled = false
            arSession.run(configuration, options: [.resetTracking, .removeExistingAnchors])
        } else if !running { session.startRunning() }
        running = true
    }

    private func pauseBackend() {
        if usesARTracking { arSession.pause() }
        else if session.isRunning { session.stopRunning() }
        running = false
    }

    func session(_ session: ARSession, didUpdate frame: ARFrame) {
        guard usesARTracking, armed, !interrupted,
              minimumARFrameTimestamp.map({ frame.timestamp > $0 }) ?? true else { return }
        let faces = frame.anchors.compactMap { $0 as? ARFaceAnchor }.filter(\.isTracked)
        // Depth arrives on fewer frames than colour, so it is read before the check throttle.
        if faces.count == 1 {
            if singleFaceSince == nil { singleFaceSince = frame.timestamp }
            if let depth = frame.capturedDepthData, let face = faces.first {
                depthSource = FaceDepth.source(depth)
                if let sample = FaceDepth.measure(face: face, frame: frame, depth: depth) {
                    depthReadings.append((frame.timestamp, sample))
                }
            }
        } else {
            singleFaceSince = nil
            depthReadings.removeAll()
        }
        depthReadings.removeAll { frame.timestamp - $0.time > Self.stabilityDuration + 1 }
        guard readyToCheck(frame.timestamp) else { return }
        lowLight = (frame.lightEstimate?.ambientIntensity).map { $0 < Self.dimAmbientIntensity } ?? false
        guard viewport.width > 0, viewport.height > 0 else {
            resetAcquisition()
            emit(.searching, present: !faces.isEmpty)
            return
        }
        guard faces.count == 1, let face = faces.first else {
            accept(frame.capturedImage, timestamp: frame.timestamp,
                   guidance: faces.isEmpty ? .searching : .multipleFaces, identity: nil, forceReset: true)
            return
        }
        let world = face.transform.columns.3, worldUp = face.transform.columns.1
        let position = SIMD3(world.x, world.y, world.z)
        let upPosition = position + SIMD3(worldUp.x, worldUp.y, worldUp.z) * 0.04
        let orientation = interfaceOrientation
        let center = frame.camera.projectPoint(position, orientation: orientation, viewportSize: viewport)
        let up = frame.camera.projectPoint(upPosition, orientation: orientation, viewportSize: viewport)
        let relative = frame.camera.viewMatrix(for: orientation) * face.transform
        var guidance = ARFacePositionGuide.guidance(faceCount: 1, cameraFromFace: relative,
                                                    center: center, up: up, viewport: viewport)
        diagnosePose(relative, guidance: guidance)
        let translation = relative.columns.3
        let current = SIMD3(translation.x, translation.y, translation.z)
        if guidance.isAligned, let previous = lastPosition, simd_distance(current, previous) > 0.025 { guidance = .movement }
        // Without readings the capture waits: skipping the check would let a glossy screen through.
        if checksDepth, guidance.isAligned, let verdict = depthVerdict(at: frame.timestamp) { guidance = verdict }
        lastPosition = current
        let width = CVPixelBufferGetWidth(frame.capturedImage), height = CVPixelBufferGetHeight(frame.capturedImage)
        // Frames are kept upright as the person sees them on screen.
        let native = orientation.isLandscape ? CGSize(width: max(width, height), height: min(width, height))
                                             : CGSize(width: min(width, height), height: max(width, height))
        let transform = frame.displayTransform(for: orientation, viewportSize: native)
        accept(frame.capturedImage, timestamp: frame.timestamp, guidance: guidance,
               identity: face.identifier.uuidString, displayTransform: transform)
    }

    func session(_ session: ARSession, didFailWithError error: Error) {
        guard armed else { return }
        captureFailed(error)
    }

    func sessionWasInterrupted(_ session: ARSession) {
        guard armed else { return }
        pauseForInterruption()
    }

    func sessionInterruptionEnded(_ session: ARSession) {
        interrupted = false
    }

    /// HIG (Camera): an interruption pauses the capture and says why, instead of failing it.
    private func pauseForInterruption() {
        resetAcquisition()
        interrupted = true
        emit(.cameraPaused, present: false)
    }

    private func observeInterruptions() {
        let center = NotificationCenter.default
        observers.append(center.addObserver(forName: AVCaptureSession.wasInterruptedNotification, object: session,
                                            queue: nil) { [weak self] _ in
            self?.queue.async { if self?.armed == true { self?.pauseForInterruption() } }
        })
        observers.append(center.addObserver(forName: AVCaptureSession.interruptionEndedNotification, object: session,
                                            queue: nil) { [weak self] _ in
            self?.queue.async { self?.interrupted = false }
        })
        observers.append(center.addObserver(forName: AVCaptureSession.runtimeErrorNotification, object: session,
                                            queue: nil) { [weak self] _ in
            self?.queue.async { if self?.armed == true { self?.captureFailed(ClientFailure.cameraUnavailable) } }
        })
    }

    func captureOutput(_ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer,
                       from connection: AVCaptureConnection) {
        let timestamp = CMSampleBufferGetPresentationTimeStamp(sampleBuffer).seconds
        guard !usesARTracking, armed, !interrupted, let buffer = CMSampleBufferGetImageBuffer(sampleBuffer),
              readyToCheck(timestamp) else { return }
        guard viewport.width > 0, viewport.height > 0 else { resetAcquisition(); return }
        if let exif = CMGetAttachment(sampleBuffer, key: kCGImagePropertyExifDictionary, attachmentModeOut: nil) as? [String: Any],
           let brightness = exif[kCGImagePropertyExifBrightnessValue as String] as? Double {
            lowLight = brightness < Self.dimBrightnessValue
        }
        do {
            let request = VNDetectFaceLandmarksRequest()
            try VNImageRequestHandler(cvPixelBuffer: buffer, orientation: .up).perform([request])
            let observations = request.results ?? []
            guard observations.count == 1, let face = observations.first else {
                accept(buffer, timestamp: timestamp, guidance: observations.isEmpty ? .searching : .multipleFaces,
                       identity: nil, forceReset: true)
                return
            }
            let imageSize = CGSize(width: CVPixelBufferGetWidth(buffer), height: CVPixelBufferGetHeight(buffer))
            let box = previewBox(face.boundingBox, imageSize: imageSize)
            let roll = eyeRoll(face, imageSize: imageSize)
            var guidance = FacePositionGuide.guidance(faceCount: 1, box: box, yaw: face.yaw?.doubleValue, roll: roll,
                                                      viewport: viewport)
            if let pitch = face.pitch?.doubleValue, !pitch.isFinite || abs(pitch) >= 0.25 { guidance = .lookStraight }
            if guidance.isAligned, let previous = lastFace {
                let motion = hypot(box.midX - previous.midX, box.midY - previous.midY)
                if motion > 0.027 || abs(box.width - previous.width) / max(previous.width, 0.01) > 0.13 { guidance = .movement }
            }
            lastFace = box
            accept(buffer, timestamp: timestamp, guidance: guidance, identity: "vision-single")
        } catch { captureFailed(error) }
    }

    private func previewBox(_ box: CGRect, imageSize: CGSize) -> CGRect {
        let scale = max(viewport.width / imageSize.width, viewport.height / imageSize.height)
        let dx = (imageSize.width * scale - viewport.width) / 2, dy = (imageSize.height * scale - viewport.height) / 2
        let left = box.minX * imageSize.width * scale - dx, top = (1 - box.maxY) * imageSize.height * scale - dy
        let width = box.width * imageSize.width * scale, height = box.height * imageSize.height * scale
        return CGRect(x: (viewport.width - left - width) / viewport.width,
                      y: 1 - (top + height) / viewport.height, width: width / viewport.width, height: height / viewport.height)
    }

    private func eyeRoll(_ face: VNFaceObservation, imageSize: CGSize) -> Double? {
        func center(_ region: VNFaceLandmarkRegion2D?) -> CGPoint? {
            guard let region, region.pointCount > 0 else { return nil }
            let points = region.normalizedPoints
            let x = points.reduce(CGFloat.zero) { $0 + $1.x } / CGFloat(points.count)
            let y = points.reduce(CGFloat.zero) { $0 + $1.y } / CGFloat(points.count)
            return CGPoint(x: x * face.boundingBox.width * imageSize.width, y: y * face.boundingBox.height * imageSize.height)
        }
        guard let left = center(face.landmarks?.leftEye), let right = center(face.landmarks?.rightEye),
              hypot(right.x - left.x, right.y - left.y) > 1 else { return nil }
        var angle = atan2(Double(right.y - left.y), Double(right.x - left.x))
        if angle > .pi / 2 { angle -= .pi }
        if angle < -.pi / 2 { angle += .pi }
        return angle
    }

    private func readyToCheck(_ timestamp: Double) -> Bool {
        guard timestamp.isFinite else { return false }
        if let lastCheck, timestamp > lastCheck, timestamp - lastCheck < 0.2 { return false }
        lastCheck = timestamp
        return true
    }

    private func accept(_ buffer: CVPixelBuffer, timestamp: Double, guidance: FaceGuidance,
                        identity: String?, forceReset: Bool = false, displayTransform: CGAffineTransform? = nil) {
        var effectiveGuidance = guidance
        var effectiveReset = forceReset
        var sample: CGImage?
        var prospectiveTiming = timing
        let willReset = prospectiveTiming.update(timestamp: timestamp, aligned: guidance.isAligned,
                                                identity: identity, forceReset: forceReset)
        let sampleDue = guidance.isAligned && (willReset || (frames.last.map({ timestamp - $0.time >= 0.4 }) ?? true))
        if usesARTracking && sampleDue {
            guard let image = sampleImage(buffer, displayTransform: displayTransform) else {
                captureFailed(ClientFailure.transport("Le immagini della fotocamera non sono valide. Riprova l’acquisizione."))
                return
            }
            do {
                let request = VNDetectFaceRectanglesRequest()
                try VNImageRequestHandler(cgImage: image, orientation: .up).perform([request])
                let count = request.results?.count ?? 0
                if count != 1 {
                    effectiveGuidance = count == 0 ? .searching : .multipleFaces
                    effectiveReset = count > 1
                } else { sample = image }
            } catch { captureFailed(error); return }
        }
        let reset = timing.update(timestamp: timestamp, aligned: effectiveGuidance.isAligned,
                                  identity: identity, forceReset: effectiveReset)
        if reset { frames.removeAll(keepingCapacity: false); lastPosition = nil; lastFace = nil }
        frames.removeAll { timestamp - $0.time > 1.5 }
        guard effectiveGuidance.isAligned else { emit(effectiveGuidance, present: effectiveGuidance != .searching); return }
        if frames.last.map({ timestamp - $0.time >= 0.4 }) ?? true {
            guard let image = sample ?? sampleImage(buffer, displayTransform: displayTransform),
                  let data = pngData(image) else {
                captureFailed(ClientFailure.transport("Le immagini della fotocamera non sono valide. Riprova l’acquisizione."))
                return
            }
            frames.append((timestamp, data))
            if frames.count > 3 { frames.removeFirst(frames.count - 3) }
        }
        emit(effectiveGuidance, present: true)
        if timing.validSeconds >= Self.stabilityDuration,
           CaptureFramePolicy.canCapture(timestamps: frames.map(\.time), now: timestamp) {
            // The whole aligned stretch must pass, not only the last readings.
            let summary = usesARTracking && checksDepth ? depthSummary(since: timestamp - timing.validSeconds - 0.1) : nil
            if usesARTracking && checksDepth {
                guard let summary, summary.samples >= FaceDepth.minimumReadings else {
                    rejectCapture(.depthMissing)
                    return
                }
                guard Double(summary.passed) >= Double(summary.samples) * FaceDepth.passingShare else {
                    rejectCapture(.flatImage)
                    return
                }
            }
            let capture = FaceCapture(frames: frames.map(\.data), depth: summary)
            let generation = captureGeneration
            armed = false
            resetAcquisition()
            diagnostic("captured=\(capture.frames.count) depth=\(capture.depth.map { String(format: "%.1fmm shape=%.2f %d/%d", $0.relief * 1000, $0.shape, $0.passed, $0.samples) } ?? "none")")
            queue.async {
                guard self.captureGeneration == generation, !self.armed else { return }
                self.pauseBackend()
                self.onCapture?(capture)
            }
        }
    }

    private func sampleImage(_ buffer: CVPixelBuffer, displayTransform: CGAffineTransform?) -> CGImage? {
        var image = CIImage(cvPixelBuffer: buffer)
        if let displayTransform {
            guard let upright = CaptureOrientation.uprightImage(image, displayTransform: displayTransform),
                  let orientation = CaptureOrientation.exifOrientation(displayTransform: displayTransform) else { return nil }
            image = upright
            if !diagnosticOrientationLogged { diagnostic("orientation=\(orientation)"); diagnosticOrientationLogged = true }
        } else if !diagnosticOrientationLogged {
            diagnostic("orientation=1 provider=vision physicalRotation=90")
            diagnosticOrientationLogged = true
        }
        return context.createCGImage(image, from: image.extent)
    }

    private func pngData(_ image: CGImage) -> Data? {
        let data = NSMutableData()
        guard let destination = CGImageDestinationCreateWithData(data, "public.png" as CFString, 1, nil) else { return nil }
        CGImageDestinationAddImage(destination, image, nil)
        guard CGImageDestinationFinalize(destination) else { return nil }
        return data as Data
    }

    private func captureFailed(_ error: Error) {
        let generation = captureGeneration
        armed = false
        resetAcquisition()
        queue.async {
            guard self.captureGeneration == generation, !self.armed else { return }
            self.pauseBackend()
            self.onError?(error)
        }
    }

    /// Guidance that replaces «Non muoviti» while the depth check fails, nil while it passes or
    /// is still collecting its first readings.
    private func depthVerdict(at time: Double) -> FaceGuidance? {
        let recent = depthReadings.filter { time - $0.time <= 1.5 }
        guard recent.count >= 3 else {
            return singleFaceSince.map { time - $0 > FaceDepth.missingAfter } == true ? .depthMissing : nil
        }
        return recent.filter(\.sample.passes).count * 2 >= recent.count ? nil : .flatImage
    }

    /// Median readings for the live details, over the last 1.5 s.
    private func liveDepth(at time: Double?) -> FaceDepthSample? {
        guard let time else { return nil }
        let recent = depthReadings.filter { time - $0.time <= 1.5 }.map(\.sample)
        guard recent.count >= 3 else { return nil }
        func median(_ values: [Double]) -> Double { values.sorted()[values.count / 2] }
        return FaceDepthSample(relief: median(recent.map(\.relief)), shape: median(recent.map(\.shape)),
                               coverage: median(recent.map(\.coverage)))
    }

    private func depthSummary(since start: Double) -> FaceDepthSummary? {
        let samples = depthReadings.filter { $0.time >= start }.map(\.sample)
        guard !samples.isEmpty else { return nil }
        func median(_ values: [Double]) -> Double { values.sorted()[values.count / 2] }
        return FaceDepthSummary(relief: median(samples.map(\.relief)), shape: median(samples.map(\.shape)),
                                samples: samples.count, passed: samples.filter(\.passes).count,
                                absolute: depthSource.absolute, filtered: depthSource.filtered,
                                highQuality: depthSource.highQuality, calibrated: depthSource.calibrated)
    }

    /// Restart the hold: the aligned stretch did not pass the depth check as a whole.
    private func rejectCapture(_ guidance: FaceGuidance) {
        diagnostic("capture rejected: \(guidance)")
        timing.reset()
        frames.removeAll(keepingCapacity: false)
        lastPosition = nil
        emit(guidance, present: true)
    }

    private func resetAcquisition() {
        interrupted = false
        depthReadings.removeAll()
        singleFaceSince = nil
        lowLight = false
        timing.reset()
        lastCheck = nil
        lastPosition = nil
        lastFace = nil
        frames.removeAll(keepingCapacity: false)
    }

    private func emit(_ guidance: FaceGuidance, present: Bool) {
        if diagnosticGuidance != guidance { diagnostic("guidance=\(guidance)"); diagnosticGuidance = guidance }
        let fraction = min(1, timing.validSeconds / Self.stabilityDuration)
        let remaining = present ? max(0, Int(ceil(Self.stabilityDuration - timing.validSeconds))) : nil
        onProgress?(CaptureProgress(fraction: fraction, message: guidance.message, facePresent: present,
                                    secondsRemaining: remaining, guidance: guidance,
                                    lowLight: present && lowLight, depth: liveDepth(at: depthReadings.last?.time)))
    }

    private func diagnostic(_ message: String) {
        #if DEBUG
        if ProcessInfo.processInfo.environment["VARCO_CAPTURE_DIAGNOSTICS"] == "1" { print("VARCO_CAPTURE \(message)") }
        #endif
    }

    private func diagnosePose(_ transform: simd_float4x4, guidance: FaceGuidance) {
        #if DEBUG
        guard ProcessInfo.processInfo.environment["VARCO_CAPTURE_DIAGNOSTICS"] == "1" else { return }
        let reason: String?
        if guidance == .lookStraight {
            let axis = SIMD3(transform.columns.2.x, transform.columns.2.y, transform.columns.2.z)
            let position = SIMD3(transform.columns.3.x, transform.columns.3.y, transform.columns.3.z)
            reason = simd_dot(axis, -position) <= 0 ? "front-normal-away" : "pose-angle-or-roll"
        } else { reason = nil }
        if let reason, diagnosticPoseReason != reason { diagnostic("reason=\(reason)") }
        diagnosticPoseReason = reason
        #endif
    }
}

struct CameraPreview: UIViewRepresentable {
    let controller: CameraController
    func makeUIView(context: Context) -> PreviewSurface { PreviewSurface(controller: controller) }
    func updateUIView(_ uiView: PreviewSurface, context: Context) {}

    final class PreviewSurface: UIView {
        private let controller: CameraController
        private var arView: ARSCNView?
        private var previewLayer: AVCaptureVideoPreviewLayer?
        private var rotation: PreviewRotation?
        private var geometryObservation: NSKeyValueObservation?

        init(controller: CameraController) {
            self.controller = controller
            super.init(frame: .zero)
            clipsToBounds = true
            #if DEBUG && targetEnvironment(simulator)
            // The simulated capture shows its portrait where the camera image would be.
            if let image = SimulatorPortrait.frames()?.first.flatMap(UIImage.init(data:)) {
                let view = SimulatorPortraitView(image: image)
                view.frame = bounds
                view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
                addSubview(view)
                return
            }
            #endif
            if controller.usesARTracking {
                let view = ARSCNView(frame: .zero)
                view.session = controller.arSession
                view.scene = SCNScene()
                addSubview(view)
                arView = view
            } else {
                let preview = AVCaptureVideoPreviewLayer(session: controller.session)
                preview.videoGravity = .resizeAspectFill
                layer.addSublayer(preview)
                previewLayer = preview
                guard let connection = preview.connection, let device = controller.frontCamera else {
                    controller.previewFailed()
                    return
                }
                if connection.isVideoMirroringSupported {
                    connection.automaticallyAdjustsVideoMirroring = false
                    connection.isVideoMirrored = true
                }
                // The data output follows the preview, so what Vision sees is what the screen shows.
                rotation = PreviewRotation(device: device, layer: preview) { [weak controller] angle in
                    controller?.updateCaptureAngle(angle)
                }
            }
        }

        required init?(coder: NSCoder) { fatalError("init(coder:) is unavailable") }

        override func didMoveToWindow() {
            super.didMoveToWindow()
            // The iPad and iPhone Duo rotate, resize and fold; a half turn keeps the same bounds.
            geometryObservation = window?.windowScene?.observe(\.effectiveGeometry, options: [.new]) { [weak self] _, _ in
                Task { @MainActor in self?.reportGeometry() }
            }
            reportGeometry()
        }

        override func layoutSubviews() {
            super.layoutSubviews()
            arView?.frame = bounds
            previewLayer?.frame = bounds
            reportGeometry()
        }

        private func reportGeometry() {
            controller.updateGeometry(bounds.size,
                                      orientation: window?.windowScene?.effectiveGeometry.interfaceOrientation ?? .portrait)
        }
    }
}

/// Keeps a camera preview turned with the interface (iPad, iPhone Duo, any window size) through
/// `AVCaptureDevice.RotationCoordinator` instead of a fixed angle, and reports the angle so a data
/// output can follow it.
@MainActor final class PreviewRotation {
    private let coordinator: AVCaptureDevice.RotationCoordinator
    private weak var layer: AVCaptureVideoPreviewLayer?
    private var observation: NSKeyValueObservation?
    private let onChange: (CGFloat) -> Void

    init(device: AVCaptureDevice, layer: AVCaptureVideoPreviewLayer, onChange: @escaping (CGFloat) -> Void = { _ in }) {
        coordinator = AVCaptureDevice.RotationCoordinator(device: device, previewLayer: layer)
        self.layer = layer
        self.onChange = onChange
        observation = coordinator.observe(\.videoRotationAngleForHorizonLevelPreview, options: [.new]) { [weak self] _, _ in
            Task { @MainActor in self?.apply() }
        }
        apply()
    }

    /// Also called once the layer has a connection, which can arrive after the coordinator.
    func apply() {
        let angle = coordinator.videoRotationAngleForHorizonLevelPreview
        if let connection = layer?.connection, connection.isVideoRotationAngleSupported(angle) {
            connection.videoRotationAngle = angle
        }
        onChange(angle)
    }
}

#if DEBUG && targetEnvironment(simulator)
/// `VARCO_SIMULATOR_PORTRAIT`: the identity id of a bundled public portrait (or a file path),
/// used as the three capture frames in the simulator, for screenshots.
enum SimulatorPortrait {
    static func frames() -> [Data]? {
        guard let value = ProcessInfo.processInfo.environment["VARCO_SIMULATOR_PORTRAIT"], !value.isEmpty else { return nil }
        let url = value.hasPrefix("/") ? URL(fileURLWithPath: value)
            : Bundle.main.url(forResource: value, withExtension: "jpg", subdirectory: "Portraits")
        guard let url, let data = try? Data(contentsOf: url) else { return nil }
        return Array(repeating: data, count: 3)
    }
}

/// Shows the simulator portrait the way a phone held at the right distance would: the face found
/// by Vision is scaled and moved into the capture oval.
final class SimulatorPortraitView: UIView {
    private let imageView: UIImageView
    private let backdrop: UIImageView
    private let fade = CAGradientLayer()
    private let fadeVertical = CAGradientLayer()
    private let face: CGRect?

    init(image: UIImage) {
        imageView = UIImageView(image: image)
        // Where the portrait does not reach the edges, a strongly blurred copy fills the frame and
        // the portrait's own edges fade into it.
        backdrop = UIImageView(image: Self.blurred(image) ?? image)
        backdrop.contentMode = .scaleAspectFill
        backdrop.alpha = 0.6
        face = Self.faceRect(in: image)
        super.init(frame: .zero)
        backgroundColor = .black
        clipsToBounds = true
        addSubview(backdrop)
        addSubview(imageView)
        let clear = UIColor.clear.cgColor, opaque = UIColor.black.cgColor
        fade.colors = [clear, opaque, opaque, clear]
        fade.locations = [0, 0.12, 0.88, 1]
        fade.startPoint = CGPoint(x: 0, y: 0.5)
        fade.endPoint = CGPoint(x: 1, y: 0.5)
        fadeVertical.colors = [clear, opaque, opaque, clear]
        fadeVertical.locations = [0, 0.1, 0.9, 1]
        fade.mask = fadeVertical
        imageView.layer.mask = fade
    }

    private static func blurred(_ image: UIImage) -> UIImage? {
        guard let input = CIImage(image: image) else { return nil }
        let output = input.clampedToExtent().applyingGaussianBlur(sigma: 40).cropped(to: input.extent)
        guard let cgImage = CIContext().createCGImage(output, from: input.extent) else { return nil }
        return UIImage(cgImage: cgImage)
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) is not used") }

    override func layoutSubviews() {
        super.layoutSubviews()
        guard let image = imageView.image, image.size.width > 0, image.size.height > 0,
              bounds.width > 0, bounds.height > 0 else { return }
        backdrop.frame = bounds
        let fill = max(bounds.width / image.size.width, bounds.height / image.size.height)
        guard let face else {
            let size = CGSize(width: image.size.width * fill, height: image.size.height * fill)
            imageView.frame = CGRect(x: (bounds.width - size.width) / 2, y: (bounds.height - size.height) / 2,
                                     width: size.width, height: size.height)
            return
        }
        // Vision's face box runs from the brows to the chin; at about 70% of the oval height the
        // whole head sits inside the guide.
        let oval = CaptureGuide.oval(in: bounds.size)
        let scale = oval.height * 0.7 / (face.height * image.size.height)
        let size = CGSize(width: image.size.width * scale, height: image.size.height * scale)
        let centre = CGPoint(x: face.midX * size.width, y: face.midY * size.height)
        imageView.frame = CGRect(x: oval.midX - centre.x, y: oval.midY - centre.y, width: size.width, height: size.height)
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        fade.frame = imageView.bounds
        fadeVertical.frame = imageView.bounds
        CATransaction.commit()
    }

    /// The largest face, normalised with the origin at the top left of the image. The simulator
    /// has no Neural Engine, so Vision runs on the CPU; a head-and-shoulders portrait is assumed
    /// when it still finds nothing.
    private static func faceRect(in image: UIImage) -> CGRect? {
        guard let cgImage = image.cgImage else { return nil }
        let request = VNDetectFaceRectanglesRequest()
        if let cpu = MLComputeDevice.allComputeDevices.first(where: { if case .cpu = $0 { return true } else { return false } }) {
            try? request.setComputeDevice(cpu, for: .main)
        }
        try? VNImageRequestHandler(cgImage: cgImage, orientation: .up).perform([request])
        if let box = request.results?.max(by: { $0.boundingBox.width < $1.boundingBox.width })?.boundingBox {
            return CGRect(x: box.minX, y: 1 - box.maxY, width: box.width, height: box.height)
        }
        print("SimulatorPortraitView: Vision found no face, using the portrait default")
        return CGRect(x: 0.28, y: 0.2, width: 0.44, height: 0.44)
    }
}
#endif
