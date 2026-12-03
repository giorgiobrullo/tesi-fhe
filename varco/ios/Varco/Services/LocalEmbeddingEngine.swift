import CoreGraphics
import CryptoKit
import Foundation
import ImageIO

#if canImport(onnxruntime_objc)
import onnxruntime_objc
#elseif canImport(OnnxRuntimeBindings)
import OnnxRuntimeBindings
#endif

struct ModelManifest: Decodable {
    struct Asset: Decodable {
        let filename: String
        let sha256: String
        let bytes: Int
        let inputName: String
        let inputShape: [Int]
        let outputNames: [String]
    }
    struct Alignment: Decodable { let targetLandmarks: [[Double]] }

    let schemaVersion: Int
    let pipelineId: String
    let embeddingDimension: Int
    let scale: Double
    let qMax: Int
    let frameCount: Int
    let detector: Asset
    let recognition: Asset
    let alignment: Alignment

    static let pipeline = "insightface-buffalo-s160-glintr100-rgb112-f32-l2mean-q3-v1"
    static let detectorHash = "5e4447f50245bbd7966bd6c0fa52938c61474a04ec7def48753668a9d8b4ea3a"
    static let recognitionHash = "4ab1d6435d639628a6f3e5008dd4f929edf4c4124b1a7169e1048f9fef534cdf"

    static func load(at directory: URL) throws -> ModelManifest {
        let handle = try FileHandle(forReadingFrom: directory.appendingPathComponent("manifest.json"))
        defer { try? handle.close() }
        let data = try handle.read(upToCount: 65_537) ?? Data()
        guard data.count <= 65_536 else { throw ClientFailure.invalidModel("manifest troppo grande") }
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let manifest = try decoder.decode(ModelManifest.self, from: data)
        guard manifest.schemaVersion == 1, manifest.pipelineId == pipeline,
              manifest.embeddingDimension == 512, manifest.frameCount == 3,
              manifest.scale == 0.04098006, manifest.qMax == 3,
              manifest.detector.sha256 == detectorHash,
              manifest.recognition.sha256 == recognitionHash,
              manifest.detector.filename == "assets/detector.onnx",
              manifest.recognition.filename == "assets/recognition.onnx",
              manifest.detector.bytes == 2_524_817,
              manifest.recognition.bytes == 260_665_334,
              manifest.detector.inputName == "input.1",
              manifest.recognition.inputName == "input.1",
              manifest.detector.inputShape == [1, 3, 160, 160],
              manifest.recognition.inputShape == [1, 3, 112, 112],
              manifest.detector.outputNames == ["443", "468", "493", "446", "471", "496", "449", "474", "499"],
              manifest.recognition.outputNames == ["1333"],
              manifest.alignment.targetLandmarks.count == 5,
              manifest.alignment.targetLandmarks.allSatisfy({ $0.count == 2 && $0.allSatisfy(\.isFinite) }) else {
            throw ClientFailure.invalidModel("profilo diverso da quello del prototipo")
        }
        let canonical: [[Double]] = [[38.2946, 51.6963], [73.5318, 51.5014], [56.0252, 71.7366],
                                     [41.5493, 92.3655], [70.7299, 92.2041]]
        guard zip(manifest.alignment.targetLandmarks, canonical).allSatisfy({ actual, expected in
            zip(actual, expected).allSatisfy { Float($0.0) == Float($0.1) }
        }) else { throw ClientFailure.invalidModel("punti di allineamento diversi") }
        for asset in [manifest.detector, manifest.recognition] {
            guard !asset.filename.hasPrefix("/"), !asset.filename.split(separator: "/").contains("..") else {
                throw ClientFailure.invalidModel("percorso non consentito")
            }
        }
        return manifest
    }

    static func validateFiles(at directory: URL) throws {
        let manifest = try load(at: directory)
        for asset in [manifest.detector, manifest.recognition] {
            let url = directory.appendingPathComponent(asset.filename)
            let values = try url.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey, .isSymbolicLinkKey])
            guard values.isRegularFile == true, values.isSymbolicLink != true, values.fileSize == asset.bytes else {
                throw ClientFailure.invalidModel("file mancante o dimensione errata")
            }
            let handle = try FileHandle(forReadingFrom: url)
            defer { try? handle.close() }
            var digest = SHA256()
            // Each chunk is released as soon as it is hashed: without the pool the 1 MB reads of
            // the 260 MB model pile up until the actor's thread drains its autorelease pool.
            var reading = true
            while reading {
                try autoreleasepool {
                    if let chunk = try handle.read(upToCount: 1_048_576), !chunk.isEmpty {
                        digest.update(data: chunk)
                    } else { reading = false }
                }
            }
            let hash = digest.finalize().map { String(format: "%02x", $0) }.joined()
            guard hash == asset.sha256 else { throw ClientFailure.invalidModel("impronta del modello diversa") }
        }
    }
}

struct EmbeddingBatch {
    let raw: [Float]
    let frameCount: UInt32
    let scale: Double
}

actor LocalEmbeddingEngine {
    #if canImport(onnxruntime_objc) || canImport(OnnxRuntimeBindings)
    private var models: ONNXModels?
    #endif
    private var directory: URL?
    private var manifest: ModelManifest?

    func validate(directory: URL) throws {
        try ModelManifest.validateFiles(at: directory)
    }

    func load(directory: URL) throws {
        try ModelManifest.validateFiles(at: directory)
        let manifest = try ModelManifest.load(at: directory)
        #if canImport(onnxruntime_objc) || canImport(OnnxRuntimeBindings)
        let runtime = try ONNXModels(directory: directory, manifest: manifest)
        models = runtime
        self.directory = directory
        self.manifest = manifest
        #else
        throw ClientFailure.invalidModel("ONNX Runtime non è incluso nella compilazione")
        #endif
    }

    func embed(_ frames: [Data]) throws -> EmbeddingBatch {
        guard let manifest, frames.count == manifest.frameCount else { throw ClientFailure.modelsMissing }
        #if canImport(onnxruntime_objc) || canImport(OnnxRuntimeBindings)
        guard let models else { throw ClientFailure.modelsMissing }
        var output: [Float] = []
        output.reserveCapacity(frames.count * 512)
        for frame in frames {
            try Task.checkCancellation()
            let image = try RGBImage(encoded: frame)
            let raw = try models.embedding(image, manifest: manifest)
            guard raw.count == 512, raw.allSatisfy(\.isFinite) else { throw ClientFailure.invalidModel("output non valido") }
            output.append(contentsOf: raw)
        }
        return EmbeddingBatch(raw: output, frameCount: UInt32(frames.count), scale: manifest.scale)
        #else
        throw ClientFailure.modelsMissing
        #endif
    }

    func unload() {
        #if canImport(onnxruntime_objc) || canImport(OnnxRuntimeBindings)
        models = nil
        #endif
        directory = nil
        manifest = nil
    }
}

#if canImport(onnxruntime_objc) || canImport(OnnxRuntimeBindings)
private final class ONNXModels {
    private let environment: ORTEnv
    private let detector: ORTSession
    private let recognition: ORTSession

    init(directory: URL, manifest: ModelManifest) throws {
        environment = try ORTEnv(loggingLevel: .error)
        let options = try ORTSessionOptions()
        try options.setIntraOpNumThreads(1)
        detector = try ORTSession(env: environment,
            modelPath: directory.appendingPathComponent(manifest.detector.filename).path, sessionOptions: options)
        recognition = try ORTSession(env: environment,
            modelPath: directory.appendingPathComponent(manifest.recognition.filename).path, sessionOptions: options)
    }

    func embedding(_ image: RGBImage, manifest: ModelManifest) throws -> [Float] {
        let prepared = image.detectorTensor()
        let tensor = try value(prepared.values, shape: [1, 3, 160, 160])
        let detected = try detector.run(withInputs: [manifest.detector.inputName: tensor],
            outputNames: Set(manifest.detector.outputNames), runOptions: nil)
        var candidates: [Detection] = []
        for (level, stride) in [8, 16, 32].enumerated() {
            let scores = try floats(detected[manifest.detector.outputNames[level]])
            let boxes = try floats(detected[manifest.detector.outputNames[level + 3]])
            let points = try floats(detected[manifest.detector.outputNames[level + 6]])
            let cells = 160 / stride
            let rows = cells * cells * 2
            guard scores.count == rows, boxes.count == rows * 4, points.count == rows * 10 else {
                throw ClientFailure.invalidModel("dimensioni del detector inattese")
            }
            for i in 0..<rows where scores[i] >= 0.5 {
                let cell = i / 2
                let cx = Float((cell % cells) * stride), cy = Float((cell / cells) * stride)
                // Match the float32 array arithmetic of InsightFace SCRFD:
                // multiply distances, add/subtract the anchor, then divide by det_scale.
                let factor = Float(stride), coordinateScale = Float(prepared.scale)
                let x1 = (cx - boxes[i * 4] * factor) / coordinateScale
                let y1 = (cy - boxes[i * 4 + 1] * factor) / coordinateScale
                let x2 = (cx + boxes[i * 4 + 2] * factor) / coordinateScale
                let y2 = (cy + boxes[i * 4 + 3] * factor) / coordinateScale
                let landmarks = (0..<5).map { point in
                    CGPoint(x: Double((cx + points[i * 10 + point * 2] * factor) / coordinateScale),
                            y: Double((cy + points[i * 10 + point * 2 + 1] * factor) / coordinateScale))
                }
                if x2 > x1, y2 > y1, [x1, y1, x2, y2].allSatisfy(\.isFinite) {
                    candidates.append(Detection(box: [x1, y1, x2, y2], landmarks: landmarks, score: scores[i]))
                }
            }
        }
        let kept = nonMaximumSuppression(candidates)
        guard var face = kept.first else { throw ClientFailure.noFace }
        for candidate in kept.dropFirst() where candidate.area > face.area { face = candidate }
        let crop = try image.aligned(landmarks: face.landmarks, target: manifest.alignment.targetLandmarks)
        let recognitionInput = try value(crop.recognitionTensor(), shape: [1, 3, 112, 112])
        let output = try recognition.run(withInputs: [manifest.recognition.inputName: recognitionInput],
            outputNames: Set(manifest.recognition.outputNames), runOptions: nil)
        return try floats(output[manifest.recognition.outputNames[0]])
    }

    private func value(_ values: [Float], shape: [NSNumber]) throws -> ORTValue {
        let data = values.withUnsafeBytes { NSMutableData(bytes: $0.baseAddress!, length: $0.count) }
        return try ORTValue(tensorData: data, elementType: .float, shape: shape)
    }

    private func floats(_ value: ORTValue?) throws -> [Float] {
        guard let value else { throw ClientFailure.invalidModel("output mancante") }
        let bytes = try value.tensorData()
        guard bytes.length % MemoryLayout<Float>.stride == 0 else { throw ClientFailure.invalidModel("output non float32") }
        let result = Array(UnsafeBufferPointer(start: bytes.bytes.assumingMemoryBound(to: Float.self),
            count: bytes.length / MemoryLayout<Float>.stride))
        guard result.allSatisfy(\.isFinite) else { throw ClientFailure.invalidModel("output non finito") }
        return result
    }
}

private struct Detection {
    let box: [Float]
    let landmarks: [CGPoint]
    let score: Float
    var area: Float { (box[2] - box[0]) * (box[3] - box[1]) }
}

private func nonMaximumSuppression(_ candidates: [Detection]) -> [Detection] {
    var ordered = candidates.enumerated().sorted {
        $0.element.score == $1.element.score ? $0.offset < $1.offset : $0.element.score > $1.element.score
    }.map(\.element)
    var output: [Detection] = []
    while !ordered.isEmpty {
        let selected = ordered.removeFirst()
        output.append(selected)
        ordered.removeAll { other in
            let width = max(0, min(selected.box[2], other.box[2]) - max(selected.box[0], other.box[0]) + 1)
            let height = max(0, min(selected.box[3], other.box[3]) - max(selected.box[1], other.box[1]) + 1)
            let intersection = width * height
            let areaA = (selected.box[2] - selected.box[0] + 1) * (selected.box[3] - selected.box[1] + 1)
            let areaB = (other.box[2] - other.box[0] + 1) * (other.box[3] - other.box[1] + 1)
            return intersection / max(1e-12, areaA + areaB - intersection) > 0.4
        }
    }
    return output
}
#endif
