// Parity harness for the app's embedding chain. Test-only: this file is not in the Xcode project.
//
// Every item goes through the app's own path, unchanged: LocalEmbeddingEngine.load/embed (SCRFD at
// 160x160, ImagePreprocessing alignment, glintr100 via ONNX Runtime) and then the UniFFI
// `quantizeEmbeddings` of the Rust client, exactly as AccessModel does for an enrollment. A single
// still image is passed as the three capture frames, as the DEBUG simulator capture does.
//
// To report the intermediate values (detector box and landmarks, aligned crop, raw embedding) the
// harness also runs `FrameProbe`, a copy of the private ONNXModels.embedding orchestration that
// keeps its intermediates. It calls the same internal RGBImage routines and its raw embedding is
// checked bit for bit against the engine's output (`matches_engine`), so it cannot drift silently.
import CoreGraphics
import CryptoKit
import Foundation
import OnnxRuntimeBindings

public enum ParityHarness {
    struct Job: Decodable {
        struct Item: Decodable { let id: String; let paths: [String] }
        let models: String
        let output: String
        /// Directory for raw RGB dumps of the aligned crops (and of the decoded images when
        /// `dumpDecoded` is set), for the pixel comparison with the Python chain.
        let dumpDir: String?
        let dumpDecoded: Bool?
        /// Run FrameProbe on every frame; otherwise only when the engine fails on an item.
        let intermediates: Bool
        let workers: Int
        let items: [Item]
    }

    struct FrameRecord: Encodable {
        var path: String
        var sha256: String
        var status = "pending"
        var width: Int?
        var height: Int?
        var detectorScale: Double?
        var candidates: Int?
        var kept: Int?
        var box: [Float]?
        var score: Float?
        var landmarks: [[Double]]?
        var rawB64: String?
        var matchesEngine: Bool?
    }

    struct ItemRecord: Encodable {
        var id: String
        var engineStatus = "pending"
        var engineFrames = 0
        var engineRawB64: [String]?
        var engineRowsIdentical: Bool?
        /// quantizeEmbeddings(engine output, engine frames): the vector the app would send.
        var vector: [Int64]?
        /// quantizeEmbeddings(first engine row, 1), for single-image items.
        var vectorSingle: [Int64]?
        /// quantizeEmbeddings over the frames with a face only (the Python skip policy).
        var vectorDetected: [Int64]?
        var detectedFrames: Int?
        var frames: [FrameRecord] = []
        var seconds = 0.0
    }

    public static func run(jobPath: String) async throws -> String {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let job = try decoder.decode(Job.self, from: Data(contentsOf: URL(fileURLWithPath: jobPath)))
        let output = URL(fileURLWithPath: job.output)
        var done = Set<String>()
        if let existing = try? String(contentsOf: output, encoding: .utf8) {
            for line in existing.split(separator: "\n") {
                if let object = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any],
                   let id = object["id"] as? String { done.insert(id) }
            }
        } else {
            FileManager.default.createFile(atPath: output.path, contents: nil)
        }
        if let dump = job.dumpDir {
            try FileManager.default.createDirectory(atPath: dump, withIntermediateDirectories: true)
        }
        try writeEnvironment(next: output)
        let pending = job.items.filter { !done.contains($0.id) }
        let queue = WorkQueue(pending)
        let writer = try LineWriter(output)
        let models = URL(fileURLWithPath: job.models)
        let started = Date()
        try await withThrowingTaskGroup(of: Int.self) { group in
            for _ in 0..<max(1, job.workers) {
                group.addTask {
                    let engine = LocalEmbeddingEngine()
                    try await engine.load(directory: models)
                    let probe = try FrameProbe(directory: models)
                    var count = 0
                    while let item = await queue.next() {
                        let record = await process(item, job: job, engine: engine, probe: probe)
                        try await writer.write(record)
                        count += 1
                    }
                    return count
                }
            }
            var total = 0
            for try await count in group { total += count }
            _ = total
        }
        return "processed \(pending.count) items (\(done.count) already present) in "
            + String(format: "%.1f s", Date().timeIntervalSince(started))
    }

    static func process(_ item: Job.Item, job: Job, engine: LocalEmbeddingEngine, probe: FrameProbe) async -> ItemRecord {
        let clock = Date()
        var record = ItemRecord(id: item.id)
        let data = item.paths.map { try? Data(contentsOf: URL(fileURLWithPath: $0)) }
        record.frames = zip(item.paths, data).map { path, bytes in
            FrameRecord(path: path, sha256: bytes.map(sha256) ?? "unreadable")
        }
        guard data.allSatisfy({ $0 != nil }) else {
            record.engineStatus = "unreadable"
            return record
        }
        let frames = data.compactMap { $0 }
        // The app always fuses three frames; a still image stands for all three.
        let engineFrames = frames.count == 1 ? Array(repeating: frames[0], count: 3) : frames
        var engineRows: [[Float]] = []
        do {
            let batch = try await engine.embed(engineFrames)
            record.engineFrames = Int(batch.frameCount)
            engineRows = stride(from: 0, to: batch.raw.count, by: 512).map { Array(batch.raw[$0..<$0 + 512]) }
            record.engineRawB64 = engineRows.map(base64)
            record.engineRowsIdentical = engineRows.allSatisfy { bits($0) == bits(engineRows[0]) }
            record.vector = try quantizeEmbeddings(embeddings: batch.raw, frameCount: batch.frameCount, scale: batch.scale)
            if frames.count == 1 {
                record.vectorSingle = try quantizeEmbeddings(embeddings: engineRows[0], frameCount: 1, scale: batch.scale)
            }
            record.engineStatus = "ok"
        } catch {
            record.engineStatus = "error: \(error)"
        }
        if job.intermediates || record.engineStatus != "ok" {
            var detected: [[Float]] = []
            for (index, frame) in frames.enumerated() {
                let prefix = job.dumpDir.map { dir in
                    "\(dir)/\(item.id.replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: ":", with: "_"))_\(index)"
                }
                probe.run(frame, record: &record.frames[index], dumpPrefix: prefix, dumpDecoded: job.dumpDecoded == true)
                if let raw = record.frames[index].rawB64.flatMap(decodeFloats) {
                    detected.append(raw)
                    let engineIndex = frames.count == 1 ? 0 : index
                    if engineIndex < engineRows.count {
                        record.frames[index].matchesEngine = bits(raw) == bits(engineRows[engineIndex])
                    }
                }
            }
            record.detectedFrames = detected.count
            if !detected.isEmpty {
                record.vectorDetected = try? quantizeEmbeddings(embeddings: detected.flatMap { $0 },
                                                               frameCount: UInt32(detected.count), scale: 0.04098006)
            }
        }
        record.seconds = Date().timeIntervalSince(clock)
        return record
    }

    static func writeEnvironment(next output: URL) throws {
        let environment = ProcessInfo.processInfo.environment
        let info: [String: String] = [
            "os": ProcessInfo.processInfo.operatingSystemVersionString,
            "simulator_udid": environment["SIMULATOR_UDID"] ?? "",
            "simulator_device_name": environment["SIMULATOR_DEVICE_NAME"] ?? "",
            "simulator_model_identifier": environment["SIMULATOR_MODEL_IDENTIFIER"] ?? "",
            "simulator_runtime_version": environment["SIMULATOR_RUNTIME_VERSION"] ?? "",
            "onnxruntime_version": ORTVersion() ?? "",
            "started_utc": ISO8601DateFormatter().string(from: Date()),
        ]
        let data = try JSONSerialization.data(withJSONObject: info, options: [.prettyPrinted, .sortedKeys])
        try data.write(to: output.deletingPathExtension().appendingPathExtension("env.json"))
    }
}

func sha256(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
func bits(_ values: [Float]) -> [UInt32] { values.map(\.bitPattern) }
func base64(_ values: [Float]) -> String {
    values.withUnsafeBytes { Data($0) }.base64EncodedString()
}
func decodeFloats(_ text: String) -> [Float]? {
    guard let data = Data(base64Encoded: text), data.count % 4 == 0 else { return nil }
    return data.withUnsafeBytes { Array($0.bindMemory(to: Float.self)) }
}

actor WorkQueue {
    private var items: [ParityHarness.Job.Item]
    private var position = 0
    init(_ items: [ParityHarness.Job.Item]) { self.items = items }
    func next() -> ParityHarness.Job.Item? {
        guard position < items.count else { return nil }
        defer { position += 1 }
        return items[position]
    }
}

actor LineWriter {
    private let handle: FileHandle
    private let encoder: JSONEncoder
    init(_ url: URL) throws {
        handle = try FileHandle(forWritingTo: url)
        handle.seekToEndOfFile()
        encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        encoder.outputFormatting = [.sortedKeys]
    }
    func write(_ record: ParityHarness.ItemRecord) throws {
        var line = try encoder.encode(record)
        line.append(0x0A)
        handle.write(line)
    }
}

/// Copy of ONNXModels.embedding (LocalEmbeddingEngine.swift) that records its intermediates.
final class FrameProbe {
    private let environment: ORTEnv
    private let detector: ORTSession
    private let recognition: ORTSession
    private let manifest: ModelManifest

    init(directory: URL) throws {
        manifest = try ModelManifest.load(at: directory)
        environment = try ORTEnv(loggingLevel: .error)
        let options = try ORTSessionOptions()
        try options.setIntraOpNumThreads(1)
        detector = try ORTSession(env: environment,
            modelPath: directory.appendingPathComponent(manifest.detector.filename).path, sessionOptions: options)
        recognition = try ORTSession(env: environment,
            modelPath: directory.appendingPathComponent(manifest.recognition.filename).path, sessionOptions: options)
    }

    func run(_ data: Data, record: inout ParityHarness.FrameRecord, dumpPrefix: String?, dumpDecoded: Bool) {
        do {
            let image = try RGBImage(encoded: data)
            record.width = image.width
            record.height = image.height
            if let dumpPrefix, dumpDecoded {
                try rgb(image).write(to: URL(fileURLWithPath: dumpPrefix + "_decoded.rgb"))
            }
            let prepared = image.detectorTensor()
            record.detectorScale = prepared.scale
            let tensor = try value(prepared.values, shape: [1, 3, 160, 160])
            let detected = try detector.run(withInputs: [manifest.detector.inputName: tensor],
                outputNames: Set(manifest.detector.outputNames), runOptions: nil)
            var candidates: [ProbeDetection] = []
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
                        candidates.append(ProbeDetection(box: [x1, y1, x2, y2], landmarks: landmarks, score: scores[i]))
                    }
                }
            }
            let kept = probeNonMaximumSuppression(candidates)
            record.candidates = candidates.count
            record.kept = kept.count
            guard var face = kept.first else { record.status = "no_face"; return }
            for candidate in kept.dropFirst() where candidate.area > face.area { face = candidate }
            record.box = face.box
            record.score = face.score
            record.landmarks = face.landmarks.map { [$0.x, $0.y] }
            let crop = try image.aligned(landmarks: face.landmarks, target: manifest.alignment.targetLandmarks)
            if let dumpPrefix {
                try rgb(crop).write(to: URL(fileURLWithPath: dumpPrefix + "_crop.rgb"))
            }
            let recognitionInput = try value(crop.recognitionTensor(), shape: [1, 3, 112, 112])
            let output = try recognition.run(withInputs: [manifest.recognition.inputName: recognitionInput],
                outputNames: Set(manifest.recognition.outputNames), runOptions: nil)
            let raw = try floats(output[manifest.recognition.outputNames[0]])
            record.rawB64 = base64(raw)
            record.status = "face"
        } catch {
            record.status = "error: \(error)"
        }
    }

    private func rgb(_ image: RGBImage) -> Data {
        var bytes = [UInt8](repeating: 0, count: image.width * image.height * 3)
        for i in 0..<(image.width * image.height) {
            bytes[i * 3] = image.rgba[i * 4]
            bytes[i * 3 + 1] = image.rgba[i * 4 + 1]
            bytes[i * 3 + 2] = image.rgba[i * 4 + 2]
        }
        return Data(bytes)
    }

    private func value(_ values: [Float], shape: [NSNumber]) throws -> ORTValue {
        let data = values.withUnsafeBytes { NSMutableData(bytes: $0.baseAddress!, length: $0.count) }
        return try ORTValue(tensorData: data, elementType: .float, shape: shape)
    }

    private func floats(_ value: ORTValue?) throws -> [Float] {
        guard let value else { throw ClientFailure.invalidModel("output mancante") }
        let bytes = try value.tensorData()
        let result = Array(UnsafeBufferPointer(start: bytes.bytes.assumingMemoryBound(to: Float.self),
            count: bytes.length / MemoryLayout<Float>.stride))
        return result
    }
}

private struct ProbeDetection {
    let box: [Float]
    let landmarks: [CGPoint]
    let score: Float
    var area: Float { (box[2] - box[0]) * (box[3] - box[1]) }
}

/// Copy of nonMaximumSuppression (LocalEmbeddingEngine.swift).
private func probeNonMaximumSuppression(_ candidates: [ProbeDetection]) -> [ProbeDetection] {
    var ordered = candidates.enumerated().sorted {
        $0.element.score == $1.element.score ? $0.offset < $1.offset : $0.element.score > $1.element.score
    }.map(\.element)
    var output: [ProbeDetection] = []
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
