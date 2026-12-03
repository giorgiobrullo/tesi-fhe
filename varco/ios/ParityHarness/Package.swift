// swift-tools-version: 5.9
// Test-only harness that compiles the app's own embedding chain (symlinked from ios/Varco) and runs
// it on still images in the iOS simulator, to compare it with the Python/OpenCV reference chain.
// It is not part of the Xcode project and never ships with the app. `run.sh` creates the Vendor
// links (ONNX Runtime 1.20.0 from the app's Xcode package cache, VarcoCore.xcframework from
// build/ios) and runs the tests.
import PackageDescription

let package = Package(
    name: "ParityHarness",
    platforms: [.iOS("26.0")],
    products: [.library(name: "AppChain", targets: ["AppChain"])],
    targets: [
        .binaryTarget(name: "onnxruntime", path: "Vendor/onnxruntime.xcframework"),
        .binaryTarget(name: "VarcoCoreFFI", path: "Vendor/VarcoCore.xcframework"),
        // The Objective-C wrapper of the ORT Swift package, built as that package builds it.
        .target(
            name: "OnnxRuntimeBindings",
            dependencies: ["onnxruntime"],
            path: "Vendor/ort-objectivec",
            exclude: ["ReadMe.md", "format_objc.sh", "test", "docs",
                      "ort_checkpoint.mm", "ort_checkpoint_internal.h",
                      "ort_training_session_internal.h", "ort_training_session.mm",
                      "include/ort_checkpoint.h", "include/ort_training_session.h",
                      "include/onnxruntime_training.h"],
            cxxSettings: [.define("SPM_BUILD")]
        ),
        // LocalEmbeddingEngine, ImagePreprocessing, CoreBridge, ServerErrorCode and the UniFFI
        // bindings are symlinks to the app sources; Harness.swift is the only harness file here.
        .target(
            name: "AppChain",
            dependencies: ["OnnxRuntimeBindings", "VarcoCoreFFI"],
            path: "Sources/AppChain",
            linkerSettings: [.linkedLibrary("c++"), .linkedFramework("CoreML")]
        ),
        .testTarget(
            name: "AppChainParityTests",
            dependencies: ["AppChain"],
            path: "Tests/AppChainParityTests"
        ),
    ],
    cxxLanguageStandard: .cxx17
)
