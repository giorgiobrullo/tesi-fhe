// swift-tools-version:5.9
// ONNX Runtime 1.20.0 for Swift Package Manager, rebuilt from the two official pod archives
// after github.com/microsoft/onnxruntime-swift-package-manager became unavailable (404,
// November 2026). `objectivec/` is the unmodified Objective-C API from
// pod-archive-onnxruntime-objc-1.20.0.zip (MIT, see LICENSE) without its tests; the C library
// is the official pod-archive-onnxruntime-c-1.20.0.zip, pinned by checksum. Same product name
// and module (OnnxRuntimeBindings) as the original package.
import PackageDescription

let package = Package(
    name: "onnxruntime",
    platforms: [.iOS(.v15), .macOS(.v11)],
    products: [
        .library(name: "onnxruntime", type: .static, targets: ["OnnxRuntimeBindings"]),
    ],
    targets: [
        .target(
            name: "OnnxRuntimeBindings",
            dependencies: ["onnxruntime"],
            path: "objectivec",
            cxxSettings: [
                .define("SPM_BUILD"),
                .unsafeFlags(["-std=c++17", "-fobjc-arc-exceptions"]),
            ],
            linkerSettings: [.unsafeFlags(["-ObjC"])]
        ),
        .binaryTarget(
            name: "onnxruntime",
            url: "https://download.onnxruntime.ai/pod-archive-onnxruntime-c-1.20.0.zip",
            checksum: "50891a8aadd17d4811acb05ed151ba6c394129bb3ab14e843b0fc83a48d450ff"
        ),
    ]
)
