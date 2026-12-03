import AppChain
import XCTest

/// Runs one parity job (JSON path in PARITY_JOB; through xcodebuild, TEST_RUNNER_PARITY_JOB).
final class AppChainParityTests: XCTestCase {
    func testParityJob() async throws {
        guard let job = ProcessInfo.processInfo.environment["PARITY_JOB"], !job.isEmpty else {
            throw XCTSkip("PARITY_JOB is not set")
        }
        let summary = try await ParityHarness.run(jobPath: job)
        print("PARITY: \(summary)")
    }
}
