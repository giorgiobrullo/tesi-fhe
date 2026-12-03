import XCTest

/// Screenshots for the thesis, in the simulator: a public session, the device preparation, one
/// recognition that matches (a portrait in the gallery) and one that does not (a portrait outside
/// it). The Debug build replaces the camera with `VARCO_SIMULATOR_PORTRAIT`; everything after the
/// capture runs against the real server. Images go to `SCREENSHOT_DIR` on the host
/// (`TEST_RUNNER_SCREENSHOT_DIR` for xcodebuild).
final class ThesisScreenshots: XCTestCase {
    private static let matching = "ae63c8fe-3bd8-53f6-b628-cb9b9d08d1c6"     // Albert Einstein, in public-120
    private static let nonMatching = "c0233e64-5916-5fc1-b896-413657599811"  // Buzz Aldrin, only in public-128
    private var app: XCUIApplication!
    private var directory: URL!

    override func setUpWithError() throws {
        continueAfterFailure = false
        let path = try XCTUnwrap(ProcessInfo.processInfo.environment["SCREENSHOT_DIR"], "SCREENSHOT_DIR is not set")
        directory = URL(fileURLWithPath: path, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        app = XCUIApplication()
    }

    func testThesisScreens() throws {
        launch(portrait: Self.matching)
        try require("Welcome or introduction appears", timeout: 30) {
            self.app.buttons["session.create"].exists || self.app.buttons["Continua"].exists
        }
        var page = 1
        while !app.buttons["session.create"].exists, page <= 4 {
            save("01-introduzione-\(page)")
            let next = app.buttons["Continua"].exists ? app.buttons["Continua"] : app.buttons["Inizia"]
            next.tap()
            page += 1
            sleep(1)
        }
        try require("Session welcome appears") { self.app.buttons["session.create"].exists }
        save("02-benvenuto")

        app.buttons["session.create"].tap()
        let name = app.textFields["session.name"]
        try require("Session name field is available") { name.exists && name.isHittable }
        // The field holds a default name; the caret goes to its end before it is replaced.
        name.coordinate(withNormalizedOffset: CGVector(dx: 0.97, dy: 0.5)).tap()
        let current = name.value as? String ?? ""
        name.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: current.count + 5) + "Prova della tesi")
        app.toolbars.buttons["Fine"].firstMatch.tap()
        let picker = app.buttons["session.preset"]
        try require("Public presets are loaded", timeout: 30) { picker.exists && picker.isEnabled }
        picker.tap()
        let preset = app.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", "120 volti")).firstMatch
        try require("The 120-face public preset is offered") { preset.exists && preset.isHittable }
        preset.tap()
        save("03-nuova-sessione")
        app.buttons["session.create.confirm"].tap()

        // Key generation and the 300 MB upload: one image every 10 s, the best ones are picked later.
        let recognition = app.buttons["Prova riconoscimento"]
        var tick = 0
        let start = Date()
        while !(recognition.exists && recognition.isEnabled), Date().timeIntervalSince(start) < 900 {
            save(String(format: "04-preparazione-%03d", tick * 10))
            tick += 1
            sleep(10)
        }
        try require("The device is ready for recognition") { recognition.exists && recognition.isEnabled }
        sleep(2)
        save("05-sessione-pronta")

        app.navigationBars.buttons["Sessione"].firstMatch.tap()
        let details = app.switches["Dettagli tecnici"].firstMatch
        if details.exists, (details.value as? String) == "0" { details.tap() } else { app.tap() }
        sleep(1)
        app.navigationBars.buttons["Sessione"].firstMatch.tap()
        app.buttons["Crittografia"].firstMatch.tap()
        sleep(2)
        save("06-crittografia")
        app.swipeUp()
        save("06-crittografia-2")
        app.navigationBars.buttons.element(boundBy: 0).tap()

        try recognize(prefix: "07-riconosciuto")

        app.terminate()
        launch(portrait: Self.nonMatching)
        try require("The session reopens ready", timeout: 120) { recognition.exists && recognition.isEnabled }
        try recognize(prefix: "08-rifiutato")
        closeSession()
    }

    /// Each run creates a session that holds one of the public service's evaluators until it
    /// expires, so the run closes it.
    private func closeSession() {
        let menu = app.navigationBars.buttons["Sessione"].firstMatch
        guard menu.waitForExistence(timeout: 10) else { return }
        menu.tap()
        let close = app.buttons["Chiudi sessione"].firstMatch
        guard close.waitForExistence(timeout: 5) else { return }
        close.tap()
        let confirm = app.alerts.buttons["Chiudi sessione"].firstMatch
        if confirm.waitForExistence(timeout: 5) { confirm.tap() }
        sleep(3)
    }

    private func recognize(prefix: String) throws {
        let recognition = app.buttons["Prova riconoscimento"]
        try require("Recognition is available", timeout: 30) { recognition.exists && recognition.isHittable }
        recognition.tap()
        usleep(1_200_000)
        save("\(prefix)-1-acquisizione")
        let done = app.buttons["Torna alla sessione"]
        var tick = 0
        let start = Date()
        while !done.exists, Date().timeIntervalSince(start) < 180 {
            save(String(format: "\(prefix)-2-elaborazione-%02d", tick))
            tick += 1
            sleep(3)
        }
        try require("The outcome appears") { done.exists }
        sleep(1)
        save("\(prefix)-3-esito")
        app.swipeUp()
        sleep(1)
        save("\(prefix)-4-dettagli")
        done.tap()
        sleep(2)
    }

    private func launch(portrait: String) {
        app.launchEnvironment["VARCO_SIMULATOR_PORTRAIT"] = portrait
        app.launch()
    }

    private func save(_ name: String) {
        let url = directory.appendingPathComponent("\(name).png")
        try? XCUIScreen.main.screenshot().pngRepresentation.write(to: url)
    }

    private func require(_ description: String, timeout: TimeInterval = 10,
                         condition: @escaping () -> Bool) throws {
        let expectation = XCTNSPredicateExpectation(predicate: NSPredicate { _, _ in condition() }, object: nil)
        guard XCTWaiter.wait(for: [expectation], timeout: timeout) == .completed else {
            save("zz-errore")
            XCTFail(description)
            throw XCTSkip(description)
        }
    }
}
