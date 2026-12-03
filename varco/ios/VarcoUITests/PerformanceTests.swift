import XCTest

/// Device preparation as a user sees it: an empty session is created, the keys are generated
/// and the evaluation key uploads while the user scrolls. Reports the app's CPU time and
/// instructions (the energy that preparation costs), its peak memory and the scroll hitches.
/// Meant for a physical device; the disposable session is closed through the normal UI.
final class PerformanceTests: XCTestCase {
    private var app: XCUIApplication!
    private var ownedRoomName: String?
    private let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")

    override func setUpWithError() throws {
        continueAfterFailure = false
        app = XCUIApplication()
    }

    override func tearDownWithError() throws {
        if ownedRoomName != nil { _ = closeOwnedRoom() }
        app = nil
    }

    func testPreparationCost() throws {
        app.launch()
        try reachStart()
        let options = XCTMeasureOptions()
        options.iterationCount = 1
        // XCTest runs the block once more than iterationCount (the first run is discarded), so
        // each run creates, prepares and closes its own session.
        measure(metrics: [XCTCPUMetric(application: app), XCTMemoryMetric(application: app),
                          XCTClockMetric(), XCTOSSignpostMetric.scrollingAndDecelerationMetric],
                options: options) {
            do { try prepareEmptySession() } catch { XCTFail("Preparation did not complete: \(error)") }
            XCTAssertTrue(closeOwnedRoom(), "Disposable session must close through the normal UI")
        }
    }

    /// Closes a disposable session left open by an interrupted run, and only that: the open
    /// session must be named «Prova prestazioni …».
    func testCloseLeftoverSession() throws {
        app.launch()
        let leftover = app.descendants(matching: .any)
            .matching(NSPredicate(format: "label BEGINSWITH %@", "Prova prestazioni ")).firstMatch
        guard waitUntil(timeout: 15, { leftover.exists }) else {
            print("VARCO_HIERARCHY\n\(app.debugDescription)")
            throw XCTSkip("No disposable session on screen")
        }
        ownedRoomName = leftover.label
        print("VARCO_LEFTOVER \(leftover.label)")
        XCTAssertTrue(closeOwnedRoom(), "Disposable session must close through the normal UI")
    }

    private func prepareEmptySession() throws {
        clearBanner()
        app.buttons["session.create"].firstMatch.tap()
        let name = app.textFields["session.name"]
        try require("Session name field is available") { name.exists && name.isHittable }
        let roomName = "Prova prestazioni \(UUID().uuidString.prefix(6))"
        name.tap()
        // The field starts with a suggested name (or only its placeholder); it is replaced.
        let current = name.value as? String ?? ""
        let count = current == name.placeholderValue ? 0 : current.count
        name.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: count) + roomName)
        if app.toolbars.buttons["Fine"].firstMatch.exists { app.toolbars.buttons["Fine"].firstMatch.tap() }
        let create = app.buttons["session.create.confirm"]
        for _ in 0..<6 where !(create.exists && create.isHittable) { app.swipeUp() }
        try require("Session can be created", timeout: 30) { create.isEnabled }
        ownedRoomName = roomName
        let preparing = app.descendants(matching: .any)["Preparazione del dispositivo"]
        // A tap that a banner swallowed leaves the form open: it is tried once more.
        for _ in 0..<2 where !preparing.exists && create.exists {
            clearBanner()
            create.tap()
            _ = waitUntil(timeout: 10) { preparing.exists }
        }
        try require("Preparation starts", timeout: 30) { preparing.exists }
        let deadline = Date.now.addingTimeInterval(600)
        // The user scrolls the session while the device prepares.
        while preparing.exists, Date.now < deadline {
            let list = app.collectionViews.firstMatch
            if list.exists && list.isHittable {
                list.swipeUp(velocity: .default)
                list.swipeDown(velocity: .default)
            }
            Thread.sleep(forTimeInterval: 2)
        }
        XCTAssertFalse(preparing.exists, "Preparation finished within ten minutes")
    }

    /// From any screen the app reopens on, to the start actions.
    private func reachStart() throws {
        for _ in 0..<6 {
            if app.buttons["session.create"].firstMatch.isHittable { return }
            for title in ["Continua", "Inizia"] where app.buttons[title].exists { app.buttons[title].tap() }
            let back = app.navigationBars.buttons.element(boundBy: 0)
            if back.exists && back.isHittable && !app.buttons["session.create"].firstMatch.exists { back.tap() }
            Thread.sleep(forTimeInterval: 1)
        }
        try require("Start actions are reachable") { self.app.buttons["session.create"].firstMatch.isHittable }
    }

    private func closeOwnedRoom() -> Bool {
        guard let roomName = ownedRoomName else { return true }
        guard waitUntil(timeout: 30, { self.named(roomName).exists }) else { return false }
        let close = app.buttons["Chiudi sessione"].firstMatch
        // The confirmation, not the menu item that opened it: that one is called «Chiudi sessione» too.
        let inAlert = app.alerts.buttons["Chiudi sessione"].firstMatch
        let inSheet = app.sheets.buttons["Chiudi sessione"].firstMatch
        // The menu item stays disabled until the device has finished its setup, a moment after the
        // preparation banner goes: the menu is closed and opened again until it can be chosen.
        for _ in 0..<10 where !(inAlert.exists || inSheet.exists) {
            clearBanner()
            app.navigationBars.buttons["Sessione"].firstMatch.tap()
            guard waitUntil(timeout: 5, { close.exists && close.isHittable }) else { return false }
            if close.isEnabled {
                close.tap()
                _ = waitUntil(timeout: 5) { inAlert.exists || inSheet.exists }
            } else {
                app.coordinate(withNormalizedOffset: CGVector(dx: 0.1, dy: 0.6)).tap()
                Thread.sleep(forTimeInterval: 3)
            }
        }
        guard inAlert.exists || inSheet.exists else { return false }
        (inAlert.exists ? inAlert : inSheet).tap()
        guard waitUntil(timeout: 20, { !self.named(roomName).exists || self.app.buttons["session.create"].exists })
        else { return false }
        ownedRoomName = nil
        return true
    }

    /// A notification banner from another app covers the top of the screen and swallows taps:
    /// it is swiped away, or waited out, before the next tap.
    private func clearBanner() {
        let banner = springboard.otherElements["NotificationShortLookView"].firstMatch
        guard banner.exists else { return }
        banner.swipeUp()
        _ = waitUntil(timeout: 8) { !banner.exists }
    }

    private func named(_ label: String) -> XCUIElement {
        // The name field may keep part of the suggested name after the typed one.
        app.descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH %@", label)).firstMatch
    }

    private func require(_ description: String, timeout: TimeInterval = 10,
                         condition: @escaping () -> Bool) throws {
        guard waitUntil(timeout: timeout, condition) else {
            XCTFail(description)
            throw NSError(domain: "PerformanceTests", code: 1, userInfo: [NSLocalizedDescriptionKey: description])
        }
    }

    private func waitUntil(timeout: TimeInterval, _ condition: @escaping () -> Bool) -> Bool {
        let expectation = XCTNSPredicateExpectation(predicate: NSPredicate { _, _ in condition() }, object: nil)
        return XCTWaiter.wait(for: [expectation], timeout: timeout) == .completed
    }
}
