import XCTest

final class InteractionTests: XCTestCase {
    private var app: XCUIApplication!
    private var ownedRoomName: String?

    override func setUpWithError() throws {
        continueAfterFailure = false
        app = XCUIApplication()
    }

    override func tearDownWithError() throws {
        if testRun?.hasSucceeded == false { screenshot("failure") }
        if ownedRoomName != nil, !closeOwnedRoom() {
            screenshot("cleanup-incomplete")
        }
        app = nil
    }

    func test01Keyboard() throws {
        try launchToWelcome()
        screenshot("welcome")
        app.buttons["session.create"].tap()

        let name = app.textFields["session.name"]
        try require("Session name field is available") { name.exists && name.isHittable }
        name.tap()
        name.typeText("Verifica UI")
        try require("Typing opens the keyboard") { self.app.keyboards.firstMatch.exists }
        screenshot("session-keyboard-before")

        let next = app.keyboards.buttons.matching(
            NSPredicate(format: "label IN %@", ["Next", "Avanti", "Successivo", "next"])
        ).firstMatch
        if next.exists && next.isHittable { next.tap() }
        try dismissKeyboard()
        screenshot("session-keyboard-after")

        app.navigationBars.buttons["Annulla"].tap()
        try require("Cancel closes the creation sheet") { self.app.buttons["session.create"].isHittable }
    }

    func test02PublicGallery() throws {
        try launchToWelcome()
        app.buttons["session.create"].tap()
        let name = app.textFields["session.name"]
        try require("Session name field is available") { name.exists && name.isHittable }
        let roomName = "Verifica design \(UUID().uuidString.prefix(8))"
        name.tap()
        name.typeText(roomName)
        try dismissKeyboard()

        let picker = app.buttons["session.preset"]
        try require("Public preset catalogue is loaded", timeout: 30) { picker.exists && picker.isEnabled }
        try reveal(picker, swiping: .up)
        picker.tap()
        let preset128 = app.buttons.matching(
            NSPredicate(format: "label BEGINSWITH %@", "128 volti")
        ).firstMatch
        try require("Native menu offers public 128 preset") { preset128.exists && preset128.isHittable }
        preset128.tap()

        let create = app.buttons["session.create.confirm"]
        try reveal(create, swiping: .up)
        try require("Session can be created") { create.isEnabled }
        ownedRoomName = roomName
        create.tap()

        let recognition = app.buttons["Prova riconoscimento"]
        try require("Normal public provisioning reaches recognition readiness", timeout: 240) {
            self.named(roomName).exists && recognition.exists && recognition.isEnabled
        }
        screenshot("public-session-ready")

        let search = app.textFields["gallery.search"]
        let summary = app.descendants(matching: .any).matching(
            NSPredicate(format: "label BEGINSWITH %@", "128 volti ·")).firstMatch
        try require("Session summary reports 128 faces") { summary.exists }
        try reveal(named("Albert Einstein"), swiping: .up, maximumSwipes: 4)
        screenshot("public-gallery")

        try require("Gallery search is available") { search.exists && search.isHittable }
        search.tap()
        try require("Gallery filter stays above the keyboard") {
            let keyboard = self.app.keyboards.firstMatch
            return keyboard.exists && search.isHittable && search.frame.maxY <= keyboard.frame.minY
        }
        try require("Recognition action does not compete with active gallery search") {
            !recognition.exists || !recognition.isHittable
        }
        search.typeText("Joe Acaba")
        try require("Gallery search offers only the native clear control") {
            search.buttons.count == 1 && !self.app.buttons["Cancella ricerca"].exists
        }
        screenshot("public-gallery-search-keyboard")
        search.typeText("\n")
        try require("Search submits and closes the keyboard") { !self.app.keyboards.firstMatch.exists }
        try require("Search keeps Joe Acaba") { self.named("Joe Acaba").exists }
        try require("Search removes the other visible public identities") {
            !self.named("Albert Einstein").exists
                && !self.named("Marie Curie").exists
                && !self.named("Alan Turing").exists
        }
        let identityRows = app.descendants(matching: .any).matching(
            NSPredicate(format: "identifier BEGINSWITH %@", "gallery.identity.")
        )
        try require("Only the matching gallery identity remains") { identityRows.count == 1 }
        screenshot("public-gallery-filtered")

        let enroll = app.buttons["session.enroll"]
        try reveal(enroll, swiping: .down)
        enroll.tap()
        let enrollmentName = app.textFields["Nome"]
        try require("Enrollment name sheet opens") { enrollmentName.exists && enrollmentName.isHittable }
        XCTAssertFalse(app.buttons["enrollment.confirm"].isEnabled, "Enrollment requires a name")
        enrollmentName.tap()
        enrollmentName.typeText("Verifica tastiera")
        try require("A name enables the camera action without invoking it") {
            self.app.buttons["enrollment.confirm"].isEnabled
        }
        screenshot("enrollment-keyboard-before")
        try dismissKeyboard()
        screenshot("enrollment-keyboard-after")
        app.navigationBars.buttons["Annulla"].tap()
        try require("Cancel returns to session without starting capture") {
            !self.app.navigationBars["Nuovo volto"].exists && self.app.buttons["session.enroll"].exists
        }

        openSessionMenu()
        app.buttons["Impostazioni"].firstMatch.tap()
        try require("Settings sheet opens") { self.app.navigationBars["Impostazioni"].exists }
        screenshot("settings")
        app.navigationBars["Impostazioni"].buttons["Chiudi"].tap()
        try require("Settings dismisses") { !self.app.navigationBars["Impostazioni"].exists }

        XCTAssertTrue(closeOwnedRoom(), "Disposable public test session must close through the normal UI")
    }

    private func launchToWelcome() throws {
        app.launch()
        try require("Welcome or introduction appears", timeout: 20) {
            self.app.buttons["session.create"].exists || self.app.buttons["Continua"].exists
                || self.app.buttons["Inizia"].exists
        }
        if app.buttons["Continua"].exists { screenshot("introduction") }
        for _ in 0..<3 {
            if app.buttons["session.create"].exists { break }
            let title = app.buttons["Continua"].exists ? "Continua" : "Inizia"
            let button = app.buttons[title]
            try require("Introduction action is available") { button.exists && button.isHittable }
            button.tap()
        }
        try require("Session welcome appears") { self.app.buttons["session.create"].exists }
    }

    private func dismissKeyboard() throws {
        try require("Keyboard is present before dismissing") { self.app.keyboards.firstMatch.exists }
        let done = app.toolbars.buttons["Fine"].firstMatch
        try require("Keyboard accessory offers Fine") { done.exists && done.isHittable }
        done.tap()
        try require("Fine dismisses the keyboard") { !self.app.keyboards.firstMatch.exists }
    }

    private enum SwipeDirection { case up, down }

    private func reveal(_ element: XCUIElement, swiping direction: SwipeDirection,
                        maximumSwipes: Int = 10) throws {
        guard revealIfPossible(element, swiping: direction, maximumSwipes: maximumSwipes) else {
            XCTFail("Expected control could not be reached by scrolling")
            throw InteractionFailure.unreachableControl
        }
    }

    private func revealIfPossible(_ element: XCUIElement, swiping direction: SwipeDirection,
                                  maximumSwipes: Int = 10) -> Bool {
        for _ in 0..<maximumSwipes {
            if element.exists && element.isHittable { return true }
            // Lists and forms are collection views; other scrolling content is a scroll view.
            let list = app.collectionViews.firstMatch
            let scroll = list.exists ? list : app.scrollViews.firstMatch
            guard scroll.exists else { return false }
            switch direction {
            case .up: scroll.swipeUp()
            case .down: scroll.swipeDown()
            }
        }
        return element.exists && element.isHittable
    }

    private func closeOwnedRoom() -> Bool {
        guard let roomName = ownedRoomName else { return true }
        if app.navigationBars["Nuovo volto"].exists {
            app.navigationBars.buttons["Annulla"].firstMatch.tap()
        }
        if app.navigationBars["Impostazioni"].exists {
            app.navigationBars["Impostazioni"].buttons["Chiudi"].tap()
        }
        if app.keyboards.firstMatch.exists, app.toolbars.buttons["Fine"].firstMatch.isHittable {
            app.toolbars.buttons["Fine"].firstMatch.tap()
        }
        guard waitUntil(timeout: 20, {
            self.named(roomName).exists && self.app.buttons["session.enroll"].exists
                && self.app.buttons["session.enroll"].isEnabled
        }) else { return false }

        // Limit cleanup to the unique room created by this test, then shorten its gallery.
        let search = app.textFields["gallery.search"]
        if !revealIfPossible(search, swiping: .down, maximumSwipes: 4) {
            guard revealIfPossible(search, swiping: .up, maximumSwipes: 8) else { return false }
        }
        guard waitUntil(timeout: 5, { search.exists && search.isHittable }) else { return false }
        search.tap()
        let current = search.value as? String ?? ""
        if current != "Joe Acaba" {
            let count = current == "Cerca un volto" ? 0 : current.count
            search.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: count) + "Joe Acaba")
        }
        search.typeText("\n")
        guard waitUntil(timeout: 5, { !self.app.keyboards.firstMatch.exists }) else { return false }

        openSessionMenu()
        let close = app.buttons["Chiudi sessione"].firstMatch
        guard waitUntil(timeout: 5, { close.exists && close.isHittable }) else { return false }
        close.tap()
        // The confirmation is a system dialog; its destructive button repeats the title.
        let confirm = app.buttons.matching(NSPredicate(format: "label == %@", "Chiudi sessione")).element(boundBy: 0)
        guard waitUntil(timeout: 5, { confirm.exists && confirm.isHittable }) else { return false }
        confirm.tap()
        guard waitUntil(timeout: 20, { self.app.buttons["session.create"].exists }) else { return false }
        ownedRoomName = nil
        screenshot("own-session-closed")
        return true
    }

    /// Session actions, settings included, live in the toolbar menu of the session home.
    private func openSessionMenu() {
        app.navigationBars.buttons["Sessione"].firstMatch.tap()
    }

    private func named(_ label: String) -> XCUIElement {
        app.descendants(matching: .any).matching(NSPredicate(format: "label == %@", label)).firstMatch
    }

    private func require(_ description: String, timeout: TimeInterval = 10,
                         condition: @escaping () -> Bool) throws {
        guard waitUntil(timeout: timeout, condition) else {
            XCTFail(description)
            throw InteractionFailure.unmetExpectation
        }
    }

    private func waitUntil(timeout: TimeInterval, _ condition: @escaping () -> Bool) -> Bool {
        let expectation = XCTNSPredicateExpectation(predicate: NSPredicate { _, _ in condition() }, object: nil)
        return XCTWaiter.wait(for: [expectation], timeout: timeout) == .completed
    }

    private func screenshot(_ name: String) {
        let attachment = XCTAttachment(screenshot: app.screenshot())
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }

    private enum InteractionFailure: Error {
        case unmetExpectation
        case unreachableControl
    }
}
