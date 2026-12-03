import SwiftUI
import UIKit

@main
struct VarcoApp: App {
    @StateObject private var model = AccessModel()
    @AppStorage("researchIntroductionVersion") private var introductionVersion = 0
    @Environment(\.scenePhase) private var scenePhase

    init() {
        // HIG (Text fields): a Clear button at the trailing end; several fields are prefilled.
        UITextField.appearance().clearButtonMode = .whileEditing
    }

    var body: some Scene {
        WindowGroup {
            Group {
                if introductionVersion < 1 {
                    ResearchIntroductionView { introductionVersion = 1 }
                } else {
                    AccessView(model: model)
                        .task { await model.start() }
                }
            }
            .tint(VarcoTheme.accent)
            .onAppear {
                // HIG (Windows): a minimum size on iPad, where windows resize freely, from the
                // first screen on (the introduction included).
                for case let scene as UIWindowScene in UIApplication.shared.connectedScenes {
                    scene.sizeRestrictions?.minimumSize = CGSize(width: 390, height: 600)
                }
            }
            .onChange(of: scenePhase) { _, phase in
                guard introductionVersion >= 1 else { return }
                // HIG (Multitasking): inactive only covers the screen, so a running recognition
                // can finish; the background stops the camera and any capture.
                switch phase {
                case .active: model.resumeCamera()
                case .inactive: model.coverWhileInactive()
                default: model.suspend()
                }
            }
        }
        .commands { VarcoCommands(model: model) }
    }
}
