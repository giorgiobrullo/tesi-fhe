import SwiftUI
import UIKit

/// Varco's identity comes from the app icon: a mint door on ink. Brand colour is reserved for
/// actions, the mark and success; surfaces, bars and sheets stay system materials so Liquid Glass
/// keeps its native behaviour.
enum VarcoTheme {
    // HIG (Dark Mode, Color): custom colors live in the asset catalog as Color Sets with light,
    // dark and increased-contrast variants.
    /// Ink green in light mode, the icon's mint in dark mode; stronger with Increase Contrast.
    static let accent = Color("AccentColor")
    /// The icon background; also the label colour on mint.
    static let night = Color("Night")
    /// The icon's mint, the brand fill (prominent buttons, badges, progress) under an ink label.
    /// It is never text: on white it lacks contrast, so text and symbols use `accent`. With
    /// Increase Contrast it darkens in light mode, to stand out from white surfaces.
    static let mint = Color("Mint")
    /// Camera guide states, always drawn on dimmed video.
    static let guideCorrection = Color(red: 1, green: 0.78, blue: 0.30)
}

/// The door from the app icon. The handle is cut out, so the mark works on any background.
struct VarcoMark: View {
    var size: CGFloat = 48
    var color: Color = VarcoTheme.accent

    var body: some View {
        Canvas { context, canvasSize in
            let width = canvasSize.width
            let height = canvasSize.height
            let line = width * 0.045
            context.stroke(Path(roundedRect: CGRect(x: width * 0.27, y: height * 0.20,
                                                    width: width * 0.46, height: height * 0.60),
                                cornerRadius: width * 0.04),
                           with: .color(color), style: StrokeStyle(lineWidth: line, lineJoin: .round))
            var door = Path()
            door.move(to: CGPoint(x: width * 0.41, y: height * 0.31))
            door.addLine(to: CGPoint(x: width * 0.645, y: height * 0.26))
            door.addLine(to: CGPoint(x: width * 0.645, y: height * 0.79))
            door.addLine(to: CGPoint(x: width * 0.41, y: height * 0.74))
            door.closeSubpath()
            context.fill(door, with: .color(color))
            var threshold = Path()
            threshold.move(to: CGPoint(x: width * 0.22, y: height * 0.805))
            threshold.addLine(to: CGPoint(x: width * 0.78, y: height * 0.805))
            context.stroke(threshold, with: .color(color), style: StrokeStyle(lineWidth: line, lineCap: .round))
            context.blendMode = .destinationOut
            let knob = width * 0.036
            context.fill(Path(ellipseIn: CGRect(x: width * 0.60 - knob / 2, y: height * 0.52 - knob / 2,
                                                width: knob, height: knob)), with: .color(.black))
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

/// The app icon drawn natively, for brand moments: introduction, settings and the privacy cover.
struct VarcoAppIcon: View {
    var size: CGFloat = 72

    var body: some View {
        VarcoMark(size: size, color: VarcoTheme.mint)
            .background(VarcoTheme.night, in: RoundedRectangle(cornerRadius: size * 0.2237, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: size * 0.2237, style: .continuous)
                    .strokeBorder(.white.opacity(0.12), lineWidth: 0.5)
            }
            // Decorative. An empty representation, because accessibilityHidden(true) is undone by
            // a container that sets accessibilityHidden(false), such as the visible intro page.
            .accessibilityRepresentation { EmptyView() }
    }
}

/// One stage of a recognition: what happens where, and whether the data is protected.
struct VarcoPathStep: Identifiable {
    let id: Int
    let symbol: String
    let title: String
    let detail: String
}

/// The encrypted path of a recognition as a vertical timeline. With `current` it reports progress;
/// without it, it explains the path.
struct VarcoPathView: View {
    let steps: [VarcoPathStep]
    var current: Int? = nil
    /// Measured duration per completed step, shown in the technical details mode.
    var durations: [Int: TimeInterval] = [:]
    var tint: Color = VarcoTheme.mint
    var onTint: Color = VarcoTheme.night
    /// Hierarchical, so it stays vibrant over a material (HIG Materials).
    var secondary: HierarchicalShapeStyle = .secondary
    @ScaledMetric(relativeTo: .body) private var node: CGFloat = 36
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    /// Progress at accessibility sizes keeps titles only, so the whole path stays on screen.
    private var showsDetails: Bool { current == nil || !dynamicTypeSize.isAccessibilitySize }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            ForEach(steps) { step in
                HStack(alignment: .top, spacing: 16) {
                    VStack(spacing: 0) {
                        marker(step)
                        if step.id != steps.last?.id {
                            Rectangle()
                                .fill(isDone(step) ? AnyShapeStyle(tint) : AnyShapeStyle(.fill.secondary))
                                .frame(width: 2)
                                .frame(minHeight: 18)
                        }
                    }
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(alignment: .firstTextBaseline) {
                            Text(step.title).font(.headline)
                                .foregroundStyle(isPending(step) ? secondary : .primary)
                            if let duration = durations[step.id] {
                                Spacer(minLength: 8)
                                Text(duration.formatted(.number.precision(.fractionLength(1))) + " s")
                                    .font(.subheadline.monospacedDigit())
                                    .foregroundStyle(secondary)
                            }
                        }
                        if showsDetails {
                            Text(step.detail).font(.subheadline).foregroundStyle(secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .padding(.top, (node - 22) / 2)
                    .padding(.bottom, step.id == steps.last?.id ? 0 : 20)
                }
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityElement(children: .combine)
                .accessibilityValue(accessibilityState(step))
            }
        }
    }

    private func marker(_ step: VarcoPathStep) -> some View {
        ZStack {
            // HIG (Color): system fills for backgrounds, never a label colour.
            Circle().fill(isPending(step) ? AnyShapeStyle(.fill.tertiary) : AnyShapeStyle(tint))
            Image(systemName: isDone(step) ? "checkmark" : step.symbol)
                .font(.system(size: node * 0.42, weight: .semibold))
                .foregroundStyle(isPending(step) ? AnyShapeStyle(secondary) : AnyShapeStyle(onTint))
                .contentTransition(.symbolEffect(.replace))
                .symbolEffect(.pulse, options: .repeating, isActive: step.id == current && !reduceMotion)
        }
        .frame(width: node, height: node)
    }

    private func isDone(_ step: VarcoPathStep) -> Bool { current.map { step.id < $0 } ?? false }
    private func isPending(_ step: VarcoPathStep) -> Bool { current.map { step.id > $0 } ?? false }

    private func accessibilityState(_ step: VarcoPathStep) -> String {
        guard let current else { return "" }
        if step.id < current { return "Completato" }
        return step.id == current ? "In corso" : "In attesa"
    }
}

extension VarcoPathStep {
    /// Position in the encrypted path for the recognition messages published by `AccessModel`.
    /// Enrollment messages have no stage: enrollment sends a plaintext template, not a ciphertext.
    static func recognitionStage(for message: String) -> Int? {
        switch message {
        case ProcessingStep.face: return 0
        case ProcessingStep.encryption: return 1
        case ProcessingStep.server: return 2
        case ProcessingStep.outcome: return 3
        default: return nil
        }
    }

    /// The recognition stages, in the order the model reports them.
    static let recognition = [
        VarcoPathStep(id: 0, symbol: VarcoDevice.symbol, title: "Sul dispositivo",
                      detail: "Il volto diventa una rappresentazione numerica."),
        VarcoPathStep(id: 1, symbol: "lock", title: "Cifratura",
                      detail: "La richiesta viene cifrata con la tua chiave."),
        VarcoPathStep(id: 2, symbol: "server.rack", title: "Sul server",
                      detail: "Il confronto avviene senza decifrare."),
        VarcoPathStep(id: 3, symbol: "checkmark.shield", title: "Esito",
                      detail: "Solo questo dispositivo può leggerlo."),
    ]
}

extension View {
    /// Liquid Glass prominent button filled with the icon's mint and an ink label; the system
    /// default white label would lack contrast on mint. For the control layer only: bars and toolbars.
    func varcoProminent() -> some View {
        buttonStyle(.glassProminent).tint(VarcoTheme.mint).modifier(VarcoInkLabel())
    }

    /// The same mint action inside content (lists, empty states). HIG (Materials): Liquid Glass
    /// is not used in the content layer.
    func varcoProminentInContent() -> some View {
        buttonStyle(.borderedProminent).tint(VarcoTheme.mint).modifier(VarcoInkLabel())
    }

    /// Toolbar symbols stay monochrome; color goes to the single prominent action.
    /// HIG (Toolbars): reduce tinted controls; (Color): color the background of primary actions.
    func varcoToolbarSymbol() -> some View {
        tint(.primary)
    }
}

/// Label for a prominent toolbar action: toolbars draw their own symbol colour, so it is set here.
struct VarcoConfirmLabel: View {
    let title: String
    let systemImage: String

    var body: some View {
        Label {
            Text(title)
        } icon: {
            Image(systemName: systemImage).foregroundStyle(VarcoTheme.night)
        }
    }
}

extension View {
    /// Size for full-width buttons in a bottom bar. Text grows to about 200 percent
    /// (HIG Accessibility), then the Large Content Viewer shows the label on long press.
    func varcoBarControl() -> some View {
        controlSize(.extraLarge)
            .dynamicTypeSize(...DynamicTypeSize.accessibility2)
            .accessibilityShowsLargeContentViewer()
    }
}

/// The technical details mode: on by default, since Varco is a research prototype.
enum VarcoPreferences {
    static let technicalDetails = "showsTechnicalDetails"
}

/// When each recognition stage started, measured on the device while the stages are shown.
struct RecognitionTimeline {
    private(set) var starts: [Int: Date] = [:]
    private(set) var end: Date?

    mutating func begin(_ stage: Int, at date: Date = .now) {
        if starts.isEmpty { end = nil }
        starts[stage] = date
    }

    mutating func finish(at date: Date = .now) {
        if !starts.isEmpty && end == nil { end = date }
    }

    mutating func reset() { self = RecognitionTimeline() }

    /// Durations of the stages that have both a start and a following boundary.
    var durations: [Int: TimeInterval] {
        var result: [Int: TimeInterval] = [:]
        let ordered = starts.sorted { $0.key < $1.key }
        for (index, entry) in ordered.enumerated() {
            let boundary = index + 1 < ordered.count ? ordered[index + 1].value : end
            if let boundary { result[entry.key] = boundary.timeIntervalSince(entry.value) }
        }
        return result
    }

    var total: TimeInterval? {
        guard let first = starts.values.min(), let end else { return nil }
        return end.timeIntervalSince(first)
    }
}

/// Technical explanation of a preparation stage, for the technical details mode.
extension AccessModel.SetupStage {
    var technicalDetail: String {
        switch self {
        case .integrity: return "Verifico l’integrità dei modelli inclusi nell’app. Nessun dato lascia il dispositivo."
        case .keys: return "Genero sul dispositivo la chiave privata TFHE e la chiave di valutazione (circa 307 MB). La privata non lascia mai il dispositivo."
        case .models: return "Carico i modelli ONNX locali: uno trova il volto, l’altro calcola il template numerico."
        case .registration: return "Invio al server solo la chiave di valutazione e ne verifico l’impronta SHA-256. Serve a calcolare sui dati cifrati senza poterli leggere."
        }
    }
}

/// Symbols for "this device": an iPad shows an iPad (HIG SF Symbols: match the hardware).
enum VarcoDevice {
    static var symbol: String { UIDevice.current.userInterfaceIdiom == .pad ? "ipad" : "iphone" }
    static var lockSymbol: String { UIDevice.current.userInterfaceIdiom == .pad ? "lock.ipad" : "lock.iphone" }
}

/// HIG (Popovers): on iPad a confirmation dialog is a popover whose arrow points at the view it is
/// attached to. Attached to the row or cell it acts on, it points there, not at the middle of the screen.
struct ItemConfirmation<Item: Identifiable>: ViewModifier {
    let title: String
    let item: Item
    @Binding var selection: Item?
    let message: String
    let confirm: () -> Void

    func body(content: Content) -> some View {
        content.itemConfirmation(title, for: item, selection: $selection) {
            Button("Rimuovi", role: .destructive, action: confirm)
        } message: {
            Text(message)
        }
    }
}

extension View {
    /// A confirmation shown while `selection` holds `item`.
    func itemConfirmation<Item: Identifiable, Actions: View, Message: View>(
        _ title: String, for item: Item, selection: Binding<Item?>,
        @ViewBuilder actions: () -> Actions, @ViewBuilder message: () -> Message
    ) -> some View {
        confirmationDialog(title,
                           isPresented: Binding(get: { selection.wrappedValue?.id == item.id },
                                                set: { if !$0 { selection.wrappedValue = nil } }),
                           titleVisibility: .visible, actions: actions, message: message)
    }
}

/// Ink on mint while enabled. Disabled, the system greys the fill, and ink on that grey would be
/// hard to read in Dark Mode, so the label takes the system's secondary colour (HIG Accessibility).
private struct VarcoInkLabel: ViewModifier {
    @Environment(\.isEnabled) private var isEnabled

    func body(content: Content) -> some View {
        content.foregroundStyle(isEnabled ? AnyShapeStyle(VarcoTheme.night) : AnyShapeStyle(.secondary))
    }
}
