import SwiftUI

/// Product introduction; completing it does not start network or biometric operations.
struct ResearchIntroductionView: View {
    var completionTitle = "Inizia"
    /// Pushed from Settings: the system navigation bar is there, with Back and its edge swipe, so
    /// the introduction's own top bar (Back, Salta) is left out.
    var isPushed = false
    let onComplete: () -> Void
    @State private var page = 0
    /// The page the scroll view reports; it changes as a swipe crosses the middle.
    @State private var position: Int? = 0
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    private let pageCount = 3

    var body: some View {
        // The bars sit above and below the pages rather than over them, so a page that scrolls
        // (large text) ends at the bars, as it did in the paged TabView.
        VStack(spacing: 0) {
            // Like a navigation bar: Back leading, Salta trailing.
            if !isPushed { topBar }
            pager
            bottomBar
        }
        .tint(VarcoTheme.accent)
    }

    private var pager: some View {
        // A paging scroll view rather than a paged TabView: the TabView re-placed itself on the
        // selected page whenever the bars below redrew, cutting a flick short halfway through.
        ScrollView(.horizontal) {
            HStack(spacing: 0) {
                IntroductionPage {
                    VStack(alignment: .leading, spacing: 20) {
                        VarcoAppIcon(size: 84)
                        VStack(alignment: .leading, spacing: 10) {
                            Text("Varco")
                                .font(.largeTitle.bold())
                                .accessibilityAddTraits(.isHeader)
                            Text("Un prototipo di ricerca sul riconoscimento facciale con crittografia omomorfica.")
                                .font(.title3)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    IntroductionFeature(symbol: "lock.shield", title: "Una richiesta cifrata",
                        detail: "Il server confronta il tuo volto con la galleria senza poter leggere la richiesta.")
                    // HIG (Machine learning): set realistic expectations from the start.
                    IntroductionFeature(symbol: "flask", title: "Un prototipo sperimentale",
                        detail: "Il riconoscimento può sbagliare. Crea una sessione e provalo per vedere il sistema all’opera.")
                }
                .containerRelativeFrame(.horizontal)
                .id(0)
                // Like a paged TabView: VoiceOver reads only the page on screen.
                .accessibilityHidden(page != 0)

                IntroductionPage {
                    IntroductionTitle("Il percorso di un riconoscimento")
                    VarcoPathView(steps: [
                        VarcoPathStep(id: 0, symbol: VarcoDevice.symbol, title: "Sul dispositivo",
                            detail: "Le immagini vengono elaborate per preparare una richiesta cifrata."),
                        VarcoPathStep(id: 1, symbol: "server.rack", title: "Sul server",
                            detail: "Il sistema esegue il confronto senza decifrare la richiesta."),
                        VarcoPathStep(id: 2, symbol: "checkmark.shield", title: "Di nuovo sul dispositivo",
                            detail: "L’app decifra l’esito e mostra il risultato."),
                    ])
                    Label {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("La galleria").font(.subheadline.weight(.semibold))
                            Text("Le rappresentazioni numeriche dei volti registrati (template) sono conservate in chiaro sul server. La cifratura riguarda la richiesta di riconoscimento.")
                                .font(.subheadline).foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    } icon: {
                        Image(systemName: "info.circle").foregroundStyle(.secondary)
                    }
                    .padding(16)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.fill.quinary, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
                    .accessibilityElement(children: .combine)
                }
                .containerRelativeFrame(.horizontal)
                .id(1)
                .accessibilityHidden(page != 1)

                IntroductionPage {
                    IntroductionTitle("Una galleria, più dispositivi")
                    IntroductionFeature(symbol: "plus.circle", title: "Crea una sessione",
                        detail: "Scegli una galleria di partenza oppure registra i volti nella sessione.")
                    IntroductionFeature(symbol: "qrcode", title: "Unisciti con un invito",
                        detail: "Scansiona il QR di una sessione. L’host approva l’accesso.")
                    IntroductionFeature(symbol: "key", title: "Prepara il dispositivo",
                        detail: "Ogni dispositivo usa chiavi proprie, preparate automaticamente.")
                    IntroductionFeature(symbol: "macwindow", title: "Segui dal computer",
                        detail: "La demo web mostra l’elaborazione lato server.")
                }
                .containerRelativeFrame(.horizontal)
                .id(2)
                .accessibilityHidden(page != 2)
            }
            .scrollTargetLayout()
        }
        .scrollTargetBehavior(.paging)
        .scrollPosition(id: $position)
        .scrollIndicators(.hidden)
        .onChange(of: position) { _, current in
            if let current { page = current }
        }
    }

    private var topBar: some View {
        // Both buttons stay in place and only fade: inserting a glass button mid-swipe
        // stalled the first frames of the page change.
        HStack {
            let showsBack = page > 0
            VStack {
                Button("Indietro", systemImage: "chevron.backward") {
                    if page > 0 { move(to: page - 1) }
                }
                    .labelStyle(.iconOnly)
                    .buttonStyle(.glass)
                    .buttonBorderShape(.circle)
                    .controlSize(.large)
                    .tint(.primary)
            }
            .opacity(showsBack ? 1 : 0)
            .disabled(!showsBack)
            .accessibilityHidden(!showsBack)
            Spacer()
            // HIG (Onboarding): the introduction stays optional.
            let showsSkip = page < pageCount - 1
            VStack {
                Button("Salta", action: onComplete)
                    .buttonStyle(.glass)
                    .controlSize(.large)
                    .tint(.primary)
            }
            .opacity(showsSkip ? 1 : 0)
            .disabled(!showsSkip)
            .accessibilityHidden(!showsSkip)
        }
        .animation(reduceMotion ? nil : .easeOut(duration: 0.2), value: page)
        .frame(minHeight: 44)
        .padding(.horizontal, 16)
        .padding(.top, 8)
    }

    private var bottomBar: some View {
        VStack(spacing: 4) {
            PageDots(count: pageCount, page: page) { move(to: $0) }
            Button {
                if page == pageCount - 1 { onComplete() }
                else { move(to: page + 1) }
            } label: {
                Text(page == pageCount - 1 ? completionTitle : "Continua")
                    .frame(maxWidth: .infinity)
            }
            .varcoProminent()
            .varcoBarControl()
        }
        .frame(maxWidth: 520)
        .padding(.horizontal, 24)
        .padding(.bottom, 8)
        .frame(maxWidth: .infinity)
    }

    private func move(to destination: Int) {
        page = destination
        if reduceMotion { position = destination }
        else { withAnimation(.snappy) { position = destination } }
    }
}

/// A page control: monochrome like the system one, tappable, adjustable with VoiceOver.
private struct PageDots: View {
    let count: Int
    let page: Int
    let onSelect: (Int) -> Void
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        HStack(spacing: 0) {
            ForEach(0..<count, id: \.self) { index in
                Button { onSelect(index) } label: {
                    // HIG (Page controls): equidistant dots, the current one solid.
                    Circle()
                        .fill(index == page ? AnyShapeStyle(.primary) : AnyShapeStyle(.tertiary))
                        .frame(width: 8, height: 8)
                        .frame(minWidth: 30, minHeight: 44)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
        }
        .animation(reduceMotion ? nil : .snappy, value: page)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Introduzione")
        .accessibilityValue("Pagina \(page + 1) di \(count)")
        .accessibilityAdjustableAction { direction in
            switch direction {
            case .increment: if page < count - 1 { onSelect(page + 1) }
            case .decrement: if page > 0 { onSelect(page - 1) }
            @unknown default: break
            }
        }
    }
}

private struct IntroductionPage<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        // A scroll view only when needed (large text): it avoids late inset changes while paging.
        ViewThatFits(in: .vertical) {
            page
            ScrollView { page }
        }
    }

    private var page: some View {
        VStack(alignment: .leading, spacing: 32) {
            content
        }
        .frame(maxWidth: 520, alignment: .leading)
        .padding(.horizontal, 24)
        .padding(.top, 16)
        .padding(.bottom, 32)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
    }
}

private struct IntroductionTitle: View {
    let text: String
    init(_ text: String) { self.text = text }

    var body: some View {
        Text(text)
            .font(.largeTitle.bold())
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityAddTraits(.isHeader)
    }
}

private struct IntroductionFeature: View {
    let symbol: String
    let title: String
    let detail: String
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @ScaledMetric(relativeTo: .title2) private var iconWidth: CGFloat = 36

    var body: some View {
        let layout = dynamicTypeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 10))
            : AnyLayout(HStackLayout(alignment: .top, spacing: 16))
        layout {
            Image(systemName: symbol)
                .font(.title2)
                .foregroundStyle(VarcoTheme.accent)
                .frame(width: iconWidth)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(.headline)
                Text(detail).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .accessibilityElement(children: .combine)
    }
}
