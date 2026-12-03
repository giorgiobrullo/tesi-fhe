from pathlib import Path
d=Path(__file__).resolve().parent/'work/ios'
def replace(path, old, new):
    p=d/path
    text=p.read_text()
    assert text.count(old)==1,(p,old)
    p.write_text(text.replace(old,new))
replace('Varco/Info.plist','https://varco.giorgiobrullo.dev','http://127.0.0.1:19073')
replace('Varco/VarcoApp.swift','.task { await model.start() }','.task { await model.start(); await model.probeRun() }')
replace('Varco/Views/AccessView.swift','OutcomeScreen(model: model, outcome: outcome, timeline: timeline)','OutcomeScreen(model: model, outcome: outcome, timeline: timeline).onAppear { model.probeVisible(outcome) }')
replace('Varco/Services/CameraController.swift','let value = ProcessInfo.processInfo.environment["VARCO_SIMULATOR_PORTRAIT"]','let value = UserDefaults.standard.string(forKey: "probePortrait")')
prefix=r'''    private var probeTimes = [String: Double]()
    private var probeIndex = 0
    private var probeRan = false
    private var probeFile: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
    }
    private func probeNote(_ name: String) {
        let t = Double(DispatchTime.now().uptimeNanoseconds) / 1e9
        probeTimes[name] = t
    }
    private func probeEvent(_ text: String) {
        try? text.write(to: probeFile.appendingPathComponent("probe-state.txt"), atomically: true, encoding: .utf8)
    }
    func probeVisible(_ outcome: AccessOutcome) {
        guard probeTimes["visible"] == nil, probeTimes["start"] != nil else { return }
        probeNote("visible")
        let receipt: [String: Any] = ["timestamps_s": probeTimes, "code": outcome.code,
            "gallery_revision": outcome.exchange?.galleryRevision ?? 0,
            "pbs": outcome.exchange?.bootstraps ?? -1,
            "server_ms": outcome.exchange?.serverMilliseconds ?? -1,
            "bytes_sent": outcome.exchange?.sentBytes ?? 0,
            "bytes_received": outcome.exchange?.receivedBytes ?? 0]
        let data = try! JSONSerialization.data(withJSONObject: receipt, options: [.sortedKeys])
        try! data.write(to: probeFile.appendingPathComponent("trial-\(probeIndex).json"), options: .atomic)
    }
    func probeRun() async {
        guard !probeRan else { return }
        probeRan = true
        guard serverAddress == "http://127.0.0.1:19073" else { probeEvent("wrong-server"); return }
        if activeSession == nil {
            await loadCapabilities()
            await createRoom(name: "Latenza locale", deviceName: "Simulatore", presetId: "public-120")
        }
        for _ in 0..<120 where !isConfigured || room?.ready != true {
            try? await Task.sleep(nanoseconds: 500_000_000)
        }
        guard isConfigured, room?.ready == true else { probeEvent("error: " + (setupMessage ?? "not ready")); return }
        probeEvent("ready")
        while !FileManager.default.fileExists(atPath: probeFile.appendingPathComponent("GO").path) {
            try? await Task.sleep(nanoseconds: 500_000_000)
        }
        for i in 1...10 {
            probeIndex = i
            let portrait = i % 2 == 1 ? "ae63c8fe-3bd8-53f6-b628-cb9b9d08d1c6" : "c0233e64-5916-5fc1-b896-413657599811"
            UserDefaults.standard.set(portrait, forKey: "probePortrait")
            probeTimes.removeAll()
            probeNote("start")
            startRecognition()
            for _ in 0..<600 where probeTimes["visible"] == nil {
                if case .failure(let error) = phase { probeEvent("trial error: " + error); return }
                try? await Task.sleep(nanoseconds: 100_000_000)
            }
            guard probeTimes["visible"] != nil else { probeEvent("timeout"); return }
            returnToSession()
            try? await Task.sleep(nanoseconds: 1_000_000_000)
        }
        await leaveRoom(close: true)
        probeEvent("done")
    }
'''
decl, prefix = prefix.split('    private var probeFile', 1)
replace('Varco/AccessModel.swift','    let camera = CameraController()',decl+'    let camera = CameraController()')
prefix='    private var probeFile'+prefix
replace('Varco/AccessModel.swift','    func startRecognition() {',prefix+'\n    func startRecognition() {')
for line, mark in [('                let batch = try await embedding.embed(frames)','captured'),
                   ('                phase = .processing(ProcessingStep.encryption)','embedded'),
                   ('                let response = try await gateway.evaluate(prepared.ciphertext)','sending'),
                   ('                phase = .processing(ProcessingStep.outcome)','received'),
                   ('                phase = .outcome(outcome)','decrypted')]:
    p=d/'Varco/AccessModel.swift'
    whole=p.read_text()
    a=whole.index('    private func verify(')
    b=whole.index('    func ', a+40)
    part=whole[a:b]
    assert part.count(line)==1
    p.write_text(whole[:a]+part.replace(line, '                probeNote("'+mark+'")\n'+line)+whole[b:])
