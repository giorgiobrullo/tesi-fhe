# Tempo della richiesta completa in una sessione locale pronta

Su dieci richieste consecutive a una galleria di 120 iscritti, il tempo mediano dall’avvio del riconoscimento alla comparsa della vista dell’esito è stato **5,012 s** (minimo 4,934 s, massimo 5,152 s). Tutte e dieci hanno restituito il risultato previsto. I due ritratti pubblici, alternati cinque volte, sono Einstein (ID 1) e Aldrin (rifiuto, codice 0). Dieci osservazioni su questi due ingressi documentano il rispetto dell’obiettivo nel banco provato. Non stabiliscono un limite massimo per le richieste future.

| Tratto del percorso | Mediana, s |
|---|---:|
| Avvio del riconoscimento → consegna dei fotogrammi | 2,158 |
| Tre fotogrammi → embedding della richiesta | 0,835 |
| Lettura dello stato e preparazione della query cifrata | 0,071 |
| Richiesta HTTP di valutazione → arrivo della risposta | 1,795 |
| Arrivo della risposta → esito decifrato | 0,085 |
| Esito decifrato → ingresso nella vista SwiftUI | 0,075 |
| Tempo totale misurato per richiesta | **5,012** |

Il server ha segnalato per il solo calcolo una mediana di 1,778 s (minimo 1,708 s, massimo 1,853 s). Ogni richiesta ha eseguito 1.111 PBS, inviato 32.904 byte cifrati e ricevuto 49.336 byte. Le mediane dei singoli tratti sono calcolate separatamente.

## Condizioni

Mac Studio con Apple M4 Max, 16 CPU logiche, macOS 27.2 (26B118), Xcode 27.2 (27B48), simulatore iPhone 18 Pro con iOS 27.2 (24B114). Il valutatore Varco in modalità release usa 16 thread. Client in configurazione Debug e servizio comunicano sullo stesso Mac tramite HTTP di loopback. La galleria è il preset `public-120`, soglia inclusiva 273. Una sessione è stata creata attraverso il servizio reale prima della misura, con generazione e caricamento della chiave di valutazione da 306.562.040 byte. Tutti i tempi partono dopo la preparazione; il primo riconoscimento della sessione è incluso.

Il driver invoca `startRecognition()`, la funzione del pulsante dell’app. Il meccanismo Debug di acquisizione riproduce la guida di due secondi e invia tre copie della medesima fotografia. L’orologio monotono viene letto immediatamente prima della chiamata e alla prima `onAppear` della vista SwiftUI che mostra il risultato. Questo indicatore registra l’ingresso nella vista; il tempo di scansione dei pixel del display non viene misurato. Stato, cifratura, valutazione omomorfa, risposta, validazione e decifratura seguono il codice ordinario. Il banco esclude il movimento della persona, i sensori fisici, il controllo di profondità e il trasporto su rete esterna. La generazione delle chiavi si effettua una volta per sessione.

Il campionamento dei primi sette processi per CPU ogni due secondi è conservato in `carico.csv`. La misura è stata coordinata dopo la fine delle altre prove del progetto. Erano attive normali applicazioni e servizi del Mac. L’intervallo UTC è 00:35:29–00:36:31 del 26 novembre 2026. `richieste.csv` riporta tutte le richieste in ordine di esecuzione. Gli hash dei binari, modelli, preset, ritratti e sorgenti del banco sono in `sha256.json`.

## Riproduzione sullo stesso ambiente

`prepara.py` crea una copia locale del client e usa la dipendenza ONNX Runtime 1.20.0 già nella cache di Xcode. Servono l’XCFramework del client in `varco/build/ios`, il binario release in `varco/target/release/varco-server` e le porte locali 19073 e 19074 libere. Dalla radice di Tesi-FHE usare una nuova directory di lavoro, per esempio:

```sh
python3 docs/validazione/procedure-2026-11-26/tempi-simulatore/prepara.py tmp/replica-tempi
bench="$PWD/tmp/replica-tempi"
device=$(xcrun simctl create replica-latenza com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro com.apple.CoreSimulator.SimRuntime.iOS-27-2)
printf '%s\n' "$device" > "$bench/private/udid"
xcrun simctl boot "$device"
xcodebuild -project "$bench/work/ios/Varco.xcodeproj" -scheme Varco -configuration Debug -destination "id=$device" -derivedDataPath "$bench/work/dd" -disableAutomaticPackageResolution build
python3 varco/server/session_server.py --config "$bench/private/config.json" > "$bench/private/server.log" 2>&1 &
service_pid=$!
xcrun simctl install "$device" "$bench/work/dd/Build/Products/Debug-iphonesimulator/Varco.app"
xcrun simctl launch "$device" dev.giorgiobrullo.varco -researchIntroductionVersion 1 -serverAddress http://127.0.0.1:19073
xcrun simctl get_app_container "$device" dev.giorgiobrullo.varco data > "$bench/private/container"
```

Quando `Documents/probe-state.txt` nel contenitore mostra `ready`, avviare la misura con `python3 "$bench/measure.py"`. Il driver verifica i dieci codici e conteggi e produce i due CSV nella directory di lavoro. La sessione del test si chiude automaticamente alla fine. Arrestare il solo servizio avviato per la replica e il simulatore dedicato con `kill -INT "$service_pid"` e `xcrun simctl shutdown "$device"`.
