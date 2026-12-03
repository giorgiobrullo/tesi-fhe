# Varco per iOS

Client iOS 26+ nativo, con SwiftUI e Liquid Glass, ARKit per la guida del volto
sui dispositivi supportati, fallback AVFoundation/Vision, ONNX Runtime locale
e libreria Rust tramite UniFFI.

## Compilazione

Prima di compilare l’app in Xcode, aprire Terminale sul Mac ed eseguire:

```sh
python3 scripts/build.py ios --install-targets   # dalla radice del repository
```

Il comando usa la toolchain attiva di rustup per Cargo, compilatore e target,
anche se Rust di Homebrew precede rustup nel `PATH`. L’opzione
`--install-targets` installa i target iPhone e simulatore mancanti in quella
stessa toolchain. Senza l’opzione, lo script si ferma indicando cosa installare.
Il primo avvio può scaricare i componenti Rust e le dipendenze pubbliche Cargo.
Sono necessari macOS, Xcode, XcodeGen e una toolchain rustup configurata.

Lo script prepara:

- `ios/Varco/Generated/VarcoCore.swift`, header FFI e module map;
- `build/ios/VarcoCore.xcframework`, con la libreria Rust per i target selezionati;
- `ios/Varco/Models/manifest.json` e la sottocartella `assets` dei modelli locali;
- il progetto Xcode generato da `ios/project.yml` con XcodeGen.

`VarcoCore.xcframework` e i binding Swift devono esistere prima che Xcode
prepari la compilazione: il progetto aperto da solo non li genera. Lo script
conserva il progetto Xcode precedente in `build/ios/history/projectgen-…/` e
riporta nel progetto rigenerato il Team di firma già selezionato, senza
inserirlo nel file YAML condiviso. Dopo il completamento, riaprire
`ios/Varco.xcodeproj` e compilare
da Xcode. Il comando prepara il core e il progetto; non installa l’app.

Il progetto usa il prodotto `onnxruntime` del pacchetto Microsoft, fissato alla
versione 1.20.0. Il primo resolve necessita del download dei pacchetti pubblici.
Per installare su iPhone selezionare il proprio team di firma in Xcode. Non sono
inclusi certificati di firma o credenziali personali.

Verificato il 20 ottobre 2026: build completa in Xcode riuscita e avvio con
debugger sull’iPhone di Giorgio. Il modulo `VarcoCoreFFI` viene importato
dall’XCFramework: non aggiungere `Varco/Generated` ai percorsi di ricerca
Swift/header, altrimenti Clang trova due definizioni dello stesso modulo.
La verifica di avvio non attesta ancora fotocamera, inferenza o roundtrip FHE.

I binding vengono generati dalla radice del repository, dove Cargo trova il workspace.
La generazione dei binding legge solo i metadati del workspace: non richiede
di scaricare dipendenze per target inutilizzati, come WebAssembly. Questo
non sostituisce le dipendenze necessarie per compilare il core o l’app.

## Sessioni condivise

Al primo avvio una breve introduzione presenta Varco come prototipo di ricerca,
spiega il percorso cifrato e mostra come partecipare a una sessione. È rileggibile
da **Impostazioni → Informazioni su Varco**.

La schermata successiva offre **Crea sessione** e **Unisciti con QR**.

1. L’host sceglie nome e galleria iniziale. Il server predefinito è
   `https://varco.giorgiobrullo.dev`, configurabile tramite `VarcoServiceURL`.
   In modalità pubblica non serve copiare un codice. I server privati possono
   richiederlo nelle **Opzioni server**; le credenziali restano nel Portachiavi
   e sono distinte per origine. L’URL configurato non attesta un deployment online.
2. Le chiavi vengono preparate automaticamente sul telefono e associate alla
   stanza e al partecipante. Ogni dispositivo mantiene la propria chiave privata;
   il server riceve soltanto la chiave di valutazione.
3. Alla creazione si può partire da **I miei volti** (galleria vuota) oppure
   da un preset effettivamente pubblicato dal server. Il catalogo pubblico include
   12, 32, 64 o 120 ritratti con attribuzioni e licenze documentate, consultabili
   con **Fonti e licenze dei ritratti**. Le soglie sono dimostrative, senza nuova
   calibrazione su questa selezione. Sono disponibili come opzione di ricerca cataloghi
   da 12, 32, 64 e 128 identità sintetiche DigiFace, con la soglia sintetica 4 originale;
   le nuove iscrizioni reali usano la policy 273 del server. Nessuna nuova
   calibrazione è stata eseguita sui preset più piccoli o su quello da 128.
   L’host seleziona **Registra un volto**, inserisce il nome e segue la cattura.
   L’app elabora le immagini localmente e invia il template numerico in chiaro
   alla galleria del server, come dichiarato prima dell’iscrizione.
4. **Invita con QR** crea un invito monouso temporaneo. L’altro telefono verifica
   l’origine, richiede l’accesso e mostra un codice richiesta. L’host confronta
   quel codice e approva il dispositivo. Il nuovo telefono prepara le proprie
   chiavi e riceve una replica coerente della stessa galleria.
5. **Prova riconoscimento** avvia la verifica cifrata; **Condividi demo web**
   fornisce il collegamento di sola lettura da aprire sul computer. La pagina
   mostra la stanza e l’attività del server, non un esito decifrato inventato.

Le importazioni tecniche restano nelle **Opzioni avanzate**. Le vecchie chiavi
non vengono cancellate o sovrascritte passando da una stanza all’altra. Una
revoca o la scadenza blocca l’uso della sessione; la configurazione locale può
comunque essere abbandonata senza contattare il server.

Il servizio sessioni è distinto dal vecchio gateway statico: vedere
[`../server/README.md`](../server/README.md). Per preparare il server locale:

```sh
python3 scripts/build.py server
python3 scripts/demo_sessions.py prepare --origin https://varco.example.org
python3 scripts/demo_sessions.py check
python3 scripts/demo_sessions.py run
```

Questi comandi sono eseguiti dalla radice del repository. L’origine è quella
HTTPS effettivamente configurata dal gestore; lo script non configura DNS,
TLS o un server remoto. La preparazione abilita la creazione pubblica con limite 5/minuto.
La configurazione carica di default i preset pubblici 12/32/64/120 con la pagina
dei crediti verificata per hash. I preset DigiFace non sono attivi di default:
richiedono `--research-presets`
e rimangono limitati alla ricerca non commerciale R-UDA. Non sono un catalogo
liberamente utilizzabile. Il limite della stanza è 256 per consentire proprie
iscrizioni oltre un preset da 128. Il codice amministrativo opzionale si trova nel file privato
`build/demo-sessions/creation-code.txt`; non è incluso nell’app o nei QR.

La build iOS e i test locali sono verificati. Il percorso completo da due
telefoni tramite un servizio HTTPS reale resta da eseguire; i test in memoria
non attestano rete, scansione fisica del QR o biometria.

HTTP è ammesso soltanto per `localhost` e indirizzi loopback durante lo sviluppo.
Su un iPhone fisico `localhost` indica il telefono, non il Mac: per un server
raggiungibile dalla rete usare HTTPS con un certificato valido.

## Acquisizione del volto

La fotocamera usa `ARFaceTrackingConfiguration` quando `isSupported` è vero;
altrimenti usa AVFoundation con landmark Vision. I due percorsi sono esclusivi.
ARKit fornisce distanza e posa rispetto alla fotocamera, con centratura proiettata
nell’anteprima. Vision usa la posa disponibile e la linea degli occhi, senza
considerare automaticamente corretti valori mancanti. Un errore ARKit ferma la
cattura e richiede un nuovo tentativo. La scelta del percorso non è una garanzia
di hardware esclusivamente TrueDepth, di liveness o di accuratezza biometrica.

Seguire le istruzioni di distanza, centratura e posa finché l’ovale diventa verde.
Servono 2 secondi validi accumulati (riconoscimento e iscrizione): brevi movimenti o correzioni sospendono il
conteggio, senza conteggiare quell’intervallo. Il progresso si conserva solo
se il volto torna valido entro 0,6 secondi dall’ultimo campione valido. Perdita
o cambio della traccia, più volti, intervalli lunghi o timestamp non validi
azzerano la raccolta.

La consegna richiede tre PNG distinti, separati da almeno 0,4 secondi e tutti
acquisiti negli ultimi 1,5 secondi. Sul percorso ARKit ogni immagine selezionata
supera anche un nuovo controllo Vision dell’intero fotogramma con esattamente
un volto rilevato. I PNG sono normalizzati fisicamente in verticale e senza
specchiatura, senza un nuovo ritaglio. Restano in memoria per l’elaborazione
locale; la fotocamera si ferma prima di consegnarli al motore di inferenza.
Il detector SCRFD e l’estrazione ArcFace successivi restano distinti dalla
guida di acquisizione.

I test host sui helper reali verificano regole temporali, geometria e rotazioni
dei pixel sintetici. Non attestano il sensore o il risultato su iPhone: la
prova fisica della nuova versione deve verificare passaggi ambra/verde,
conteggio, tre immagini utilizzabili e ingresso nell’elaborazione. Vedere
anche [`DESIGN.md`](DESIGN.md) per feedback e accessibilità.

## Dati e comportamento

- I fotogrammi non vengono inviati al server. Dopo un’iscrizione riuscita, il
  telefono che l’ha eseguita salva solo una miniatura del volto (384 px, protezione
  completa, esclusa dal backup) per mostrarla nella galleria; viene rimossa con la
  sessione o quando il volto non è più in galleria.
  Durante il riconoscimento vengono scambiati stato pubblico, chiave di
  valutazione e ciphertext. L’iscrizione invia invece il template numerico
  in chiaro alla galleria condivisa, dopo la spiegazione nell’app.
- Il token usa il Portachiavi con accessibilità `WhenUnlockedThisDeviceOnly`.
  Le chiavi FHE usano file protetti da iOS nella classe leggibile dal primo sblocco dopo l'avvio (`completeUntilFirstUserAuthentication`), esclusi dai
  backup; non sono chiavi eseguite nel Secure Enclave.
- Un pacchetto di chiavi già configurato non viene sovrascritto dall’app.
  Import e generazione avvengono in una directory temporanea privata, promossa
  soltanto dopo la validazione Rust.
- La rete non segue redirect, limita la memoria delle risposte, trasmette la
  chiave di valutazione da file e supporta l’annullamento. Un errore dopo la
  preparazione della richiesta annulla lo stato pendente anche nel core Rust.
- Nessun esito positivo dimostrativo è simulato: il risultato viene mostrato
  soltanto dopo i controlli di binding e la decifratura del core condiviso.
- La guida ARKit/Vision è distinta dal detector SCRFD effettivamente usato per
  l’allineamento e dall’estrazione ArcFace locale.

## Verifiche ancora necessarie

Il sorgente non costituisce una misura delle prestazioni su iPhone, una
validazione biometrica o una prova generale di correttezza FHE. La parità del
resize del detector con OpenCV, l’orientamento del percorso fotocamera, l’output
ONNX, la memoria di generazione delle chiavi e il roundtrip completo devono
essere verificati nell’ambiente di compilazione e su dispositivo reale. Le
verifiche effettivamente completate sono riportate nel README generale e nel
record di consegna del progetto mobile.

La routine `Services/ImagePreprocessing.swift` è indipendente da UIKit, ORT e
UniFFI e consente il confronto su host con le fixture geometriche sintetiche
di `models/fixtures`; l’app usa esattamente la medesima routine.
