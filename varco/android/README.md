# Varco per Android

Client nativo Kotlin/Jetpack Compose con Material 3 Expressive, allineato all’app iOS:
sessioni condivise (creazione, invito QR con approvazione dell’host, galleria),
iscrizione e riconoscimento cifrato, modalità «Dettagli tecnici». CameraX acquisisce
fotogrammi dritti e non specchiati; SCRFD e ArcFace girano sul telefono con ONNX
Runtime CPU. Il core Rust/UniFFI genera le chiavi TFHE, cifra la richiesta e
decifra l’esito `0/ID`. La rete invia solo chiave di valutazione, ciphertext e, per
l’iscrizione, il template numerico in chiaro dichiarato all’utente.

## Struttura

- `session/`: protocollo delle sessioni (`SessionService`, modelli JSON, inviti),
  regole del server controllate prima delle richieste (`SessionRules`) e i 33 codici
  di errore stabili con i messaggi mostrati (`ServerErrorCode`), identici a iOS.
- `core/VarcoRepository`: chiavi per sessione, collegamento (carica la chiave di
  valutazione solo se il server non la ha già e ne verifica l’impronta), cifratura,
  decifratura, quantizzazione del template.
- `camera/`: guida all’inquadratura (stessi stati e testi di iOS), tenuta di 2 s,
  tre embedding distanziati di almeno 0,4 s; scanner e generatore QR (ZXing).
- `storage/`: credenziali di sessione cifrate con Android Keystore, chiavi per
  sessione, miniature locali dei volti iscritti da questo telefono; tutto escluso
  dal backup.
- `ui/`: tema (menta su inchiostro, come l’icona), introduzione, inizio, sessione,
  acquisizione, esito, impostazioni.

I ritratti pubblici dei preset sono quelli del bundle iOS (`ios/Varco/Resources/Portraits`),
copiati negli asset in build e verificati con gli stessi hash a runtime.

## Compilazione

Richiesti JDK 17 o 21, Android SDK 37 (platform `android-37.0`, build-tools 37),
NDK e il target Rust `aarch64-linux-android`. AGP 9.4 con Kotlin integrato,
Gradle 9.8, Compose BOM 2026.09 e Material 3 1.5 (prima versione con i componenti
Expressive pubblici, che richiedono compileSdk 37 e AGP 9.1).

```sh
rustup target add aarch64-linux-android
python3 scripts/build.py android
```

Lo script rigenera i binding, compila `libvarco_client.so` (crate `client/`) per arm64 e
produce l’APK di sviluppo. Test JVM delle regole condivise:

```sh
cd android && ./gradlew :app:testDebugUnitTest
```

`server/test_error_codes.py` verifica che ogni codice del server sia
spiegato sia da iOS sia da Android.

## Verifiche e limiti

Il 21 ottobre 2026 l’app è stata compilata e provata su emulatore (Pixel 9,
Android 36, arm64) contro un server di sessione locale: creazione con preset da 12,
generazione delle chiavi TFHE sul dispositivo (chiave di valutazione 306,6 MB),
caricamento con verifica dell’impronta, galleria con ritratti, invito QR, guida
della fotocamera, errori con codice (`invite_invalid`), nome duplicato bloccato,
tema chiaro e scuro. Non sono stati provati: riconoscimento e iscrizione con un
volto reale (l’emulatore non ne fornisce), scansione QR fisica, un telefono
Android reale, tempi e memoria su dispositivo. Il gate di acquisizione non è una
prova di presenza.

## Controllo di profondità (9 novembre 2026)

`camera/FaceDepth.kt` e `camera/FrontDepthStream.kt` portano su Android il controllo TrueDepth di iOS,
dove è possibile. All'apertura della fotocamera l'app cerca una fotocamera frontale di sola profondità
(`DEPTH_OUTPUT` senza `BACKWARD_COMPATIBLE`) e, se c'è, ne legge le mappe `DEPTH16` con Camera2 accanto
a CameraX. Stessi criteri di iOS per il rilievo (≥ 1 cm sul piano migliore, 10°–90° percentile) e per
la quota (≥ 80% delle letture durante i 2 s, almeno 5); al posto della correlazione con la maglia ARKit,
che Android non misura, il naso deve sporgere di ≥ 4 mm rispetto a occhi e bocca dopo aver tolto una
quadrica. Senza una fotocamera così, o se il sistema non la apre, il controllo non esiste e i dettagli
dell'esito lo dicono. Provato solo su mappe sintetiche (`FaceDepthMathTest`, 7 test) e, sull'emulatore
senza profondità, nel caso «non disponibile»; non su un telefono con profondità frontale. La mappatura
fra fotocamera a colori e di profondità assume stesso orientamento e campo visivo (approssimata).
