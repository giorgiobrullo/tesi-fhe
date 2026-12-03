# Foto oltre 4.096 pixel: correzione dell'app e nuova prova (1 dicembre 2026)

Il relatore ha osservato che scartare sei delle 23 foto NASA perché superano 4.096 pixel per lato è un limite dell'app, non del sistema. L'app iOS ora riduce queste immagini a 4.096 pixel sul lato maggiore, mantenendo le proporzioni, invece di rifiutarle (`varco/ios/Varco/Services/ImagePreprocessing.swift`, `RGBImage.decode`, con ImageIO). La versione per Android non legge file nell'uso normale, perché riceve soltanto i fotogrammi della fotocamera; per la prova analoga è stato aggiunto `StillImage.decode` (`varco/android/app/src/main/java/it/tesifhe/varco/model/StillImage.kt`), con la stessa regola, usato anche dal ritratto dell'emulatore, e un test strumentato (`app/src/androidTest/.../StillImageParityTest.kt`) che passa una foto alla catena dell'app come se fosse i tre fotogrammi di un'acquisizione.

Le sei foto più grandi misurano da 4.550×5.688 a 6.708×8.956 pixel (nasa-alt-010, 011, 012, 028, 048, 049).

## iOS (cartella `ios/`)

Stesso banco di prova del 26 novembre (`2026-11-26-immagini/ios`), stesso simulatore iPhone 18 Pro Max (iOS 27.2) e stessi 401 file originali, con i sorgenti corretti. Esiti in `ios/summary.json` e `ios/decisions.csv`.

- NASA: 23 query su 23, 23 riconoscimenti corretti, codice uguale a Python sullo stesso file in 23 casi su 23 (prima 17 su 23, sei `invalidImage`).
- Sconosciuti: 378 query, due accettati (gli stessi ID 103 e 5), codice uguale a Python e alla misura del 26 novembre in 378 casi su 378.

## Android (cartella `android/`)

Emulatore Android 16 (AVD varco-pixel9, arm64-v8a), build di sviluppo dai sorgenti del 1 dicembre, ONNX Runtime 1.22.0, stesse foto copiate nella memoria privata dell'app. Esiti in `android/summary.json` e `android/decisions.csv`.

- NASA: 23 query su 23, 23 riconoscimenti corretti; le sei foto grandi sono state ridotte a 4.096 pixel.
- Sconosciuti: 378 query, due accettati, gli stessi della catena iOS e di Python.
- Su tutte le 401 foto il codice coincide con iOS e con Python. I vettori interi differiscono da quelli iOS al più di un'unità per coordinata, nel 2,6% delle coordinate, da 4 a 75 su 512 per foto (mediana 12). La causa non è stata isolata (decodifica JPEG, versioni di ONNX Runtime 1.20.0 e 1.22.0).

Risultati grezzi, inclusi i vettori, in `tmp/native-originals-ios-20261201` e `tmp/native-originals-android-20261201` (privati).

## Riproduzione

```sh
sh docs/validazione/ridimensionamento-2026-12-01/ios/run.sh A3055554-B6D7-4EE6-8748-C51190AD958B
python3 docs/validazione/ridimensionamento-2026-12-01/ios/analyze.py
# Android: installare app-debug.apk e app-debug-androidTest.apk, copiare tmp/native-originals-android-20261201/parity.tar
# in files/ dell'app con run-as, poi
adb shell am instrument -w -e class it.tesifhe.varco.model.StillImageParityTest dev.giorgiobrullo.varco.test/androidx.test.runner.AndroidJUnitRunner
adb shell run-as dev.giorgiobrullo.varco cat files/parity/results.jsonl > tmp/native-originals-android-20261201/results.jsonl
python3 docs/validazione/ridimensionamento-2026-12-01/android/analyze.py
```

## Android su telefono fisico (cartella `android-telefono/`)

Xiaomi POCO F1 (Snapdragon 845, Android 15), stessa prova con una build di sviluppo installata accanto all'app già presente sul telefono (`./gradlew -PparitaSuTelefono assembleDebug assembleDebugAndroidTest`, identificativo `dev.giorgiobrullo.varco.prova`), poi disinstallata insieme alle foto. Esiti in `android-telefono/summary.json`.

- NASA: 23 su 23 riconoscimenti corretti; sconosciuti: due accettati su 378, gli stessi.
- Codice uguale a iOS e Python su tutte le 401 foto; vettori al più a un'unità da iOS, nel 2,6% delle coordinate; vettori identici a quelli dell'emulatore in 324 foto su 401.
- Tempo per foto (decodifica, rilevamento, allineamento, riconoscimento e quantizzazione): mediana 1,1 s, massimo 2,7 s.

## Orientamento EXIF e test dedicati (stesso giorno, dopo)

Le due app ora applicano l'orientamento EXIF salvato nella foto (iOS: miniatura ImageIO con trasformazione, solo per immagini oltre il limite o con orientamento diverso da 1; Android: `ExifInterface` e rotazione senza filtro in `StillImage.decode`). I fotogrammi della fotocamera non hanno orientamento e seguono il percorso di prima. Nessuna delle 401 foto di prova ha il campo di orientamento (controllato con `sips`), e la catena Python di riferimento (`reference_chain.py`, PIL senza `exif_transpose`) non lo applica; il riferimento congelato non è stato modificato.

Test aggiunti, entrambi passati: `ios/ParityHarness/Tests/AppChainParityTests/StillImageDecodingTests.swift` (3 test nel simulatore) e `android/app/src/androidTest/.../StillImageTest.kt` (3 test nell'emulatore, insieme ai 2 di `AlignmentParityTest`). Le prove complete rifatte con il codice nuovo (`ios-exif/`, `android-exif/`, risultati in `tmp/native-originals-*-exif-20261201`) danno vettori identici a quelli delle prove precedenti su 401 foto su 401, su iOS e su Android; l'app iOS compila.
