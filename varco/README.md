# Varco

Varco è un sistema di identificazione facciale 1:N in cui il server lavora solo
su dati cifrati con TFHE. Il telefono calcola l'embedding del volto, lo quantizza
e lo cifra; il server confronta il probe cifrato con una galleria di template in
chiaro, ciascuno con la propria soglia, e restituisce un risultato cifrato: zero
se il volto viene rifiutato, altrimenti l'indice (da 1) del primo template con
la distanza minima, purché questa non superi la soglia di quel template. Solo il
telefono, che possiede la chiave segreta, può leggere la risposta. Il server non
vede l'embedding, il punteggio, il vincitore né l'esito.

## Architettura

- **Telefono.** L'app iOS (`ios/`) rileva il volto e calcola l'embedding con
  ONNX Runtime, poi chiama la libreria Rust `varco-client` (`client/`) tramite
  UniFFI. La libreria genera le chiavi, quantizza l'embedding, cifra il probe,
  verifica che stato e risposta del server appartengano al proprio contratto,
  alla propria chiave e allo snapshot della galleria interrogato, e decifra le
  tre cifre dell'ID.
- **Server.** `varco-server` (`service/`) tiene la galleria in chiaro e la chiave
  di valutazione caricata dal telefono, e valuta il circuito (`core/`). Le API
  HTTP locali sono `/stato`, `/chiave`, `/iscrivi`, `/varco` e `/reset`. In
  `server/` il servizio Python delle sessioni (`session_server.py`) crea stanze
  con inviti, avvia un `varco-server` per ogni partecipante e inoltra solo
  `/stato`, `/chiave` e `/varco`; `gateway.py` è la variante con un token fisso
  per dispositivo.
- **Pagina osservatore.** `server/static/` mostra lo stato della sessione
  (partecipanti, galleria, conteggi delle operazioni), mai i dati in chiaro dei
  volti.

## Struttura del repository

| Cartella | Contenuto |
|---|---|
| `core/` | crate `varco_core`: il circuito TFHE (punteggi, cifre, torneo, conteggi) |
| `wire/` | crate `varco-wire`: formato dei messaggi e delle chiavi, condiviso da server e client |
| `service/` | crate `varco-service`, binario `varco-server`: server HTTP e CLI di prova |
| `client/` | crate `varco-client`: client fidato con binding UniFFI e harness `varco-client` |
| `binding/` | `CONTRACT.json` (contratto del circuito) e `config.json` (configurazione del client) |
| `server/` | servizio delle sessioni, gateway, pagina osservatore, configurazioni di deploy |
| `ios/` | app iOS (SwiftUI, XcodeGen) |
| `models/` | manifest dei modelli ONNX (i pesi non sono nel repository) |
| `scripts/` | compilazione (`build.py`), modelli, demo delle sessioni |
| `tools/` | verifica del contratto e oracolo di regressione |

## Contratto

`binding/CONTRACT.json` fissa parametri TFHE-rs 1.8.1, profilo della query
(`full51`: embedding di 512 coordinate in `[-3, 3]` alla scala 2^51), formato
dell'uscita (tre LWE con cifre in base 15 alla scala 2^59), limiti della
galleria (fino a 3374 template), magic e limiti HTTP. L'identità del circuito è
lo SHA-256 di quel file; chiavi, probe e risposte la riportano, quindi artefatti
di un contratto diverso vengono rifiutati. Dopo una modifica:

```sh
python3 tools/contract.py --write
python3 tools/contract.py --check
```

## Compilazione ed esecuzione

Server e CLI (chiavi, cifratura e decifratura di prova):

```sh
cargo build --release -p varco-service
target/release/varco-server keygen chiavi/
RAYON_NUM_THREADS=16 target/release/varco-server serve 9005 512 273
target/release/varco-server encrypt chiavi/ probe.txt probe.ct
target/release/varco-server decrypt chiavi/ esito.ct
```

Il server ascolta solo su `127.0.0.1` e richiede esattamente 16 thread Rayon.
Una galleria si costruisce con `POST /iscrivi` (corpo `nome\tsoglia\n` seguito
dalle 512 coordinate), la chiave si carica con `POST /chiave`, la query con
`POST /varco`.

Harness del client, con le chiavi generate dalla libreria del telefono:

```sh
cargo build --release -p varco-client
target/release/varco-client keygen famiglia/
target/release/varco-client roundtrip famiglia/ http://127.0.0.1:9005 vettore.json
```

App iOS (macOS con Xcode, XcodeGen e i target Rust `aarch64-apple-ios` e
`aarch64-apple-ios-sim`):

```sh
python3 scripts/build.py ios            # libreria, binding, xcframework, progetto Xcode
python3 scripts/build.py ios --skip-models   # senza i pesi ONNX
```

Servizio delle sessioni in locale: `python3 scripts/demo_sessions.py prepare
--origin https://host`, poi `python3 scripts/demo_sessions.py run`
(vedere `server/README.md`).

## Test

```sh
cargo test --offline --workspace                     # core, wire, server, client
cargo test --offline --release -p varco_core -- --ignored --test-threads=1   # FHE reale con chiavi nuove
python3 tools/contract.py --check
python3 -m unittest discover -s server -p "test_*.py"
node server/static/tests/session-demo-test.cjs
```

L'oracolo di regressione esegue 53 casi (gallerie uniformi da 4, 16, 127 e 128
template e gallerie con soglie miste) contro un binario, decifra ogni risposta e
confronta codici e conteggi delle operazioni con `tools/oracle/reference.json`:

```sh
python3 tools/oracle/record.py target/release/varco-server chiavi-oracolo/ esecuzione/
python3 tools/oracle/compare.py esecuzione/results.json
```

I casi sono in `tools/oracle/fixtures.json` (probe, gallerie e codici attesi);
`record.py` genera chiavi nuove se la cartella delle chiavi è vuota.

La valutazione è deterministica: due esecuzioni con le stesse chiavi e gli stessi
probe producono risposte identiche byte per byte (`compare.py --same-keys`).

## Moduli e sezioni della tesi

| Modulo | Sezione | Contenuto |
|---|---|---|
| `core/src/params.rs`, `primitives.rs` | §2.5 | parametri, LWE/GLWE, key switch, blind rotation, estrazione |
| `core/src/keys.rs` | §3.4 | chiavi di valutazione: BSK ordinaria, BSK Head, chiave PFKS della finestra |
| `core/src/plan.rs` | §3.4 | dominio di Cauchy, soglia uniforme con sentinella o soglie miste, cifre note |
| `core/src/score.rs` | §3.4 | punteggio con riferimenti in chiaro |
| `core/src/digits.rs` | §3.4 | estrazione Head Start dei nibble, normalizzatori condivisi |
| `core/src/compare.rs` | §3.4 | torneo: tre PBS di segno pesate 4/2/1 meno 1/2 |
| `core/src/select.rs` | §3.4 | selettore con controllo rinfrescato a 512/1536, finestra di raggio 127, pack4 |
| `core/src/tournament.rs` | §3.4 | torneo del minimo e confronto finale con la soglia |
| `core/src/counts.rs` | §3.4 | conteggio delle operazioni riportato al client |

Ogni modulo inizia con una documentazione che spiega cosa calcola e perché.
