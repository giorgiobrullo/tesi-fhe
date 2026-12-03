# Core TFHE: minimo esatto e soglia del vincitore

Il crate `varco_core` valuta una galleria in chiaro su un probe cifrato e
restituisce tre cifre ID cifrate in base 15: zero se il vincitore viene
rifiutato, altrimenti `i+1`. Il vincitore è il primo template con il punteggio
minimo; viene accettato se il punteggio non supera la sua soglia. Le soglie
possono essere uniformi o diverse per ciascun template. Il servizio HTTP che
usa il crate è in `../service`.

## Moduli

I moduli seguono l'ordine del calcolo; ognuno ha una documentazione iniziale
che spiega cosa calcola e perché, con il riferimento alla sezione della tesi.

| Modulo | Contenuto |
|---|---|
| `params` | parametri TFHE-rs 1.8.1, scale dei plaintext, identificatori del contratto |
| `keys` | bundle delle chiavi di valutazione (KSK/BSK ordinarie, BSK Head, chiave PFKS della finestra) e validazione |
| `plan` | dominio dei punteggi (Cauchy), modalità della soglia, piano del torneo con le cifre note |
| `primitives` | key switch, blind rotation, estrazione e piccole operazioni su LWE/GLWE |
| `score` | punteggi cifrati contro template in chiaro |
| `digits` | estrazione Head Start dei tre nibble con normalizzatori condivisi |
| `compare` | tre PBS di segno pesate 4/2/1 meno 1/2 |
| `select` | controllo del selettore rinfrescato, selezione PFKS, gruppi pack4 |
| `tournament` | torneo del minimo e confronto finale con la soglia |
| `counts` | registro delle operazioni riportato negli header `X-Pbs`, `X-Ks`, `X-Pfks`, `X-Marginals` |

## Contratto

L'ingresso è un GLWE nativo con due polinomi di 2048 coefficienti (profilo
`full51`, scala 2^51); l'uscita è formata da tre LWE nativi da 2049 parole a
scala 2^59, che il client ricompone come `low + 15 * middle + 225 * high`.
Sono ammessi da 1 a 3374 template con coordinate in `[-3, 3]` e un dominio di
Cauchy largo al massimo 4096 punteggi. L'identificatore del core è
`head-pfks-refresh4-12-w127-pack4-b22-mean2-three-id-winner-threshold.v3` ed è
registrato in `binding/CONTRACT.json`.

## Test

```sh
cargo test --offline -p varco_core
cargo test --offline --release -p varco_core -- --ignored --test-threads=1
```

Il primo comando esegue i test senza chiavi: pianificazione, registro delle
operazioni (confrontato con gli header di un'esecuzione di riferimento), modello
in chiaro del torneo, geometria della finestra e ricostruzione delle tabelle
condivise. Il secondo genera chiavi nuove ed esegue tre query cifrate reali.
Nessuno dei due misura la latenza o dimostra un limite alla probabilità di
fallimento del circuito.
