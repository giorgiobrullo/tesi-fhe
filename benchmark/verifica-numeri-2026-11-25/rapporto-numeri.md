# Rapporto numeri, round 13 (registro completo)

Base: `parts/01..06-*.tex` al commit 86b6a71 e `verifica13/main-layout.txt`. Le righe citano il sorgente
(`01:231` = `parts/01-introduzione.tex`, riga 231). Radice dei record: `` (abbreviata `R/`).
Script di ricalcolo in `verifica13/numeri-work/` (s01..s08), eseguiti con `uv run --no-sync python`.

Stati: **RIC** = RICALCOLATO OK (rifatto da me dai dati grezzi o dall'aritmetica), **REC** = TROVATO NEL RECORD
(letto nel record primario, non rieseguito), **DIV** = DIVERSO, **SENZA** = SENZA RECORD.

## Sintesi

- Righe del registro: 226 (molte raggruppano più numeri della stessa frase o tabella). RIC 124, REC 100,
  non verificato 2, DIV 0. Nessuna riga è SENZA RECORD in senso stretto: 7 numeri sono giusti ma privi di un record
  scritto (elencati in fondo: nell'archivio manca lo script o il file che li ha prodotti; 4 li ho ricalcolati dai dati).
- Finding: **alta 0, media 1, bassa 2**. Note senza modifica: 6.
- Coerenza fra capitoli: nessuna quantità ha due valori diversi. Controllate 31 quantità ripetute (tabella dedicata).
- Già verificati ieri e non rifatti, come da consegna: Concrete 44/81/22 PBS e 158,7/237,9/74,8 s; pareggi 1,3-1,4%;
  53 casi con 1.175/1.143/538. Per gli ultimi tre conteggi ho comunque una conferma indipendente (s06: simulazione
  del torneo, senza usare il codice di Varco).
- Un ricalcolo (s03, graduatoria per suddivisione a 4.300 iscritti) è durato 5 min 40 s, più del previsto dalle regole.
  Non l'ho ripetuto.

## Finding

### F1 (media, NUOVO). La perdita "marcata" con tre valori viene dalla regola della scala, non dai tre valori

- **Dove.** `03:204-209`: «Arrotondare le coordinate a sette valori interi, cioè a tre bit con segno, costa poco in
  riconoscimento, mentre con tre soli valori la perdita diventa marcata. […] del 95,93\% a tre bit e del 91,75\% a
  due, in entrambi i casi con la scala fissata con il criterio descritto di seguito.»
- **Perché.** Il 91,75% è esatto, ma è misurato con δ = percentile 99,5 / B e B = 1, cioè δ ≈ 0,123. Con quella scala
  l'83,5% delle coordinate diventa zero. Tenendo i tre valori {−1, 0, 1} e cambiando solo la scala la DIR torna vicina
  a quella a tre bit. La frase iniziale attribuisce la perdita al numero di valori, e il lettore conclude che una
  quantizzazione ternaria costi quattro punti. La condizione sulla scala è scritta, ma la conclusione generale è più
  forte della prova.
- **Evidenza** (`numeri-work/s08_ternario.py`, stesso protocollo di `benchmark/rimisura_1n.py`, ResNet100, VGGFace2,
  1.000 iscritti, semi 0-4):

  ```
  B=1 scala 0.1229: DIR media 91.75  coordinate a zero 83.5%     <- valore della tesi
  B=1 scala 0.0820: DIR media 95.59  coordinate a zero 64.4%
  B=1 scala 0.0615: DIR media 95.65  coordinate a zero 51.1%
  B=1 scala 0.0410: DIR media 95.82  coordinate a zero 35.5%     <- stessa delta della configurazione adottata
  ```
  Riferimenti dallo stesso script di base (`s05_quant2.py`): virgola mobile 95,98, tre bit 95,93.
- **Classificazione rispetto ai round precedenti.** NUOVO. Il round 5 ha aggiunto la clausola sulla scala e il round 6
  ha riprodotto il numero (91,79 con il percentile per scena); nessuno ha misurato quanto dipenda dalla scala.
- **Correzione minima** (non allunga il paragrafo: sostituisce la prima frase e toglie la clausola finale):

  > Arrotondare le coordinate a sette valori interi, cioè a tre bit con segno, costa poco in riconoscimento. Con
  > ResNet100 su VGGFace2 e 1.000 iscritti la DIR media su cinque suddivisioni è del 95,98\% in virgola mobile e
  > del 95,93\% a tre bit, e con tre soli valori scende al 91,75\% se la scala segue lo stesso criterio, descritto
  > di seguito.

  Così sparisce «la perdita diventa marcata» come affermazione generale. Non conviene aggiungere il 95,82%: sarebbe una
  misura nuova, non registrata nell'archivio.

### F2 (bassa, GIÀ SEGNALATO COME DUBBIO NEL ROUND 11, ORA CONFERMATO). Il dato sui pareggi rinvia a un commit che non lo contiene

- **Dove.** `02:346-348`: «Sulle gallerie di prova del progetto accade nell'1,3--1,4\% delle ricerche di sconosciuti,
  e in nessuna ricerca di iscritti~\cite{researchArchive}.» La voce (`bibliografia.tex:216-221`) fissa il commit
  `b3cac5f`, «Consultato il 5 novembre 2026».
- **Perché.** Il numero è giusto (rieseguito ieri), ma lo script che lo produce non è nell'archivio citato e non c'è
  un file di risultati. Chi apre quel commit non lo trova.
- **Evidenza.**
  ```
  $ git cat-file -e b3cac5f:benchmark/pareggi_minimo.py   -> assente (OUT)
  $ git status --short benchmark/pareggi_minimo.py        -> ?? benchmark/pareggi_minimo.py
  $ git log -1 --format='%h %ad' b3cac5f                  -> b3cac5f33 2026-10-07
  $ git ls-tree -r b3cac5f --name-only | rg -i "paregg|tie"   -> nessun file pertinente
  ```
  Round 11 (`verifica11/rapporto-cap12.md:84`) lo aveva lasciato fra i punti non verificati; round 12 non ha aperto
  l'archivio.
- **Correzione minima.** Togliere `~\cite{researchArchive}` da `02:347` (il capitolo 3 dichiara già a `03:19` dove
  sono gli esperimenti), oppure, senza toccare il testo, aggiungere `benchmark/pareggi_minimo.py` all'archivio e
  aggiornare commit e data nella voce bibliografica. La seconda via non cambia la lunghezza.

### F3 (bassa, NUOVO). «circa quattro volte più stretto» non è ciò che mostra la prova citata subito dopo

- **Dove.** `03:248-250`: «Passare da 512 a 128 coordinate rende l'intervallo circa quattro volte più stretto e toglie
  appena due bit, e infatti in quella prova gli score passano da 14 a 12~bit, segno compreso.»
- **Perché.** I due bit sono confermati. L'intervallo osservato in quella prova si restringe però di 3,2 volte, non
  di quattro: la proporzionalità alla dimensione è il limite teorico, e la frase con «infatti» lega le due cose.
- **Evidenza.** `R/benchmark/results/argmin_dimensione_pbs_2026-11-24.txt`:
  `score inputset min/max 1406 4417` (512 coordinate, ampiezza 3.011) e `score inputset min/max 549 1498`
  (128 coordinate, ampiezza 949); 3.011/949 = 3,17. `R/benchmark/results/argmin_dimensione.csv`: `bit_punteggio` 14 e 12.
- **Correzione minima.** «rende l'intervallo tre o quattro volte più stretto» oppure «al più quattro volte più stretto».

## Note (nessuna modifica richiesta)

1. `03:326-328` (primo programma TFHE-rs, 50 s, 49 s, 1 s). La tesi segue il file grezzo
   `R/experiments/13_tfhe_rs_headtohead/results/argmin_tfhe_rs.txt` (`8 | 49.86s | 1.05s | 7 | OK`). Il riassunto
   `RISULTATI.md` della stessa cartella riporta una misura più vecchia (100,6 s, di cui 1,78 s). I due record
   discordano fra loro, la tesi è coerente con quello grezzo.
2. `05:158-159`, «circa $3/26\approx12\%$». 3/26 = 11,54%. Il limite esatto è 1 − 0,05^(1/26) = 10,9%, e la regola
   del tre è data dalla fonte per n > 30 (`eypasch1995rule.pdf`, riga 34). Con «circa» regge.
3. `03:230-231` (PCA su ResNet50: 95,80 / 94,43 / 86,77). Il record è su VGGFace2, 1.000 iscritti, una suddivisione
   (`R/benchmark/scaling_dimensione.py`, `ISCRITTI = 1000`). La tesi non lo dice. Non cambia la conclusione.
4. `03:267-271` (troncamento). La tesi non dice che le suddivisioni sono venti e gli sconosciuti 2.000 per
   suddivisione. Non cambia la conclusione.
5. `04:381`, «Il 3 novembre 2026 una richiesta dall'iPhone 17 Pro». Il record primario
   (`R/varco/server/deploy/README.md:4-8`) data al 3 novembre l'aggiornamento e riporta la richiesta «con questa
   versione»; la data della richiesta è scritta solo in `R/tesi/revisioni/2026-11-05/misure-server.md` («19,1 s,
   3 novembre»). Non c'è un log grezzo della richiesta.
6. `05:248` e `03:824`. 1,96 s (cap. 5, 127 iscritti, galleria pubblica, soglia 273, TFHE-rs 1.8.1) e 1,82 s (cap. 3,
   127 identità DigiFace, soglia 4, TFHE-rs 1.7.0) non sono la stessa misura. La tesi lo dichiara a `05:255-257`.

## Registro

### Capitolo 1

| Riga | Numero e che cosa misura | Fonte primaria | Stato |
|---|---|---|---|
| 01:231 | fra 50 e 192 score, in mediana (Bassit) | `tesi/fonti/pdf/bassit2025recovery.pdf` (pdftotext r. 58, 201, 559-561) | REC |
| 01:251-253 | M4 Max, 16 thread, 120 iscritti, circa 1,9 s | `tesi/revisioni/2026-11-05/misure-server-mac.csv`: mediana 1,876 (s06) | RIC |
| 01:253, 310 | obiettivo di dieci secondi | `ultimo-meeting-transcription.md:257` | REC |
| 01:256 | circa 21 µs in chiaro con NumPy | `tesi/revisioni/2026-11-06/misura-chiaro/risultati.txt`: 20,9 µs | REC |
| 01:257 | macchina virtuale con quattro core | `misure-server.md` («4 core Neoverse-N1») | REC |
| 01:258 | circa 18,6 s sul server | `misure-server-vm.csv`: mediana 18,558 (s06) | RIC |
| 01:308 | da 64 a 128 iscritti | `ultimo-meeting-transcription.md:219` | REC |
| 01:338, 360 | galleria pubblica di 120 persone | `varco/server/presets/public-120.json`: 120 voci (s06) | RIC |
| 01:347-349 | ID 17, 58, 11 (Meir, McAuliffe, Ride) | preset + query `nasa-alt-010:encoded` (s06) | RIC |
| 01:351-353 | score −266, 449, 459 | idem: `(17,-266) (58,449) (11,459)` | RIC |
| 01:356 | soglia di ID 17 pari a 273 | `public-120.json` `threshold` 273 | RIC |
| 01:364-366 | quantità comune 616; −266+616 = 350 | ‖q‖² = 616, D = 350 (s06) | RIC |
| 01:403 | un milione di iscritti (IDFace) | `kim2025idface.pdf` r. 52, 92 | REC |
| 01:440 | score interi di 12 bit | `demo/calibra.py:48`; ampiezza massima 3.381 (s07) | RIC |
| 01:452 | tre contributi | conteggio dell'elenco, 3 voci | RIC |

### Capitolo 2

| Riga | Numero e che cosa misura | Fonte primaria | Stato |
|---|---|---|---|
| 02:163-168 | δ = 0,25, B = 2: 0,6 → 2,4 → 2 → 0,5; 0,8 → 3,2 → 3 → 2 → 0,5 | aritmetica | RIC |
| 02:175 | δ ≈ 0,041 e B = 3 | percentile 99,5 / 3 = 0,04098006 (s01, s07) | RIC |
| 02:181, 196 | 512 dimensioni | `varco/binding/CONTRACT.json` `dimension` 512; cache (51.786 × 512) | RIC |
| 02:183 | norme quadratiche fra circa 570 e 700 | 572-693 su 51.786 embedding (s01); 696 il massimo delle gallerie fuse (s07) | RIC |
| 02:295-313 | figura Anna e Luca: norme 5, 15, 5; u; q = (2,3), g₁ = (3,2), g₂ = (−3,2); 106 e 50; 0,96 e 0; 0,08 e 2; S₁ = −11, S₂ = 13; 2 e 26 | aritmetica (17 valori) | RIC |
| 02:319 | δ = 1/4 e B = 4 nella didascalia | coerente con la figura (massimo 3 ≤ 4) | RIC |
| 02:346 | 1,3-1,4% di pareggi fra gli sconosciuti, zero fra gli iscritti | verificato ieri; vedi F2 per la citazione | REC |
| 02:354-355 | soglia 273, mediana di sette calibrazioni | s07: `[258,245,288,244,273,296,273]`, mediana 273 | RIC |
| 02:356 | soglia 4 per DigiFace | `varco/binding/config.json` `T_sintetico_digiface` 4 | REC |
| 02:428, 433 | obiettivo dell'1% | `demo/calibra.py:45` `TARGET_FPIR = 0.01` | REC |
| 02:450 | intervalli al 95% | scelta di metodo, coerente con i quattro intervalli ricalcolati | RIC |
| 02:506 | modulo 16, −1 e 15 | aritmetica | RIC |
| 02:598-604, 611-615 | Q = 64, Δ = 16; codifiche 0, 16, 32, 48; distanza 8; confini 8, 24, 40, 56; settore di 0 da 57 a 63 e da 0 a 7 | aritmetica | RIC |
| 02:617-624 | s = (1,0,1), a = (5,12,7), prodotto 12, b = 45 | aritmetica | RIC |
| 02:627-633 | fase 33 → m = 2; errore 9 → corpo 53, fase 41 → 3; otto possibilità | aritmetica | RIC |
| 02:637 | 3 + 1 → 64 ≡ 0 | aritmetica | RIC |
| 02:702 | esempio L = 4 | algebra | RIC |
| 02:719-730 | esempio d = 2 del prodotto fra polinomi, fattore −2 | algebra | RIC |
| 02:738 | varianza moltiplicata per 4‖gᵢ‖² | pesi −2g, somma dei quadrati | RIC |
| 02:795-796 | 2L spostamenti distinti | algebra | RIC |
| 02:838-845 | n = 2, s = (1,0), Q = 64, 2L = 32, maschera (10,6), corpo 28, m = 2, Δ = 8, errore 2; (5,3), 14; indirizzo 9; esponente −9 | aritmetica | RIC |
| 02:858 | Q = 2⁶⁴, n = 859, L = 2.048 | `CONTRACT.json` `parameters`; `tfhe-1.8.1/.../p_fail_2_minus_64/ks_pbs.rs:80-102` | REC |
| 02:859-861 | 4.096 indirizzi; divisione per 2⁵²; 12 bit tenuti, 52 scartati | aritmetica | RIC |
| 02:863-864, 869 | 859 CMux, polinomi di 2.048 coefficienti, cifrati di dimensione 2.048 riportati a 859 | parametri sopra | REC |
| 02:888-891 | 37 = 3·10 + 7, cifre da 0 a 9 | aritmetica | RIC |
| 02:922-937 | L = 16: codifiche 0, 4, 8, 12; blocco di 4; indirizzi 30 e 31 ↔ coefficienti 14 e 15; 8 → 9; 10 nel blocco di m = 3 | aritmetica | RIC |
| 02:990-999 | didascalia: 2L = 32, indirizzi da 16 a 31, X⁻⁹ | coerente con il testo | RIC |
| 02:1003-1007 | p = 16; Δ = 2⁶⁴/(2·16) = 2⁵⁹; 2.048/16 = 128; 2⁵⁹/2⁵² = 128; meno di 64 posizioni | aritmetica; `digit_delta_log` 59 | RIC |
| 02:1013-1014 | con un bit in più L sale a 4.096 | `ks_pbs.rs:104-108, 272-276, 416-420, 536-540` (tutti i set a 5 bit: 4096) | REC |
| 02:1035-1038 | N − 1 confronti, ⌈log₂N⌉ livelli; con otto: 4, 2, 1 | aritmetica | RIC |
| 02:1128 | circa 2⁻⁶⁴ | `ks_pbs.rs:79, 98`: `p-fail = 2^-64.088`, `2-norm = 15` | REC |
| 02:1144-1145 | 2⁻¹²⁸ in IND-CPA-D, 2⁻⁶⁴ in IND-CPA | `tesi/fonti/pdf/tfhersSecurity-2026-11-05.txt:122` | REC |
| 02:1154-1155 | 3/t; 3·10⁻³ con mille prove | `eypasch1995rule.pdf` r. 29-34; aritmetica | RIC |

### Capitolo 3

| Riga | Numero e che cosa misura | Fonte primaria | Stato |
|---|---|---|---|
| 03:27-28 | M4 Max, 16 core (12 + 4), 64 GiB, 16 thread | `misure-server.md` («16 core (12 performance + 4 efficiency), 64 GiB») | REC |
| 03:31 | Linux x86-64, 12 core, 94 GB | `experiments/10_argmin_struttura/RISULTATI.md:7` | REC |
| 03:33-35 | 127 identità DigiFace, limite 128, 512 coordinate, soglia unica | `docs/percorso-sperimentale-20260920.md` («N127/D512/T4») | REC |
| 03:64-66 | PCA 98,8% su Olivetti, 32,4% su LFW | `experiments/07_descrittori_locali/README.md:15` | REC |
| 03:71 | LBP 74,8%, HOG 64,8% su LFW | idem `:16-17`; `results/ricerca_lfw.csv` (0,748 e 0,648) | REC |
| 03:74-76 | DIR fra 0,6% (PCA) e 2,2% (HOG) su VGGFace2 | `benchmark/results/identificazione_1n.csv` (0,006 e 0,022) | REC |
| 03:83 | DigiFace: dal 10,4% di HOG al 94,2% | idem (0,104 e 0,942) | REC |
| 03:85-86 | VGGFace2, 50 iscritti, una suddivisione: dal 2,2% al 96,0% | idem (0,022 e 0,96); `identificazione_1n.py:43, 83` (`MAX_ID = 100`, `seed=0`) | REC |
| 03:88 | cinque punti di riferimento | allineamento standard; `04:184` coerente | REC |
| 03:97-98 | cinque reti, 512 coordinate | conteggio (3 + 2); cache 512 | RIC |
| 03:108, 145 | quindici suddivisioni | `benchmark/rimisura_1n.py` `K = 15` | RIC |
| 03:111-112 | sotto il punto fino a 2.000; 1,2 punti a 4.300 | s03: a 2.000 95,83 − 94,95 = 0,88; a 4.300 95,36 − 94,14 = 1,22 | RIC |
| 03:113 | circa 4 milioni di parametri | `alansari2023ghostfacenets.pdf` r. 169 (3,95M) | REC |
| 03:115-117 | 87,2% / 86,0% / 95,5% a 4.300, una suddivisione | `benchmark/results/scaling_modelli.csv` (0,8719; 0,8601; 0,9548) | REC |
| 03:127, 131-141 | figura: 20 valori (50, 250, 1.000, 2.000, 4.300 per quattro modelli) | s03: tutti e 20 identici al secondo decimale | RIC |
| 03:148 | tre foto in galleria per persona | s03: `foto/iscritto 3.0` (sei foto per identità, metà in galleria) | RIC |
| 03:158-160 | DigiFace, 4.000 iscritti, una suddivisione: AdaFace +0,9 su ResNet50 e +1,6 su ResNet100 | `scaling_grande.csv`: 82,29 − 81,37 = 0,92; 82,29 − 80,70 = 1,59 | RIC |
| 03:160-161 | su VGGFace2 a 4.000 ResNet100 è primo | `scaling_modelli.csv`: 95,53 contro 95,01 e 94,49 | RIC |
| 03:165-167 | da 1.000 in su primo in tutte le quindici | s03: 15/15 a 1.000, 2.000, 4.300 | RIC |
| 03:167-168 | a 4.000 e 4.300 primo in tutte e venti | `adaface_per_seed.csv` (s03): 20/20 e 20/20 | RIC |
| 03:168-169 | a 50 e 250 pochi decimi, molte suddivisioni alla pari | s03: scarti 0,31 e 0,33; a 50, 11 pareggi su 15 | RIC |
| 03:173 | score entro 12 bit | vedi 03:221-224 | RIC |
| 03:185-187 | 4.000 persone, riferimenti da tre foto, cinque suddivisioni: 95,27% → 99,21% | `benchmark/results/multiframe.csv` (0,9527 e 0,9921); `multiframe.py` (5 semi) | REC |
| 03:189 | tre fotogrammi | `varco/ios/Varco/Services/LocalEmbeddingEngine.swift:46` (`frameCount == 3`) | REC |
| 03:204-205 | sette valori = tre bit con segno; tre valori | aritmetica | RIC |
| 03:206-208 | 1.000 iscritti, cinque suddivisioni: 95,98% / 95,93% / 91,75% | s05: 95,98 / 95,93 / 91,75. **Nessun record scritto.** Vedi F1 | RIC |
| 03:210 | 512 coordinate in {−3,…,3}, B = 3 | `CONTRACT.json` `coordinates [-3,3]` | REC |
| 03:211-213 | δ ≈ 0,041; 99,5%; Bδ ≈ 0,12 | s01: percentile 99,5 = 0,12294; frazione ≤ 3δ = 0,99500 | RIC |
| 03:215 | saturazione dello 0,1% circa | s01: 0,0997%. **Nessun record scritto** | RIC |
| 03:218 | norma quadratica massima 1.024 | `CONTRACT.json` `maximum_norm2` 1024 | REC |
| 03:221-224 | al più 3.381 interi; 2¹² = 4.096; 12 bit | s07: larghezze `[3381,3309,3305,3301,3321,3313,3313]`; `config.json` `width_max` 3381 | RIC |
| 03:225 | norma sotto 700 | s01: massimo 693; s07: 696 | RIC |
| 03:230-231 | PCA su ResNet50: 95,80% / 94,43% / 86,77% | `benchmark/results/scaling_dimensione.csv` (0,958; 0,9443; 0,8677). Nota 3 | REC |
| 03:234-239 | Concrete: quattro candidati, quattro bit, 158,7 s e 44 PBS; 237,9 s e 81; 74,8 s e 22, risultato sbagliato | verificato ieri; `argmin_dimensione.csv` coincide | REC |
| 03:243 | N − 1 confronti | aritmetica | RIC |
| 03:248-250 | circa quattro volte; due bit; da 14 a 12 bit | `argmin_dimensione.csv` 14 e 12; intervalli 3.011 e 949. Vedi F3 | REC |
| 03:257-258 | a 512 blocchi solo per la prima coppia, a 128 per tutte | `argmin_dimensione_pbs_2026-11-24.txt`: `lt1 11, lt2 2, lt3 3` contro `lt1 11, lt2 11, lt3 11` | REC |
| 03:266-271 | 1.000 iscritti, una foto, cinque bit su 11: falsi accessi 3,7%; −0,5 punti; con otto bit meno di 0,1 | s04: 11 bit; 3,73%; 0,52; 0,07. **Nessun record scritto** (il CSV in archivio è a quattro bit per coordinata) | RIC |
| 03:274 | 12 bit, tre cifre in base 16 | aritmetica | RIC |
| 03:295 | query nulla più 512 query unitarie | algebra (score affine) | RIC |
| 03:314-319 | quattro candidati, 64 coordinate fra −2 e 2: da 78 a 36 s; otto candidati mai sotto 69 s | `experiments/10_argmin_struttura/RISULTATI.md` (78,3; 36,1; 69,1) | REC |
| 03:326-328 | circa 50 s con otto candidati e 64 coordinate, quasi 49 s di score e 1 s di minimo | `experiments/13_tfhe_rs_headtohead/results/argmin_tfhe_rs.txt`: 49,86 e 1,05. Nota 1 | RIC |
| 03:406-407 | 127 iscritti, 5.600 rotazioni, circa 7,8 s | `benchmark/results/fhe_digiface_exact_paired_a28_a29_2026-09-02.md` (5.600); percorso (7,787) | REC |
| 03:409, 868 | TFHE-rs 0.11.3 | `experiments/14_pipeline_tfhe_rs/Cargo.lock:463-464` | REC |
| 03:416-417 | 4.965, 4.273, 3.655, 3.390; da 7,8 a 4,4 s | paired a28/a29 (4.965), a29/a33 (4.273), `fhe_digiface_exact_primary_a38…md:43` (3.655), `findings.md:417` (3390); percorso (4,400) | REC |
| 03:421, 868, 874 | TFHE-rs 1.7.0 | `experiments/21_…/README.md`; `experiments/16_common_mask_poc/Cargo.toml:7` | REC |
| 03:432-437 | 512 coordinate, coefficiente di X⁵¹¹, grado sotto 2.048 | algebra (grado massimo 1.022) | RIC |
| 03:448 | intero fra 0 e 4.095 | 12 bit | RIC |
| 03:461 | ⌊S/256⌋ | aritmetica | RIC |
| 03:484-485 | prima lettura quattro bit, seconda cinque | `varco/core/src/digits.rs:160` | REC |
| 03:489-490 | 32 valori, blocchi di 64 posizioni | `digits.rs:85-86`; 2.048/32 = 64 | RIC |
| 03:491 | resto moltiplicato per otto o per sedici | `digits.rs:160` (spostamento di 3 e 4 bit) | REC |
| 03:493 | base 2¹⁵ su due livelli | `CONTRACT.json` `head_base_log` 15, `head_level` 2 | REC |
| 03:511-519 | 459 = 1·256 + 12·16 + 11 = 1·256 + 11·16 + 27; 27 → 11 con riporto 1; 11 → 12 | aritmetica | RIC |
| 03:533-540 | r fra 0 e 31; sedici copie valgono r − 16; copia per −16; con 27 danno 11 | verifica algebrica dei due casi (r < 16, r ≥ 16) | RIC |
| 03:547-548 | rotazioni per score da sei a quattro | 2 + 2·2 e 2 + 2 | RIC |
| 03:551-552 | 4.096 valori, tre famiglie di chiavi | `findings.md` F88 («4096 input, quattro modalità e tre chiavi») | REC |
| 03:554-555 | 12% circa, 24 coppie, una famiglia | `experiments/20_normalizzatori_carry/README.md:7` (12,39%, 24/24) | REC |
| 03:567-568 | differenze fra −15 e 15, 31 valori, un PBS ne distingue 16 | aritmetica | RIC |
| 03:574 | pesi 4, 2 e 1, mezza unità | aritmetica della dominanza | RIC |
| 03:584-585 | indirizzo 512 (sinistro) e 1.536 (destro) | `CONTRACT.json` `selection_window.center` 1536; `rumore/README.md` («512/1536») | REC |
| 03:609-615 | base 15; 15³ − 1 = 3.374; 15² − 1 = 224 | aritmetica; `CONTRACT.json` `maximum_size` 3374 | RIC |
| 03:652-662, 713-723 | figura del torneo: 120, 95, 95, 140; soglie; 120 = 7·16 + 8, 95 = 5·16 + 15; segni 0, +1, −1; somma +0,5 | aritmetica | RIC |
| 03:733 | iscritti da 1 a 14 con cifra intermedia zero | aritmetica | RIC |
| 03:740-741 | da uno a quattro confronti negli ultimi livelli, 16 thread | struttura del torneo | RIC |
| 03:744 | ulteriore 6,6% | `findings.md` F90 (6,596842%, 96 terne, due famiglie) | REC |
| 03:754-757 | quindici valori da −7,5 a 6,5; 128 posizioni per unità; sette positivi a 64, 192, 320 | aritmetica | RIC |
| 03:759-760 | dati a 41 posizioni, 20 per lato | `docs/selector-repair-20260920.md` («offset 0/41/82 e margine ±20») | REC |
| 03:764-768 | atteso 320, arrivato a 341, finestra 300-340, identità 75 invece della 1 | idem (riga del 19 settembre) | REC |
| 03:772-776 | ±½ a 64 posizioni; margine da 20 a 63; 1.024 posizioni; raggio 127 | aritmetica; `CONTRACT.json` `refresh_margin` 63, `radius` 127 | RIC |
| 03:777 | rigenerato a 1.534, due posizioni dal centro | `selector-repair-20260920.md:98` | REC |
| 03:779-780 | circa il 13% in più | `percorso-sperimentale-20260920.md` (+13,1659%) | REC |
| 03:785-798 | gruppi di quattro a 0, 256, 512, 768; 1.536 + o; 512 + o; quinto dato a 1.024 | `CONTRACT.json` `payload_offsets`; aritmetica | RIC |
| 03:803-806 | +127 rotazioni (126 + 1); −94 | s06: 94 confronti con un solo gruppo su 126 | RIC |
| 03:807-808 | circa il 7% in più | `percorso-sperimentale-20260920.md` (+6,87%, 60 coppie) | REC |
| 03:813-816 | 1.175 = 508 + 508 + 159 | s06 (simulazione indipendente): 508 + 508 + 159 = 1175 | RIC |
| 03:817-819 | una o due per confronto; poco più di cinque | s06: 5,252 | RIC |
| 03:824-825 | da circa 7,8 a circa 1,8 s | percorso: 7,787 e 1,821 | REC |
| 03:839-860 | tabella, tempi: 7,79; 7,05; 5,96; 5,08; 4,40; 3,19; 2,37; 1,82 | percorso: 7,787; 7,049; 5,960; 5,084; 4,400; 3,190; 2,373; 1,821 | REC |
| 03:842 | −8,9% | paired a28/a29 `.md` (8,876%, 60 coppie) | REC |
| 03:844 | −13,7% | `exact_id_improvements_2026-09-02.md:33` (13,734%) | REC |
| 03:846 | −13,8% | idem `:34` (13,828%) | REC |
| 03:848 | −22,2%, 16 thread | `findings.md:418` (22,2018%) | REC |
| 03:853, 884 | −34,1%, 8 thread, prima della rigenerazione | `findings.md` F85 (34,0848%); `RESEARCH_BASELINE.md` («eight Rayon threads») | REC |
| 03:855 | −12,4% | exp20 README (12,39%) | REC |
| 03:857 | −6,6% | `findings.md` F90 | REC |
| 03:859 | −4,7% | percorso (4,7438%) | REC |
| 03:841 | due valori per quattro dei dodici bit | non controllato sul sorgente A29 | non verificato |
| 03:864 | mediana di trenta misure | percorso («Ogni punto usa 30 misure») | REC |
| 03:876-877 | variante generale 2,40 s, circa l'1% in più | percorso (2,401); 2,401/2,373 = 1,012 | RIC |
| 03:887 | TFHE-rs 1.8.1 | `CONTRACT.json` `tfhe_rs` | REC |
| 03:909-910 | CKKS 3,41 s contro 2,60 s con 128 iscritti | percorso («3,411 s per CKKS e 2,604 s per TFHE»); LEGGIMI («M4 Max, 16 thread») | REC |
| 03:911 | oltre circa 180 iscritti il costo è quadratico | √32.768 = 181 | RIC |
| 03:924-928 | 16 candidati, 8 thread, circa 25% più lento; fino a tre volte | `experiments/24_…/RESULTS.json:16` (24,567%); `experiments/16_…/2026-09-02_common_mask_primitives.txt:67` (2,98x) | REC |
| 03:937 | anello di grado 65.536, chiave pubblica di 3,15 GB | `experiments/24_…/RESULTS.json:33, 45` (65536; 3.150.947.064 byte) | REC |
| 03:944-947 | 4.096 posizioni; mezza posizione fra score consecutivi | 2⁵¹/2⁵² | RIC |
| 03:948-949 | su 100 cifrature lo score 5 accettato 48 volte | `benchmark/results/protocol_boundary_audit_2026-09-01.md:153-154` | REC |
| 03:951-952 | 31 unità contro 3.690; anello di 8.192 | `docs/archive/2026-09-08-before-consolidation/findings.md:1569`; audit `:173` | REC |
| 03:957-960 | due cifre da sei bit invece di tre da quattro; margini da 63 a 3 e da 31 a 7 | `docs/research-state/2026-10-12/THESIS_NEGATIVE_REASONS.md:21-24` | REC |
| 03:960-961 | drift con deviazione standard di circa quattro posizioni | modello √(1/12 + 859/48) = 4,24 | RIC |
| 03:966 | tabelle fino a 32 bit (Tetris) | `wang2025tetris.pdf` r. 31 | REC |
| 03:970-971 | 23,7 ms contro 14,2 ms | `experiments/25_tetris/RESULTS.json:14-15` (23,688 e 14,2355) | REC |
| 03:999-1000, 1011 | 512 coordinate, 12 bit, raggio 127 | coerenti con le righe sopra | RIC |

### Capitolo 4

| Riga | Numero e che cosa misura | Fonte primaria | Stato |
|---|---|---|---|
| 04:61, 248 | chiave di valutazione 306,6 MB | `misure-server.md` (306.562.040 byte = 306,56 MB); schermata `Images/varco/06-crittografia.jpg` | RIC |
| 04:63, 355 | query 33 kB; 32.768 byte | 2·2.048·8 = 32.768; con 7 parole 32.824 | RIC |
| 04:65, 367 | risposta 49 kB | `oracolo-varco-2026-11-24/results.json`: `bytes` 49336 in tutti i 53 casi | RIC |
| 04:109 | TFHE-rs 1.8.1 | `CONTRACT.json` | REC |
| 04:142-144 | due secondi; tre fotogrammi; almeno 0,4 s | `CameraController.swift:420` (`stabilityDuration = 2`), `:782, 803` (`>= 0.4`) | REC |
| 04:154-156 | rilievo di qualche centimetro; errore dell'ordine del millimetro | letteratura citata, non riaperta | non verificato |
| 04:157 | almeno un centimetro | `CameraController.swift:257` (`minimumRelief = 0.010`) | REC |
| 04:161, 165 | almeno l'80% | `CameraController.swift:263` (`passingShare = 0.8`); `RESEARCH_STATE.md` (9 novembre, Android) | REC |
| 04:184 | cinque punti | coerente con 03:88 | REC |
| 04:187 | ritaglio 112 × 112 | `tesi/revisioni/2026-11-05/parita-catena-app.md` («ritaglio 112×112») | REC |
| 04:191 | embedding di 512 numeri | `LocalEmbeddingEngine.swift:46` | REC |
| 04:193 | circa 263 MB, quasi tutti per il riconoscitore | `varco/models/assets`: 2.524.817 + 260.665.334 = 263,19 MB | RIC |
| 04:198-201 | δ ≈ 0,041, B = 3, 1.024 | come cap. 3 | RIC |
| 04:210, 224, 325, 361, 382 | galleria da 120 volti | preset | RIC |
| 04:226 | 18,8 e 18,6 s (Android, emulatore) | `tesi/screenshot-varco/2026-11-09-emulatore-android/README.md:39-40` | REC |
| 04:247 | chiave segreta 24 kB | solo la schermata `06-crittografia.jpg` («24 kB») | REC |
| 04:260 | almeno 128 bit | `tfhersSecurity-2026-11-05.txt:104`; `tfhersShortintParameters-2026-11-23.txt:5` | REC |
| 04:279-286 | tabella: 859; 2.048; 2⁶⁴; 16; 2²³, 1; 2¹⁵, 2; 2³, 5; 2²², 1 | `CONTRACT.json` `parameters`; `ks_pbs.rs:80-102` (m = 2, carry = 8 → 16) | REC |
| 04:337 | cinque passaggi | conteggio dell'elenco | RIC |
| 04:354-355 | due polinomi di 2.048 coefficienti da 64 bit | `CONTRACT.json` `glwe_size` 2, `polynomial_size` 2048 | REC |
| 04:362-363 | 1.111 = 480 + 480 + 151 | s06 (simulazione): 480 + 480 + 151 = 1111; `misure-server-*.csv` `x_pbs` 1111 | RIC |
| 04:365-366 | tre cifrati LWE di 2.049 parole, base 15 | `CONTRACT.json` `output` | REC |
| 04:381-383 | 3 novembre 2026, iPhone 17 Pro, 20,4 s, 19,1 s, circa 1,3 s | `varco/server/deploy/README.md:4-8`; 20,4 − 19,1 = 1,3. Nota 5 | REC |
| 04:383-384 | quattro core Neoverse-N1, 23 GiB | `misure-server.md` (aggiornamento del 6 novembre) | REC |
| 04:401 | gallerie da 120 e 128 volti | `varco/server/presets/public-120.json`, `public-128.json` | REC |
| 04:413 | soglia 273 | preset; s07 | RIC |
| 04:420 | soltanto tre richieste | `varco/server/sessions.py:726`; `session_server.py:43` | REC |
| 04:426 | 15 minuti | `sessions.py:217` (`idle_seconds=900`); `deploy/README.md:11-13` | REC |
| 04:530 | circa 307 MB | 306,56 MB | RIC |

### Capitolo 5

| Riga | Numero e che cosa misura | Fonte primaria | Stato |
|---|---|---|---|
| 05:15 | Clopper-Pearson al 95% | quattro intervalli ricalcolati (s06) | RIC |
| 05:24-29 | soglia 273; sette suddivisioni; 128 iscritti; due foto e tre; 500 + 500; soglie 258, 245, 288, 244, 273, 296, 273 | s07 da `_emb_reale_extra.npz`: identico | RIC |
| 05:30-32 | DIR media 99,33%; 37 su 3.500; 1,06%; [0,75%; 1,45%] | s07: 99,330%, 37/3500; s06: [0,745; 1,454] | RIC |
| 05:34-36 | una persona può essere di prova in una suddivisione e di calibrazione in un'altra | s07: 898 persone su 2.952 | RIC |
| 05:41-43 | 120 persone; tre foto d'iscrizione, due per una sola | `parita-catena-app.md` («l'iscrizione di n005425 (Python ha fuso 2 foto su 3)») | REC |
| 05:60-63 | tabella: 110/119 = 92,4%; 119/120 = 99,2%; 110/119; 118/120 = 98,3%; 1/128 = 0,8%; 2/130 = 1,5%; 2/129 = 1,6%; 3/130 = 2,3% | conteggi in `docs/validazione/VALIDAZIONE_SPERIMENTALE_20261011.md`; percentuali s06 | RIC |
| 05:71-72 | nessun iscritto attribuito a un'altra identità | `docs/research-state/2026-10-02/BIOMETRIC_TRANSFER_TEST.md` («0wrongaccepted»), `COMPREHENSIVE_FOLLOWUP.md` | REC |
| 05:76 | dal 92,4% al 99,2% | tabella | RIC |
| 05:79-81 | circa 130 sconosciuti; 2 su 130 → dallo 0,19% al 5,45% | s06: [0,187; 5,447] | RIC |
| 05:86-90 | 378 persone = 276 MUCT + 102 London | `docs/research-state/2026-10-07/BIOMETRIC_CONFIRMATION.md:22, 78`; `milborrow2010muct.pdf` r. 108; figshare (102) | REC |
| 05:90-91 | due accettate, 0,53%, [0,06%; 1,90%] | s06: 0,529%, [0,064; 1,898] | RIC |
| 05:91-95 | 23 fotografie di 15 persone, tutte riconosciute, [85,2%; 100%] | validazione; s06: [85,181; 100] | RIC |
| 05:103-107 | stesse decisioni sulla galleria pubblica; su VGGFace2 uno sconosciuto in più con una foto; 120 ritratti, al più di uno per coordinata | `parita-catena-app.md` (0/23, 0/378, 120/120; 246/247 e 250/250; max \|Δ\| = 1; 4.371 → 30) | REC |
| 05:122-126 | venti prove, quattro famiglie; otto su due con quattro query (due accettate, due rifiutate); dodici su due con quattro iscritti e due sconosciuti | validazione, tabella «Correttezza FHE» (8/8, esiti 69/0/35/0; 12/12, esiti 12/12/17/64/5/0) | REC |
| 05:127-128 | due falsi accessi riprodotti | idem (ID 35 e ID 5) | REC |
| 05:132-139 | sei prove, due famiglie, due iscritti, tre coppie di soglie; esiti primo, zero, zero | idem (N2: 6/6, «1/0/0 in entrambe») | REC |
| 05:142-144 | 53 casi = 41 + 12; gallerie di 4, 16, 127, 128 | s06 da `oracolo-varco-2026-11-24/results.json`: 8 + 11 + 11 + 11 = 41; 6 + 6 = 12; 53/53 | RIC |
| 05:148-149 | 1.175 rotazioni, 1.143 cambi di chiave, 538 PFKS con 127 iscritti | `results.json` (u127); s06 (simulazione): 1175, 1143, 538 | RIC |
| 05:152-153 | ventisei prove, 11 ottobre 2026 | 20 + 6; data del documento di validazione | RIC |
| 05:155 | 40 richieste | `docs/validazione/rumore-2026-11-09/`: 2 + 2 + 4 + 2 famiglie × 4 query | RIC |
| 05:158-159 | 26 prove; 3/26 ≈ 12% | 11,54%. Nota 2 | RIC |
| 05:177-179 | U = 2⁵²; Δ = 2⁵⁹; 2⁵⁸ = 64 U | aritmetica | RIC |
| 05:180-182 | quattro query (due iscritti, due assenti), dieci famiglie, 40 richieste | `rumore/README.md` (Einstein, Curie; Aldrin, Collins) | REC |
| 05:193 | 14.400 cifre, 13,73 U | `run*.txt`: n = 2880 + 2880 + 5760 + 2880; massimi 13,29; 12,15; 11,95; 13,73 | RIC |
| 05:194 | 20.360 dati selezionati, 13,23 U | n = 4072·3 + 8144; massimi 13,23; 12,17; 12,05; 12,51 | RIC |
| 05:195 | 120 cifre dell'identità, 0,68 U | n = 24·3 + 48; massimi 0,55; 0,50; 0,68; 0,58 | RIC |
| 05:204-206 | margine oltre 50 U, circa quattro quinti | 64 − 13,73 = 50,27; 78,5% | RIC |
| 05:211 | 509 dati per richiesta, come i PFKS | `run-final.txt` («payloads 509»); s06: PFKS 509 a 120 | RIC |
| 05:219-223 | 4.800 rigenerazioni, al più 18 posizioni contro 63; 4.800 controlli, raggio 127, al più 17; 512 e 1.536 | n = 960·3 + 1920; massimi 15, 15, 17, 18 e 15, 16, 17, 15 | RIC |
| 05:231-232 | √(1/12 + 859/48) ≈ 4,24 U | s06: 4,2402 | RIC |
| 05:233-234 | 7.680 arrotondamenti, otto famiglie su dieci, 4,24 U, media 0,03 U | 1920 + 3840 + 1920; RMS combinato 4,2375; media combinata 0,03 | RIC |
| 05:243-244 | soglia 273, 16 thread, TFHE-rs 1.8.1 | colonne `threshold`, `threads` del CSV; `misure-server.md` | RIC |
| 05:245-248 | dieci richieste dopo una; 1,88 s (1,80-1,93) con 120; 1,96 s (1,92-2,06) con 127 | s06: 1,876 (1,802-1,932); 1,959 (1,923-2,058) | RIC |
| 05:252-254 | fra lo 0,9% e il 2,1% in più, galleria da 120, versione precedente | `tesi/audit/2026-10-11/prestazioni/REPORT.md` (+2,0855%, +1,3989%, +0,8826%) | REC |
| 05:259-263 | quattro core; 18,56 s (18,50-19,33); 19,55 s (19,44-20,23); circa dieci volte | s06: 18,558 (18,499-19,334); 19,547 (19,438-20,233); rapporti 9,89 e 9,98 | RIC |
| 05:264-265 | ogni risposta conteneva il codice atteso | CSV: `code` = `expected_code` = 42 in tutte le righe | RIC |
| 05:270-271 | circa 21 µs con 120 e 22 µs con 127 | `misura-chiaro/risultati.txt` (20,9 e 20,9; 22,2 e 21,8) | REC |
| 05:273-278 | dieci secondi; sotto i due secondi; circa 1,3 s; sotto i cinque secondi; intorno ai 19 s | 1,96 + 1,3 = 3,26; 18,56 e 19,55 | RIC |
| 05:279-280 | 16 thread su quattro core | `misure-server.md` (il servizio rifiuta thread diversi da 16) | REC |

### Capitolo 6

| Riga | Numero e che cosa misura | Fonte primaria | Stato |
|---|---|---|---|
| 06:18 | tre cifre, due tabelle da una rotazione | cap. 3 | RIC |
| 06:24 | quattro dati in una rotazione | `CONTRACT.json` `payload_offsets` | REC |
| 06:39-41 | 512 coordinate in {−3,…,3}, 12 bit | come cap. 3 | RIC |
| 06:46-48 | soglia 273, sette suddivisioni, 1,06%, obiettivo 1% | s07 | RIC |
| 06:51-52 | errore massimo circa un quinto | 13,73/64 = 21,5% | RIC |
| 06:52-55 | circa 1,9 s con 120 iscritti; dieci secondi; circa 18,6 s; quattro core; circa 21 µs | come cap. 1 e 5 | RIC |
| 06:83 | circa 307 MB | 306,56 MB | RIC |

## Stessa quantità in più punti (31 controllate, nessuna discordanza)

| Quantità | Occorrenze | Esito |
|---|---|---|
| Tempo sul Mac con 120 iscritti | 01:253 (1,9), 05:246 (1,88), 06:52 (1,9) | coerente |
| Tempo sul server con 120 iscritti | 01:258 (18,6), 05:262 (18,56), 06:54 (18,6), 05:278 (19) | coerente |
| Tempo in chiaro | 01:256, 05:271, 06:55 (21 µs) | coerente |
| Obiettivo di dieci secondi | 01:254, 01:310, 05:273, 06:53 | coerente |
| Galleria 64-128 e compito a 127 | 01:308, 03:33-34, 05:247 | coerente |
| Soglia 273 | 01:356, 02:354, 04:413, 05:24, 05:243, 06:46 | coerente |
| Sette calibrazioni | 02:355, 05:25, 06:47 | coerente |
| 1,06% | 05:32, 06:47 | coerente |
| δ ≈ 0,041 e B = 3 | 02:175, 03:210-211, 04:198-199 | coerente |
| Norma massima 1.024 | 03:218, 04:201 | coerente |
| Norme sotto 700 | 02:183, 03:225 | coerente |
| 12 bit e tre cifre | 01:440, 03:173, 03:224, 03:274, 03:456, 03:1000, 06:41 | coerente |
| n = 859, L = 2.048 | 02:858, 02:863-869, 04:279-280, 05:231 | coerente |
| p = 16 e Δ = 2⁵⁹ | 02:1003-1005, 04:282, 05:178 | coerente |
| Head Start in base 2¹⁵ su due livelli | 03:493, 04:284 | coerente |
| Indirizzi 512 e 1.536, raggio 127 | 03:584-585, 03:776, 03:796, 03:1011, 05:222-223 | coerente |
| Margine 63 | 03:773, 03:959, 05:221 | coerente |
| 1.175 rotazioni con 127 iscritti | 03:813, 05:148 | coerente |
| 1.111 rotazioni con 120 iscritti | 04:362 (480 + 480 + 151) | coerente con il conteggio di 03:813-817 |
| 7,8 s di partenza | 03:407, 03:417, 03:824, tabella (7,79) | coerente |
| 4,4 s | 03:417, tabella (4,40) | coerente |
| 1,8 s finale | 03:825, tabella (1,82) | coerente |
| −34,1% | tabella, 03:884 | coerente |
| 12% dei normalizzatori | 03:554 (12% circa), tabella (−12,4%) | coerente |
| 6,6% | 03:744, tabella | coerente |
| Rigenerazione: 13%, poi 7% | 03:780, 03:808 | coerenti con i record, non ripetuti altrove |
| 20,4 / 19,1 / 1,3 s | 04:382-383, 05:276 | coerente |
| Chiave di valutazione | 04:61, 04:248 (306,6), 04:530, 06:83 (307) | coerente |
| Query 33 kB, risposta 49 kB | 04:63, 04:355; 04:65, 04:367 | coerente |
| 95,27 → 99,21 e 92,4 → 99,2 | 03:187, 05:76-78 | coerente (due misure diverse, dichiarate) |
| 53 casi | 04:389-394 (rinvio), 05:142 | coerente |

Espressioni approssimate controllate (19): «quasi 49 s» (48,81), «poco più di cinque» (5,25), «circa dieci volte»
(9,9), «circa quattro quinti» (78,5%), «circa un quinto» (21,5%), «quasi tutti per il riconoscitore» (99,0%),
«appena sopra» (87,2 contro 86,0), «sotto il punto percentuale» (0,88), «pochi decimi» (0,31 e 0,33), «poco sopra
l'obiettivo» (1,06%), «circa l'1% in più» (1,2%), «meno di un decimo di punto» (0,07), «circa 130» (128-130),
«intorno ai 19 s», «sotto i due secondi» (mediana 1,96; il massimo è 2,06), «sotto i cinque secondi» (3,26),
«circa 307 MB», «un ordine di grandezza» (2,2 → 96,0 e 10,4 → 94,2), «dominato dal circuito» (19,1 su 20,4).
Tutte reggono. «circa quattro volte» è F3.

## Condizioni di misura

Controllate per ogni tempo e per ogni percentuale: macchina, thread, galleria, dataset, data, ripetizioni.

- Dichiarate e conformi al record: 01:251-258; 03:26-42; 03:237-238 (una esecuzione, Mac); 03:317 (macchina Linux);
  03:327 (singola esecuzione); 03:554-555 (24 coppie, una famiglia); 03:864-870; 03:884 (8 thread); 03:910
  (128 iscritti); 03:924-925 (16 candidati, 8 thread); 04:381-384 (una richiesta); 05:243-257; 05:259-263.
- Omesse senza effetto sulla conclusione: note 3 e 4.
- Tabella 3.1: la colonna dei tempi viene dalla ricostruzione del 20 settembre (cinque scene comuni, tre famiglie
  nuove per profilo, 30 misure), le variazioni da confronti separati. La didascalia e `03:880-886` lo dicono.

## Numeri corretti ma senza record scritto

Per ciascuno: ricerca fatta e stato del ricalcolo.

1. `03:206-208`, 95,98 / 95,93 / 91,75. Ricerca: `rg '95[,.]98|91[,.]75|0\.9175|0\.9598'` su `benchmark`,
   `experiments`, `docs`, `findings.md`, `RESEARCH_STATE.md`, `tesi/revisioni`, `tesi/audit`, `demo`. Trovate solo le
   bozze della tesi. Il solo script di quantizzazione in archivio (`benchmark/figura_quant_accuratezza.py`) è su
   ResNet50 e DigiFace. Ricalcolato identico (s05).
2. `03:266-271`, 3,7% / 0,5 punti / meno di 0,1. In archivio c'è `experiments/14_pipeline_tfhe_rs/precisione_punteggio.py`
   con `Q_BIT = 4`, il cui CSV dà a 1.000 iscritti e cinque bit una FPIR dell'8,57% su 13-14 bit (s02), cioè un'altra
   configurazione. La variante con B = 3 non ha script né risultati. Ricalcolato identico (s04): 11 bit, 3,73%, 0,52, 0,07.
3. `03:215`, saturazione 0,1%. Nessun record. Ricalcolato (s01): 0,0997%.
4. `02:183` e `03:225`, norme fra 570 e 700. Nessun record diretto; `config.json` contiene solo i limiti di
   Cauchy-Schwarz, da cui si ricava 696. Ricalcolato (s01): 572-693.
5. `02:346`, pareggi 1,3-1,4%. Script non tracciato e nessun file di risultati (F2).
6. `04:247`, 24 kB. Solo la schermata dell'app. Ricerca: `rg '24 ?kB|client\.key'` su `varco` (md, json, swift, rs,
   py), `RESEARCH_STATE.md`, `docs/research-state`, `tesi/screenshot-varco`. Stima coerente: (859 + 2.048)·8 = 23.256 byte.
7. `04:381`, data della richiesta dall'iPhone (nota 5).

## Che cosa non ho verificato

- `03:841` («per quattro dei dodici bit»): non ho aperto il sorgente A29.
- `04:154-156`: rilievo del volto e precisione di TrueDepth, valori di letteratura.
- `03:185-187`: letto dal CSV, non rieseguito (4.000 iscritti, cinque semi).
- `01:256`, `05:270-271`: tempi in chiaro letti dal record, non rimisurati.
- Tutti i tempi cifrati: letti dai CSV o dai record; nessuna esecuzione FHE.
- Numeri di sezione, pagina, tabella nelle citazioni: fuori dalla consegna.
- Le figure raster (`Images/varco*`): aperta solo `06-crittografia.jpg`.
- Che il commit `b3cac5f` sia pubblicato all'URL citato (niente rete).

## Script

`numeri-work/s01_emb.py` (scala, percentile, saturazione, norme), `s02_prec.py` (CSV del troncamento a quattro bit),
`s03_bio.py` (graduatoria per suddivisione, 15 e 20 semi), `s04_quant.py` (quantizzazione e troncamento con B = 3),
`s05_quant2.py` (scala globale), `s06_misc.py` (intervalli, mediane dei tempi, 53 casi, figura 1.2, simulazione dei
gruppi del selettore, dimensioni), `s07_calib.py` (calibrazione su sette suddivisioni), `s08_ternario.py` (F1).
