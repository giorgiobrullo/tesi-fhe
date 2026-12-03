# Quantizzazione ternaria a scala fissata

Il confronto usa i 512 valori prodotti da ResNet100 senza PCA. Segue le assegnazioni del controllo intero descritto in `../pca/README.md`. In entrambi i bracci la scala è il percentile 99,5 dei valori assoluti delle coordinate normalizzate nelle 9.000 foto delle 1.500 persone del gruppo di fit, diviso per tre. Dopo la fusione di due foto per l’iscrizione o tre foto per la query si arrotonda a parità e si limita la coordinata rispettivamente a [−3,3] oppure a [−1,1]. La scala è numericamente identica. Questo isola l’effetto del limite di saturazione; scegliere di nuovo la scala per i tre livelli costituirebbe una condizione diversa.

Ogni braccio calibra la propria soglia nelle sette suddivisioni (128 iscritti, 500 sconosciuti di calibrazione e 500 di prova), quindi applica la mediana a tutte le gallerie. Le 3.500 ricerche di sconosciuti comprendono ripetizioni fra suddivisioni. La prova separata sulla prima galleria usa una query per ciascuna di altre 1.735 persone, assenti da fit, iscrizione, calibrazione e dalle sette suddivisioni. Le fotografie sono le stesse nei due bracci. La galleria e i punteggi cambiano quando si riduce il limite delle coordinate.

Il nucleo Rust accetta entrambi i tipi di vettore senza cambio di formato. Ai fini del piano continua ad applicare il limite pubblico generale di norma quadratica 1.024. La dimensione minima sufficiente a rappresentare l’intervallo di Cauchy è distinta dalla dimensione necessaria dopo l’eventuale estensione dell’intervallo di esecuzione fino a `soglia−1023`. Il circuito implementato estrae tre cifre in base 16 per ogni punteggio in entrambi i bracci.

## Riproduzione locale

```sh
.venv/bin/python docs/validazione/procedure-2026-11-26/ternaria/confronto.py
sh docs/validazione/procedure-2026-11-26/ternaria/esegui-fhe.sh
```

Il secondo comando usa il binario diagnostico di Varco con SHA-256 `fc116bb6b5be76a64bbdcc129aea5a99c810ac4018b453b81aca49f0e9d322c6`, descritto in `../rumore/README.md`. Per ciascuna rappresentazione si genera una famiglia di chiavi e si cifrano due query della prima suddivisione, fissate per posizione (prima iscritta, prima sconosciuta). Le due prove generano chiavi e cifrature fresche. Per ciascuna il test decifra i tre blocchi di ogni score, verifica i valori in chiaro a meno della costante pubblica del dominio e controlla il codice finale. Le immagini e i vettori di input restano negli archivi locali privati. La valutazione verifica la funzione del nucleo sui nuovi vettori, senza misurare l’accuratezza dalla fotocamera o il tempo del servizio.

## Risultati

| Quantizzazione | Soglia mediana | Query genuine corrette | Falsi accessi nelle 7 gallerie | Falsi accessi nella coorte separata | Larghezza massima Cauchy / esecuzione |
|---|---:|---:|---:|---:|---:|
| Sette livelli [−3,3] | 273 | 890/896 | 37/3.500 | 11/1.735 | 3.381 / 3.381 |
| Tre livelli [−1,1] | 155 | 890/896 | 21/3.500 | 5/1.735 | 2.425 / 2.439 |

La scala comune è 0,040948584340512705. Le stesse 890 ricerche genuine sono corrette in entrambi i bracci. Sulle 3.500 ricerche di sconosciuti si contano 14 accettazioni comuni, 23 soltanto con sette livelli e 7 soltanto con tre. Dei 1.735 sconosciuti separati, 5 sono accettati con entrambe le rappresentazioni, 6 soltanto con sette livelli e nessuno soltanto con tre. Questi sono conteggi osservati a due soglie calibrate separatamente. Non stabiliscono un ordinamento generale dei due quantizzatori. La precedente DIR del 95,82% riguarda un altro esperimento con 1.000 iscritti e cinque suddivisioni; i nuovi conteggi si riferiscono a gallerie da 128 e alla fusione di più foto.

L’inviluppo ternario del motore scende a 2.425 valori nel caso peggiore; il piano applica in tutte le sette gallerie la traslazione ottimizzata per la soglia comune e richiede fino a 2.439 valori. Gli score richiedono ancora 12 bit e il nucleo legge ancora tre cifre per score. Nella prima galleria gli score minimi attesi delle due query sono −397 e 371 con sette livelli e −170 e 201 con tre. I quattro codici decifrati sono rispettivamente 1, 0, 1, 0 e tutti i 512 score decifrati corrispondono ai valori interi con la traslazione prevista: +994 con sette livelli e +868 con tre. Le fixtures del braccio a sette livelli coincidono byte per byte con il precedente controllo senza PCA. Il test sul nucleo non modifica il quantizzatore predefinito dell’app.
