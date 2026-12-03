# Prototipi alternativi e confronti disponibili

## CKKS

Il confronto del 20 settembre usa lo stesso Mac, le stesse fixture e il calcolo cifrato fino all’uscita di ciascun circuito. Da `output/figures/ckks-tfhe/selettore-corretto-20260920/blocks.csv` si ottengono sei coppie di mediane dei tre blocchi. In tutti i 18 blocchi il tempo del circuito CKKS è maggiore del riferimento TFHE storico associato.

| Iscritti | Soglia | CKKS (s) | TFHE storico (s) |
|---:|---|---:|---:|
| 64 | uniforme allineata | 3,0509 | 1,4130 |
| 64 | uniforme generale | 3,0857 | 1,4403 |
| 64 | mista | 3,0941 | 1,5460 |
| 128 | uniforme allineata | 3,3373 | 2,6195 |
| 128 | uniforme generale | 3,4109 | 2,6039 |
| 128 | mista | 3,2881 | 2,7722 |

Il freeze di questa campagna lega il binario CKKS «frozen-balanced-v3» (SHA-256 2ff908ea62810b424a407327bf2ba4396d6c019b5ee0711b31b0d7d4426cb475). In una campagna diversa l’implementazione «combined-v3» condivide le riduzioni del polinomio e prepara una sola volta le rotazioni della query. Entro ogni coppia usa la stessa chiave, lo stesso cifrato e la stessa cache pubblica del relativo controllo. Le 18 coppie su tre famiglie di chiavi favoriscono la variante, con una riduzione geometrica dell’8,10% e mediane di 3,212 e 2,948 s. La correttezza con arrotondamento è stata verificata anche su parità e distanze di una unità. La campagna non comprende un confronto appaiato con il TFHE installato a parità di condizioni. La scelta di TFHE si può motivare anche con l’uscita discreta: l’implementazione CKKS restituisce uno scalare approssimato con residui osservabili dal client. Il limite di capienza della matrice quadratica appartiene al layout implementato. Non trasferire lo scarto percentuale della seconda campagna ai tempi della prima. [Confronto con TFHE](../../../output/figures/ckks-tfhe/selettore-corretto-20260920/LEGGIMI.md) e [variante combinata](../../../tmp/speed-campaign-20260907-night/ckks-runtime/combined-v3/RISULTATI.md).

## BGV

Il primo grafo completo col polinomio diretto e grado dell’anello 32.768 ha terminato con capacità −6,537 bit. I valori terminali osservati sulla copia diagnostica coincidevano, ma il cifrato originale non soddisfaceva il criterio di ammissione. Su anello di grado 65.536 e un’altra chiave il percorso completo per quattro scene da 8/8/8/4 candidati ha poi superato tutte le 210 verifiche di capacità, con minimo finale di 575,184 bit e tutti i 32.768 slot corretti. La chiave pubblica serializzata pesa 3.150.947.064 byte. Anche in questo secondo caso la decifratura osservata è eseguita sulla copia diagnostica; il cifrato originale aveva già superato tutti i controlli di capacità.

La selezione della soluzione per il compito di riferimento richiedeva una misura o una verifica sulla galleria da 127 iscritti. Il prototipo BGV ha un supporto e un grafo fissati per otto candidati. Il modello, le maschere pubbliche, gli esponenti di rotazione, le chiavi e le verifiche di capacità vincolano quella geometria. Una prova sulla galleria finale richiederebbe un nuovo valutatore verificato o una composizione dimostrata dei sottoproblemi. Il vecchio eseguibile non accetta quel carico semplicemente cambiando la dimensione in input. I 1.233,227 s del processo comprendono generazione delle chiavi, diagnostica e serializzazione. Non è stata osservata una latenza di query BGV confrontabile con Varco e non è stata dimostrata l’impossibilità di un circuito BGV più competitivo. [Revisione finale della prova BGV](../../../docs/research-state/2026-09-06/wrap-up/bgv-final-review.md).

## Common-mask

Il percorso Joint4 provato su quattro scene a 16 candidati superava il controllo funzionale e migliorava del 17,77% il precedente prototipo common-mask, ma nel confronto appaiato restava il 24,57% più lento del riferimento TFHE dell’epoca. Il confronto si riferisce a quel layout e a quelle 16 identità; non autorizza una stima a 127. La variante è già stata affinata almeno una volta e non è stata respinta sulla sola base del costo della primitiva. [Riepilogo dei percorsi effettivamente provati](../../../docs/research-state/2026-09-06/wrap-up/research-state-completed-draft.md).

## Confronto a due cifre ed estrazione in base 64

Nel [registro del comparatore](../../../tmp/current-comparator-encoding-20261004/run01/rows.jsonl) la versione centrata coincide con la reference nei primi cinque casi. Al sesto, 255 contro 0, la reference e l'oracolo danno +1 e la variante dà 0. Nel [registro dell’estrattore](../../../tmp/current-base64-producer-20261004/samples.csv) 63, 64 e 0 vengono estratti correttamente. Per 4095 la coppia di cifre alte e basse vale [63,62] anziché [63,63]. Il controllo ideale copre tutti i 4096 score. Gli esiti cifrati localizzano la prima discordanza osservata per ciascuna configurazione. La fase interna in cui si origina resta indeterminata, poiché quei record conservano solo ingresso, uscita e contatori. Un confronto dei tempi avrebbe incluso due implementazioni che calcolano una funzione errata su ingressi validi.
