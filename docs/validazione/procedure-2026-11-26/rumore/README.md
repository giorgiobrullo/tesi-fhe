# Indirizzi letti dal circuito

Il test esercita la valutazione cifrata locale su quattro query della galleria pubblica da 120, ripetute con due famiglie di chiavi nuove. Le otto decisioni decifrate e le cifre di tutti i 960 score coincidono con l'oracolo, a meno della traslazione pubblica degli score. Questa prova supplementare è distinta dalla campagna di 80 richieste della tabella del capitolo 5.

| Punto osservato | Letture | Misura in posizioni di rotazione |
|---|---:|---|
| Prima lettura Head Start | 960 | Minimo spostamento aggiuntivo tollerato in entrambe le direzioni: 21 |
| Seconda lettura Head Start | 960 | Stessa misura, condizionata all'effettiva prima lettura: 23 |
| Normalizzatore del resto | 960 | Massimo scarto assoluto dal centro nominale: 16 |
| Normalizzatore della cifra centrale | 960 | Massimo scarto assoluto dal centro nominale: 15 |
| PBS di segno | 2.880 | Massimo scarto assoluto dall'indirizzo della differenza fra le due cifre decifrate: 33 |

Le quattro rotazioni di estrazione registrano il corpo e la maschera dell'oggetto già riscalato che il motore passa a blind_rotate_assign. Il test ricostruisce l'indirizzo con la chiave segreta di test, modulo 4.096. Per Head Start il valore di riferimento parte dallo score in chiaro della query e del relativo iscritto. Per ogni lettura si ammettono la cifra prevista e quella inferiore di uno. Il margine è il massimo numero di passi aggiuntivi in ambo le direzioni prima di uscire dalla regione ammessa per quella lettura, con l'altra lettura fissata. I valori della tabella delle due letture sono stati verificati anche costruendo il polinomio e la sua estensione negaciclica su tutti i 4.096 indirizzi. Per i normalizzatori si verificano il blocco atteso e il suo centro, tenendo conto del resto e del riporto. Per il PBS di segno si ricava l'indirizzo dalla chiave corta dopo il cambio di chiave e il riscalamento standard, e si confronta il segno della tabella con il segno della differenza fra le cifre decifrate all'ingresso del confronto. I valori descrivono questa galleria e questi ingressi; non stimano la probabilità di fallimento.

[Log delle otto valutazioni](run.log) e [strumentazione per la copia di test](strumentazione.patch). Riproduzione con `sh docs/validazione/procedure-2026-11-26/rumore/ripeti.sh`. Servono le dipendenze Rust locali del progetto. La prima compilazione della strumentazione ha segnalato un tipo di vista della chiave errato, corretto prima di eseguire la prima valutazione. Il test è stato compilato in una copia separata della revisione Varco 8b1e6f4 e il binario strumentato conservato in `tmp/indirizzi-varco-20261126/varco-address-test` (SHA-256 fc116bb6b5be76a64bbdcc129aea5a99c810ac4018b453b81aca49f0e9d322c6). Il binario ordinario di test di Varco è stato ricompilato e la sua impronta coincide con quella originale (3e1bef35a976d8da9d46a4d3edf57bb7f548da6303b23b8d3a6e72cf67db3c04).
