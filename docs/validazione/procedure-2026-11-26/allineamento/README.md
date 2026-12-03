# Descrittori classici e MobileFaceNet sui medesimi ritagli di VGGFace2

Si è riprodotta la selezione di `benchmark/identificazione_1n.py` con il seme 0, cento identità e venti fotografie per identità. Il confronto usa 50 iscritti con dieci riferimenti e dieci sonde ciascuno, e 50 sconosciuti con venti sonde ciascuno. Il rango 1 sceglie il singolo riferimento con distanza minima fra 500 e restituisce l’identità associata. Il protocollo storico fissa per ogni rappresentazione la soglia al primo percentile delle distanze minime delle 1.000 sonde sconosciute, applicando il confronto inclusivo. Il test resta esplorativo: le stesse sonde sconosciute servono a scegliere e valutare la soglia e le venti fotografie di una persona non costituiscono venti osservazioni indipendenti. Nessun parametro dei descrittori è stato scelto o modificato in base ai risultati.

Per ricreare l’ingresso originale dei descrittori classici, ogni fotografia viene ridimensionata a 112×112 e convertita in grigio. Per la prova comune si estraggono dal file originale i cinque punti del primo volto selezionato dal rilevatore SCRFD del pacchetto buffalo_s (ingresso 160×160, soglia 0,5). La trasformazione di InsightFace produce un solo ritaglio RGB 112×112 per fotografia. PCA, LBP e HOG ricevono la versione in grigio di quello stesso ritaglio, MobileFaceNet riceve i suoi tre canali. La PCA viene adattata ai soli 500 riferimenti e conserva 150 componenti, come nell’originale. Si riusano le funzioni LBP e HOG del progetto e le distanze originali, chi-quadro per LBP ed euclidea quadratica per le altre rappresentazioni.

Il benchmark storico prevede di ridimensionare l’intera immagine se il rilevatore non restituisce alcun volto. Sulle 2.000 fotografie della prova corrente questa alternativa non è mai intervenuta. Tutte le tecniche hanno quindi esattamente gli stessi riferimenti e le stesse sonde. Il confronto fra i due ingressi di uno stesso descrittore misura insieme localizzazione, ritaglio, riallineamento, interpolazione e conversione del ritaglio a otto bit. I descrittori classici usano la luminanza mentre la rete usa il colore: l’informazione spaziale di ingresso è comune.

## Riproduzione

Dalla radice Tesi-FHE:

```sh
.venv/bin/python -W ignore::FutureWarning docs/validazione/procedure-2026-11-26/allineamento/valuta.py
```

Il manifest registra l’appartenenza dei 2.000 file ai tre insiemi e i rispettivi hash. `protocollo.json` identifica codice, modelli locali e parametri. L’esecuzione usa NumPy 1.26.4, scikit-learn 1.9.0, scikit-image 0.26.0, SciPy 1.17.1, ONNX Runtime 1.27.0 e InsightFace 1.0.1. La cache locale dei ritagli e delle immagini ridimensionate, collegata al digest del manifest, è in `tmp/allineamento-vgg-20261126`. Il file `risultati.json` conserva conteggi e soglie per ogni condizione.

## Risultati

| Rappresentazione | Foto soltanto ridimensionate, DIR | Ritagli allineati, DIR | Rango 1 sui ritagli |
|---|---:|---:|---:|
| PCA | 3/500 | 10/500 | 83/500 |
| LBP | 9/500 | 21/500 | 160/500 |
| HOG | 11/500 | 29/500 | 153/500 |
| MobileFaceNet | — | 480/500 | 489/500 |

In ciascuna riga gli sconosciuti accettati sono 10/1.000. Sui ritagli allineati la DIR è del 2,0% per PCA, 4,2% per LBP, 5,8% per HOG e 96,0% per MobileFaceNet. I tre confronti classici sulle fotografie soltanto ridimensionate e il confronto MobileFaceNet sui ritagli riproducono esattamente la DIR e il rango 1 del CSV storico.

## FPIR su 400 altre identità a soglie congelate

Sono state mantenute le soglie dei quattro metodi calcolate sui 1.000 confronti di ricerca degli sconosciuti della prima prova, oltre alle 500 immagini dei 50 iscritti. Si sono incluse tutte le altre 400 identità di VGGFace2/test, una fotografia per ciascuna. Prima dell’inferenza il nome di ogni file è stato scelto ordinando per un hash deterministico del percorso con prefisso fisso. `esterna-manifest.json` conserva soglie, nomi e digest. Nessuna fotografia coincide per digest con le 2.000 già usate. Tutti i 400 volti sono stati rilevati e allineati; non è stata effettuata alcuna sostituzione. Le quattro rappresentazioni ricevono gli stessi ritagli.

| Metodo | Sconosciuti accettati | FPIR | IC binomiale 95% |
|---|---:|---:|---:|
| PCA | 10/400 | 2,50% | 1,21–4,55% |
| LBP | 9/400 | 2,25% | 1,03–4,23% |
| HOG | 4/400 | 1,00% | 0,27–2,54% |
| MobileFaceNet | 7/400 | 1,75% | 0,71–3,57% |

Gli intervalli sono marginali di Clopper–Pearson, sotto l’ipotesi di osservazioni indipendenti fra persone con una probabilità comune per la data galleria. I quattro metodi sono valutati sulle stesse immagini. La separazione delle identità riguarda lo specifico confronto delle rappresentazioni con le soglie congelate; la prova usa ancora VGGFace2 e la stessa galleria. Le nuove sonde stimano la FPIR su altre persone; la DIR rimane misurata sulle 500 sonde di iscritti della prima prova.

```sh
.venv/bin/python -W ignore::FutureWarning docs/validazione/procedure-2026-11-26/allineamento/verifica_esterna.py
```
