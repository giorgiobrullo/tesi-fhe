# LFW, parametri scelti sullo sviluppo

Selezionando i parametri senza usare le sonde della valutazione finale, LBP con distanza euclidea identifica correttamente 415 immagini su 602 (68,9%), HOG ne identifica 390 (64,8%) e la PCA di riferimento 195 (32,4%). La galleria finale e le sonde sono le stesse del gradino 07. Il precedente 70,4% di LBP euclideo veniva dalla configurazione 8×8; la selezione sullo sviluppo preferisce la griglia 10×10. Per HOG resta la stessa configurazione.

| Metodo | Configurazione selezionata | Corrette nello sviluppo | Corrette nel test |
|---|---|---:|---:|
| PCA + euclidea | 150 componenti fissate nel confronto storico | — | 195/602 (32,4%) |
| LBP + euclidea | P=8, R=2, nri_uniform, griglia 10×10, 5.900 coordinate | 308/484 (63,6%) | 415/602 (68,9%) |
| HOG + euclidea | 9 orientazioni, celle 4×4 pixel, 2×2 celle per blocco, 3.168 coordinate | 305/484 (63,0%) | 390/602 (64,8%) |
| LBP + chi quadrato | P=8, R=2, nri_uniform, griglia 10×10, 5.900 coordinate | 337/484 (69,6%) | 453/602 (75,2%) |

Il caricamento offline di LFW funneled conserva le identità con almeno 20 fotografie, con immagini in scala di grigi di 50×37 pixel. Si è riusato lo split per persona del gradino 07 (seed 0): 2.421 immagini di galleria e 602 sonde. Nella sola galleria si è eseguito un secondo split per persona (seed 1), ottenendo 1.937 riferimenti e 484 sonde su cui scegliere i parametri. Per il test tutte le 2.421 immagini iniziali tornano in galleria. Tutti e tre i sottoinsiemi contengono le stesse 62 identità e nessuna immagine è ripetuta, neppure come duplicato esatto dei pixel. Le differenze fra accuratezze di sviluppo e di test risentono anche della diversa ampiezza della galleria.

Le misure sono in chiaro e in identificazione chiusa 1-NN, senza rifiuto. L’accuratezza pesa ogni foto allo stesso modo; i contributi per identità nel test vanno da 4 a 106 foto. Le 602 sonde erano già state esaminate nello studio storico. La replica elimina il loro uso nella selezione corrente e conserva la griglia preesistente; una valutazione esterna richiederebbe un altro campione.

Il protocollo e le regole per gli ex aequo sono in `protocollo.md`. `split.csv` conserva gli indici e gli hash delle immagini. `griglia-sviluppo.csv` comprende tutte le 19 combinazioni di descrittore e distanza; `parametri-selezionati.json` viene scritto prima del calcolo delle attribuzioni di test. `test-appaiato.csv` riporta una riga per ciascuna sonda finale, `provenienza.json` riporta ambiente e impronte. Dalla radice del repository:

```sh
OPENBLAS_NUM_THREADS=1 VECLIB_MAXIMUM_THREADS=1 OMP_NUM_THREADS=1 .venv/bin/python docs/validazione/procedure-2026-11-26/lfw/verifica.py
```
