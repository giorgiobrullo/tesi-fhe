# Modelli locali del client Varco

`manifest.json` fissa i due file ONNX e il contratto numerico condiviso dalle
app. Il rilevatore è **SCRFD di buffalo_s**, eseguito con input **160 × 160**;
il riconoscitore è **glintr100 di antelopev2**, con crop RGB **112 × 112** e
output grezzo di 512 float. Sono gli stessi pesi disponibili nella pipeline
esistente, copiati senza modificarli. Nessuna inferenza è stata eseguita per
preparare questo bundle.

I file locali, esclusi da Git, sono:

| File | Byte | SHA256 |
| --- | ---: | --- |
| `assets/detector.onnx` | 2.524.817 | `5e4447f50245bbd7966bd6c0fa52938c61474a04ec7def48753668a9d8b4ea3a` |
| `assets/recognition.onnx` | 260.665.334 | `4ab1d6435d639628a6f3e5008dd4f929edf4c4124b1a7169e1048f9fef534cdf` |

Per verificarli, dalla radice del progetto:

```sh
python3 scripts/prepare_models.py --verify-only
```

Se mancano, lo stesso comando senza `--verify-only` cerca i file già presenti
in `~/.insightface/models`. Sono disponibili anche `--source-root`,
`--detector` e `--recognition` per indicare copie locali. Lo script non
scarica, converte o esegue modelli e rifiuta hash differenti. Un file di
destinazione già presente e diverso viene preservato.

`--package-dir /percorso/risorse` prepara una directory con `manifest.json`
e la sottocartella `assets/`. Le app devono preservare questi percorsi,
oppure includere direttamente tali risorse nella propria configurazione di
build. Non includere fixture, provenienza e questa guida nelle risorse della
release: bastano manifest e pesi.

## Confine del core condiviso

Il backend ONNX nativo produce gli embedding grezzi. La funzione Rust
`quantize_embeddings` riceve i float in ordine frame × 512 e applica
normalizzazione L2 per ciascun frame, media in float32, normalizzazione della
media, divisione per `0.04098006`, arrotondamento ai pari e clamp `[-3,3]`.
Le app non devono normalizzare nuovamente i frame prima di questa chiamata.
Il core verifica anche il vincolo finale sulla norma quadrata.

Il manifest specifica inoltre ordine dei nove output SCRFD, stride,
landmark e allineamento. Le dimensioni degli output memorizzate nel grafo
del detector si riferiscono a 640 × 640, benché l'input sia dinamico: per
160 × 160 le righe attese sono 800, 200 e 50 per stride 8, 16 e 32.

## Cosa verificano le fixture

`fixtures/numeric-fixtures.json` contiene input sintetici grezzi e vettori
interi di riferimento generati con l'algebra NumPy della pipeline esistente.
Include anche esempi espliciti dell'arrotondamento ai pari.

`fixtures/alignment-fixture.json` descrive un'immagine a colori generata da
coordinate, cinque landmark artificiali e il crop di riferimento ottenuto
con `SimilarityTransform` e `cv2.warpAffine`. Non contiene un volto o altri
dati biometrici. Serve a verificare trasformazione e interpolazione:
OpenCV `INTER_LINEAR` quantizza i pesi della sua tabella di interpolazione,
quindi una bilineare continua o un resize nativo possono dare pixel diversi.

Le fixture sono riferimenti, non risultati di test mobile già acquisiti.
La correttezza geometrica, la parità dei pixel, la vicinanza degli embedding
e l'uguaglianza dei vettori interi sono verifiche distinte. La calibrazione
biometrica precedente non si trasferisce automaticamente a un porting che
modifica queste operazioni.

`SOURCE_PROVENANCE.json` conserva gli hash dei sorgenti locali usati per
ricavare il contratto. Le verifiche svolte finora riguardano file, hash e
metadati protobuf del grafo ONNX; non qualificano tempi, memoria o risultati
biometrici su telefono.

## Condizioni dei pesi

Il codice InsightFace e i pesi preaddestrati hanno condizioni distinte.
La documentazione conservata nel progetto descrive questi pesi come
destinati alla ricerca non commerciale; la copia locale non concede diritti
aggiuntivi di pubblicazione o uso commerciale. Le condizioni di riferimento
sono indicate nel manifest e nella pagina ufficiale del progetto InsightFace.
I pesi rimangono input locali della build e non vengono pubblicati con il
codice.
