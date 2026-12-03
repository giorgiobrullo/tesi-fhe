# Cataloghi delle gallerie

DigiFace12/32/64/128 sono preset **opzionali per ricerca non commerciale**
sotto R-UDA: non sono pubblico dominio e non rappresentano il catalogo libero
richiesto per la distribuzione. Restano disabilitati nella preparazione standard;
`demo_sessions.py prepare --research-presets` li abilita esplicitamente.
Le fonti e gli hash sono nei JSON; `prepare_research_presets.py` riproduce32/128
senza fotografie, inferenza o chiavi. La128ª identità reale sintetica è1111,
riusata dal probe a tre immagini nel cache precedente. Non è un nuovo test
indipendente né una calibrazione; la soglia4 è mantenuta per compatibilità.

Licenza ufficiale DigiFace:
https://github.com/microsoft/DigiFace1M/blob/main/LICENSE

Per un nuovo catalogo pubblico, ogni immagine deve avere crediti completi,
fonte e hash. Una fotografia NASA non garantisce automaticamente tutti gli
usi della persona ritratta. La vecchia galleria locale120 conserva crediti
pubblico dominio/CCBY-SA e viene verificata separatamente per il nuovo client.
La soglia273 resta dimostrativa, senza nuova misura DIR/FPIR.

Fonti: https://www.nasa.gov/nasa-brand-center/images-and-media/ e
https://github.com/SelfishGene/SFHQ-dataset (candidato sintetico, dati non
scaricati in questa sessione). I diritti dei pesi InsightFace restano distinti.

## Catalogo pubblico generato il20ottobre

`public-12.json`, `public-32.json`, `public-64.json`, `public-120.json` sono
prefissi coerenti di120 template distinti realmente calcolati in locale sui
ritratti della demo precedente. I120JPEG sono stati verificati contro gli hash
del catalogo120 originale; crediti/autori/titoli/URL/licenze sono nei JSON e
in `../static/public-gallery-credits.html`, servito dal backend e collegato
dall’app. Pubblico dominio e CC BY-SA3.0; nessun endorsement NASA.

`prepare_public_presets.py` usa i modelli ONNX fissati (detector160 e glintr100),
CPU2thread e OpenCV1thread, senza download. Ha elaborato realmente tutti120 i
ritratti; log in `tmp/mobile-public-presets-20261020/inference.log`. Non è una
misura di parità pixel/float iOS né di accuratezza biometrica; soglia273 solo
dimostrativa. Nessuna nuova richiesta FHE su queste gallerie eseguita.
Le licenze delle immagini non sostituiscono le condizioni dei pesi InsightFace.

Questo catalogo arriva a120, non128: non sono stati duplicati o inventati
ritratti per raggiungere il numero richiesto. Il128 resta per ora disponibile
soltanto nel catalogo DigiFace di ricerca.
