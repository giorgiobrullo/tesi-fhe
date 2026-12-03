# VGGFace2 con tre fotogrammi obbligatori e nuova iscrizione

L’app iOS passa tre immagini a `LocalEmbeddingEngine.embed`. L’errore su una qualsiasi immagine interrompe la produzione dell’intero embedding. Nella prova di novembre che confrontava iOS con Python, il test consentiva di usare gli embedding dei soli fotogrammi validi per rendere le due catene confrontabili. Anche nell’analisi di allora denominata «strict», una delle 120 iscrizioni mantenne il vettore ricavato da due fotografie per preservare la galleria. Questo esperimento applica la regola dell’app sia all’iscrizione sia alla ricerca.

## Protocollo

Il manifest VGGFace2 del 2 ottobre fissa 120 iscritti, 130 sconosciuti, l’ordine della galleria e le fotografie originali. Si tenta l’iscrizione con tutte e tre le immagini assegnate. Per l’unico iscritto con un volto non rilevato nella prova precedente, si sono predisposte al massimo tre triplette sostitutive della stessa identità, prima di eseguire l’inferenza. Si ordinano i nomi dei file e si prendono i primi nove con digest distinti ed estranei a tutte le fotografie del manifest iniziale. Vale la prima tripletta interamente riuscita; le successive non concorrono alla scelta. Tutti i record native sono calcolati in un’unica esecuzione XCTest per poter verificare l’esito della regola. Se nessuna tripletta fosse riuscita, il protocollo non avrebbe prodotto la galleria completa.

Il motore dell’app elabora da file le fotografie nel simulatore iPhone 18 Pro Max con iOS 27.2 e ONNX Runtime 1.20.0. Per la condizione con una foto, il test passa tre copie dello stesso file all’interfaccia che esige tre fotogrammi. La condizione a tre foto usa tre file distinti. Entrambe mantengono il primo tentativo di ricerca per ogni persona, compresi quelli senza vettore. Il confronto intero con la galleria è eseguito in chiaro con la soglia comune inclusiva 273, il primo minimo e il codice zero per il rifiuto. La valutazione riguarda i file del dataset, il codice di estrazione e i suoi limiti di ammissibilità. Non misura il posizionamento, il controllo di profondità o una ripresa di tre fotogrammi consecutivi dalla fotocamera.

Il confronto con la catena Python del 2 ottobre impiega la sua galleria originale di 120 persone, che ammetteva un’iscrizione da due fotografie. Le persone coincidono nelle due gallerie, ma per l’unico iscritto con una nuova iscrizione cambiano anche le fotografie di riferimento. La colonna `relaxed_native_code` in `decisions.csv` ricalcola sullo stesso simulatore il caso precedente, ammettendo fotogrammi parziali all’iscrizione e alla ricerca.

## Riproduzione

Dalla radice di Tesi-FHE:

```sh
sh docs/validazione/procedure-2026-11-26/biometria/run.sh A3055554-B6D7-4EE6-8748-C51190AD958B
.venv/bin/python docs/validazione/procedure-2026-11-26/biometria/analyze.py
```

`freeze.json` conserva manifest, regola, ordine e hash delle nuove fotografie. I vettori di lavoro e il registro Xcode restano nella directory privata `tmp/strict-vgg-ios-20261126`. Il test riprende gli ID già scritti in `results.jsonl`; per una nuova esecuzione completa si conserva prima il risultato precedente in una directory diversa. `summary.json` distingue tentativi, query ammissibili, ricerche riuscite, rifiuti e concordanza sugli input validi per entrambe le procedure.

## Risultati

Il motore ha prodotto tre embedding per 119 delle 120 iscrizioni al primo tentativo. Per la persona rimanente, la prima tripletta sostitutiva prestabilita ha permesso di completare l’iscrizione. Tutti i 120 riferimenti sono quindi costruiti con tre foto ammesse. Non è stato necessario usare il secondo o il terzo tentativo sostitutivo.

| Foto per query | Iscritti riconosciuti / query valide | Tentativi iscritti | Sconosciuti accettati / query valide | Tentativi sconosciuti | Codici uguali a Python sui casi validi in entrambe |
|---|---:|---:|---:|---:|---:|
| Una, presentata tre volte | 110/119 | 120 | 2/129 | 130 | 246/247 |
| Tre distinte | 119/120 | 120 | 2/129 | 130 | 249/249 |

Con tre foto reali distinte, uno sconosciuto non ha prodotto una query perché il rilevamento è fallito in uno dei tre fotogrammi. La procedura che ammetteva i soli fotogrammi validi generava invece una query anche in quel caso e misurava 2/130 sui 130 sconosciuti. Sulle 249 ricerche ammissibili in entrambe le procedure, i codici del motore iOS con la galleria interamente iscritta con tre foto coincidono tutti con quelli della procedura iOS che consentiva fotogrammi parziali. Con una foto si sono verificati due fallimenti di acquisizione, uno per gruppo. Fra gli iscritti ammessi non ci sono attribuzioni a un’identità sbagliata in alcuna delle due condizioni.
