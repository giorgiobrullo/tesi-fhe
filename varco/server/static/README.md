# Vista web della sessione Varco

Pagina read-only servita da `session_server.py` su `/demo`. L’app apre
`/demo#token=<demo_token>`: lo script rimuove subito il frammento e conserva
il token osservatore solo in memoria, senza cookie o localStorage. Il token
non viene inserito in richieste URL, inviti o log del browser.

La pagina legge `GET /session/demo` con Bearer osservatore, presenta galleria
ordinata, stato dei dispositivi, invito corrente emesso dall’host e attività
server. Le durate compaiono solo se misurate e fornite dall’API. Non mostra
esiti decifrati o filmati e non contiene operazioni amministrative.

Il QR usa **esattamente** `https://<origine>/#varco-invite=<invito>`; non è il
link osservatore della demo. Viene generato localmente con un encoder QR reale,
senza CDN. Se l’invito scade, viene consumato, o la connessione si interrompe,
il QR viene rimosso. L’approvazione resta nell’app dell’host.

`qr.js` include il codice QR MIT di Kazuhiko Arase distribuito nel pacchetto
npm `qrcode-terminal` 0.12.0 presente sul Mac. `vendor-qr/PROVENANCE.json`
registra origini e SHA256 dei moduli invariati, con licenze MIT e Apache-2.0.
L’adattatore accetta solo URL ASCII limitati: la codifica percentuale degli
inviti mantiene questa proprietà senza modificare il payload.

Verifica senza server, rete, socket o materiale privato:

```sh
node --check mobile/server/static/session-demo.js
node --check mobile/server/static/qr.js
node mobile/server/static/tests/session-demo-test.cjs
```

La suite usa stream `Response` reali e un DOM minimale, verifica 11 casi:
assenza di token, header e destinazione fissi, QR/invito distinto dal token,
nomi trattati come testo, invito scaduto, token revocato, rete interrotta,
sessione chiusa, replica obsoleta, cancellazione della vista all’uscita e
risposta oltre il limite di 2 MiB. Non è una prova di integrazione HTTPS,
scansione su iPhone o FHE.
