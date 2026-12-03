# Servizio pubblico delle sessioni

Questo record descrive l'installazione del 20 ottobre 2026, con il contratto v9
e il binario `varco_demo_composite_v9`. Il 3 novembre 2026 il servizio è stato
aggiornato al contratto v10 (binario `varco-server`, TFHE-rs 1.8.1, costruito con
`python3 scripts/build.py server`), che richiede chiavi nuove su server e telefoni.
Con questa versione un iPhone 17 Pro ha completato un riconoscimento sulla galleria
pubblica da 120 volti in 20,4 s, di cui 19,1 s di valutazione sul server. Le
sezioni seguenti sui componenti restano valide; i nomi dei binari v9 sono storici.

Il 6 novembre 2026 il pool è passato da quattro a dodici evaluator (porte
loopback 19670–19681) e un dispositivo senza richieste per 15 minuti restituisce
il proprio evaluator (`idle_seconds: 900`), conservando sessione e impronta della
chiave. Un evaluator con la chiave caricata occupa circa 330 MB, misurati sulla
VM durante dieci valutazioni; le valutazioni restano serializzate dal lock del
servizio. Copie dei file e della configurazione precedenti sono in
`/opt/varco-sessions/deploy-backups/2026-11-06-idle/`. Dopo il riavvio una
sessione completa dal simulatore (chiave, riconoscimenti, chiusura) è riuscita.

Il 10 novembre 2026 lo stesso Caddy serve anche due pagine statiche da
`/opt/varco-sessions/mobile/server/deploy/site`, montata in sola lettura su
`/srv/site`: `/come-funziona/`, la spiegazione interattiva (`explainer/`,
costruita con `BASE_PATH=/come-funziona bun run build`), e `/app/`, la pagina di
installazione (`server/site/app/index.html`) con il link TestFlight e l'APK
Android 0.1.0 (versionCode 2, SHA-256 `885bd12e…3bd6`). Il resto del dominio
resta instradato al servizio delle sessioni. Copie della configurazione
precedente sono in `/opt/varco-sessions/deploy-backups/2026-11-10-site/`.

Il 20 ottobre 2026 il nuovo servizio è stato installato su Oracle
`ubuntu@<server privato>`, Ubuntu 24.04 ARM64. Origine pubblica:
https://varco.giorgiobrullo.dev. La vecchia demo https://tfhe.giorgiobrullo.dev
rimane nel proprio servizio e tunnel, senza sostituzioni o riavvii.

Le ricevute della sessione sono in `tmp/mobile-public-deploy-20261020/`;
il record datato in `docs/research-state/2026-10-20/` distingue verifiche
pubbliche, Swift su Mac e prove ancora necessarie su telefoni reali.

## Componenti su Etna

- `/opt/varco-sessions`: soli sorgenti necessari e runtime mobile congelato,
  compilato nativamente con il relativo `Cargo.lock`, `--release --locked`,
  due job e priorità ridotta. Binario ELF AArch64 in
  `build/release/varco_demo_composite_v9`; nessun binario Mach-O distribuito.
- `varco-sessions.service`: Python standard library, utente dedicato,
  stato/configurazione privata sotto `/var/lib/varco-sessions`.
  API soltanto su `127.0.0.1:9040`; quattro evaluator indipendenti sulle porte
  loopback 19670–19673, avviati soltanto quando un membro ne ha bisogno.
- `varco-sessions-relay.socket/service`: `systemd-socket-proxyd` dal bridge
  Docker privato `172.21.0.1:19040` alla API loopback. Nessuna nuova porta
  del backend pubblicata su Internet.
- `varco-sessions-https`: immagine ufficiale Caddy fissata tramite digest,
  rete Docker `traefik` già esistente, filesystem di sola lettura.
  `compose.traefik.yml` e `Caddyfile.traefik` sono la configurazione usata.
- Il Traefik esistente instrada soltanto SNI `varco.giorgiobrullo.dev`
  in TCP passthrough al nuovo Caddy. Non è stato ricreato o riavviato.
  Il record Cloudflare A è DNS-only verso `130.61.10.160`: il proxy Free
  limita gli upload a 100 MB, insufficienti per la evaluation key da 306.562.265 byte.

## HTTPS e rinnovo

Il resolver ACME `default` di Traefik emette e rinnova il certificato.
Il suo certs-dumper già attivo esporta la directory del nuovo dominio;
solo quella directory è montata nel nuovo container, in sola lettura.
Il container usa UID:GID997:1002, proprietario già osservato dei file del
certs-dumper su Etna, senza cambiare i permessi del certificato o della chiave.
Nessuna chiave TLS è stata letta nei log, scaricata o caricata dal Mac.

Il router HTTP per i certificati usa `HostRegexp` e `tls.domains[0].main`
esplicito. In Traefik 3.6 un router HTTP con `Host` esatto precede anche
il router TCP dello stesso SNI; quella variante intercetta l'upload e il suo
readTimeout predefinito di 60 s. Il router configurato consente invece il
passthrough del normale traffico, conservando la gestione ACME.
La porta 8080 del nuovo Caddy risponde421 ed è solo il fallback di tale router.

`varco-sessions-cert-reload.path` osserva il certificato pubblico;
la relativa unità esegue `varco-cert-reload` (in `/usr/local/sbin`), che riavvia
il container Caddy solo se il certificato visto dal container è diverso da quello
sull'host. Un SIGUSR1 non basta: il dumper ricrea la cartella dei certificati e il
container in esecuzione resta sul vecchio bind mount (sito irraggiungibile dal
14 al 17 novembre 2026). Il timer di 12 ore è un recupero se un evento viene perso.
Il reload è verificabile subito; il futuro rinnovo Let's Encrypt rimane
un comportamento configurato, da osservare alla scadenza effettiva.
La API amministrativa Caddy è disabilitata.

## Configurazione e limiti

La configurazione iniziale è generata esclusivamente sul server con
`demo_sessions.py prepare --origin https://varco.giorgiobrullo.dev --capacity 4`. File 0600, directory 0700, nessun codice
privilegiato incluso nell'app. Il binario è poi impostato al percorso Linux
sopra e la configurazione verificata con `session_server.py --check`.
Non sovrascrivere la configurazione o lo stato per recuperare capacità.

La creazione pubblica è abilitata con limite globale 5/minuto; quattro device
contemporanei, otto stanze, scadenza di 2 ore e invito monouso da 120 secondi. I preset pubblici
sono 12/32/64/120/128; crediti individuali a
https://varco.giorgiobrullo.dev/public-gallery-credits.html, vincolati allo
SHA256 nei JSON. DigiFace R-UDA non commerciale non è installato nel servizio
pubblico. I diritti dei pesi InsightFace restano separati dalle licenze foto.

L'upload ha limite 320 MiB e deadline di 1800 s nel backend per il corpo, con 20 s
massimi senza dati; il client Apple aspetta 1860 s per il caricamento della chiave.
Caddy ha read_timeout di 1900 s, perché il timer parte con la richiesta e quindi
copre anche il caricamento: con 190 s una chiave da 307 MB falliva sotto circa
13 Mbit/s in upload (POCO F1 a 6 Mbit/s, 24 novembre 2026). Le richieste native
attendono fino a 180 s, con margine di 190 s nel proxy (response_header_timeout,
che parte a corpo inviato). Sotto circa 1,4 Mbit/s il caricamento resta impossibile.
Mutazioni, stato membro e operazioni native restano serializzati globalmente:
la capacità quattro non è una promessa di throughput parallelo.
I template della galleria sono in chiaro sul server; la chiave segreta resta
sul client e query/esito del riconoscimento sono cifrati.

## Reattività della pagina

L’osservatore web legge una copia del riepilogo pubblicato agli aggiornamenti
della stanza, senza attendere il lock globale di upload e valutazioni. Non
riceve vettori, chiavi o credenziali dei membri; durante una query vede
l’elaborazione in corso. Scadenze di stanza e invito sono applicate anche
quando la pulizia viene differita.

Il ciclo di accettazione HTTP resta libero da pulizia, persistenza e attese
native. Un unico thread dedicato ripete il controllo delle scadenze con pause
di 0,5 secondi, saltandolo se il lock globale è occupato. La chiusura del server
ne impedisce nuovi avvii e attende al massimo un secondo; la pulizia già in corso può
richiedere più tempo. Pagina, risorse statiche e osservatore restano servibili
durante queste operazioni. Il runtime e il costo FHE sono invariati; questa
separazione non costituisce una SLA di latenza o disponibilità produttiva.

## Gestione

```sh
sudo systemctl status varco-sessions.service varco-sessions-relay.socket
sudo systemctl status varco-sessions-cert-reload.path varco-sessions-cert-reload.timer
sudo docker compose -f /opt/varco-sessions/mobile/server/deploy/compose.traefik.yml ps
curl --fail https://varco.giorgiobrullo.dev/capabilities
```

I cambiamenti del backend richiedono solo il riavvio della nuova unità;
un riavvio interrompe le stanze/evaluator attivi. I cambiamenti del proxy
richiedono validazione Caddy/Compose e la sola ricreazione del nuovo container.
Non intervenire su `/opt/varco-demo`, sui processi di ricerca o sui servizi
Matrix/Traefik/cloudflared esistenti. Conservare i tentativi e le ricevute.

Rimangono separati: controllo rete con codice Swift dell'app su Mac, prova
fisica iPhone e prova due telefoni con camera/QR/enrollment/riconoscimento.
Nessun singolo HTTP 200 dimostra tutte queste proprietà.

Fonti operative: [limiti Cloudflare](https://developers.cloudflare.com/cache/concepts/default-cache-behavior/#upload-limits),
[selezione TCP/HTTPS Traefik 3.6](https://github.com/traefik/traefik/blob/v3.6.0/pkg/server/router/tcp/router.go),
[segnali Caddy](https://caddyserver.com/docs/command-line/#signals).

## Informativa privacy e TestFlight (29 ottobre 2026)

L’informativa pubblica è https://varco.giorgiobrullo.dev/privacy.html.
Il contenuto sorgente è `../static/privacy.html`; la route dedicata nel
`Caddyfile.traefik` restituisce lo stesso documento senza coinvolgere il backend.
Quando si aggiorna il contenuto, aggiornare anche il corpo della risposta
Caddy. Validare la configurazione prima di ricaricare il solo proxy con
SIGUSR1. Non è necessario riavviare il servizio sessioni.

La configurazione precedente sul server è conservata come
`Caddyfile.traefik.before-privacy-20261029`. La verifica HTTP ha restituito 200
con tipo `text/html; charset=utf-8`; il corpo pubblicato coincide con il
sorgente, escluso il newline finale. `/capabilities` risponde ancora 200.
Le ricevute locali sono in `mobile/build/ios/testflight-20261029/privacy/`.

## Registri (dal 17 novembre 2026)

- `deploy/logs/access.log`: log di accesso di Caddy (pagine e API), ruotato ogni
  24 ore e cancellato dopo 30 giorni; senza Authorization, Cookie, dettagli TLS
  e header di risposta. L'indirizzo del client è quello di Traefik (TLS passthrough).
- `/var/lib/varco-sessions/logs/activity.log`: una riga JSON per richiesta al
  server sessioni (percorso, esito, durata, byte in ingresso, User-Agent e
  un'impronta di 10 cifre esadecimali del token), senza le interrogazioni
  periodiche riuscite; ruotato a mezzanotte UTC, 30 file conservati.
- `Caddyfile.traefik` è montato come singolo file: modificarlo sul posto (`tee`),
  non con `mv`, oppure riavviare il container, perché un file sostituito cambia
  inode e il container continua a leggere il vecchio.
