# Gateway per i client mobili

Il gateway espone solo `GET /stato`, `POST /chiave` e `POST /varco`, tutti con
`Authorization: Bearer <token-dispositivo>`. Inoltra i byte al servizio nativo
esistente, su loopback, conservando gli header di contratto, conteggi e profilo.
Non riceve la chiave segreta del telefono, non estrae embedding e non decifra.

Ogni dispositivo ha un token e una porta evaluator distinti. Il motore attuale
mantiene **una sola evaluation key per processo**: una seconda chiave diversa
produce `409`. Il gateway conserva questo errore e non riavvia o riconfigura il
motore. Il server deve predisporre un evaluator e la galleria per ogni coppia
di chiavi. La configurazione non consente di condividere accidentalmente la
stessa porta fra due token.

## Preparazione locale

Non avviare altri evaluator durante campagne temporizzate già attive. Il
gateway non avvia, arresta o modifica alcun processo FHE.

1. Copiare `gateway.example.json` in un file privato, per esempio
   `gateway.local.json`, e applicare `chmod 600 gateway.local.json`.
2. Generare un token per ciascun telefono:

   ```sh
   python3 gateway.py --new-token
   ```

   Il comando mostra il token e il suo SHA-256. Salvare il token nelle
   impostazioni protette dell'app e mettere soltanto il digest nel file del
   gateway. Non aggiungere token reali al repository, alla cronologia dei
   comandi o a servizi esterni. I segnaposto dell'esempio sono rifiutati.
3. Impostare `upstream_port` alla porta dell'evaluator già predisposto per
   quel telefono, senza esporre la porta nativa sulla rete.
4. Verificare la configurazione senza aprire connessioni:

   ```sh
   python3 gateway.py --config gateway.local.json --check
   ```

5. Avviare il gateway:

   ```sh
   python3 gateway.py --config gateway.local.json
   ```

Ascolta soltanto su `127.0.0.1:9040`, o sulla porta configurata. Usare un proxy
HTTPS sullo stesso host; `Caddyfile.example` contiene una configurazione da
completare con il proprio dominio. Il token non va inviato su HTTP pubblico.
Il gateway non usa gli header `X-Forwarded-*` per scegliere host o dispositivi.

## Contratto delle richieste

| Richiesta | Corpo massimo | Risposta massima |
|---|---:|---:|
| `GET /stato` | 0 byte | 4 MiB |
| `POST /chiave` | 320 MiB | 128 KiB |
| `POST /varco` | 64 KiB | 128 KiB |

I POST richiedono `Content-Length` e byte binari. Non usare multipart,
Base64 o `Transfer-Encoding: chunked`. Le librerie native devono inviare il
file `server.key` con lunghezza nota; la chiave viene inoltrata a blocchi di
64 KiB. Il gateway non tiene in memoria l'intero upload. Il servizio nativo
può comunque caricare integralmente il bundle di valutazione: questa modifica
non riduce il suo uso di memoria né il costo di keygen sul telefono.

Le risposte binarie vengono lette entro il limite prima di emettere il successo.
Una risposta troncata diventa `502`. Il core Rust sul telefono deve ancora
verificare contratto, fingerprint della chiave, snapshot della galleria e
contenuto cifrato prima di mostrare un'identità: il forwarding non sostituisce
questi controlli.

Il gateway non espone enrollment, reset, foto, file, nomi di dispositivi o un
endpoint amministrativo. Enrollment e gestione della galleria restano attività
locali separate. Le richieste provenienti direttamente da browser (`Origin` o `Sec-Fetch-*`)
sono rifiutate. Non vengono registrati token, corpi, chiavi o risultati.

Una sola richiesta per dispositivo può raggiungere il suo evaluator. Una
seconda contemporanea riceve `429`; dispositivi distinti hanno lock distinti.
Il numero di connessioni simultanee al gateway è limitato (8 di default).
Timeout e limiti sono configurati nel file. Un upload interrotto deve essere
ritentato; `POST /chiave` resta idempotente per lo stesso fingerprint secondo
il servizio nativo.

La fase di lettura degli header ha un limite totale pari a
`client_timeout_seconds`; il caricamento del corpo ha il limite totale
`upload_timeout_seconds`. Ogni lettura sottostante usa il tempo ancora
disponibile, così un invio molto lento non prolunga il limite a ogni blocco.
`upstream_timeout_seconds` regola l'attesa del servizio nativo; il proxy HTTPS
deve lasciare un margine maggiore per ricevere la relativa risposta.

## Verifiche del trasporto

```sh
python3 -m unittest discover -s mobile/server -p 'test_*.py' -v
```

Eseguire dalla radice del pacchetto. La suite usa evaluator stub locali e
controlla autenticazione, isolamento fra due porte, limiti, framing HTTP,
forwarding binario/header, conflitti di chiavi e risposte troncate. Non esegue
TFHE e non misura correttezza crittografica o prestazioni del motore.

Per ambienti in cui il sandbox vieta anche il bind su loopback, esiste una
verifica separata dell'handler senza socket:

```sh
python3 -m unittest discover -s mobile/server -p 'test_gateway_offline.py' -v
```

Questa esegue l'handler reale con stream di memoria e un trasporto evaluator
stub. Copre dati binari, autenticazione, routing, limiti, header e gestione
degli errori. Non certifica integrazione HTTP su rete, TLS, comportamento del
servizio nativo o correttezza FHE; non sostituisce la suite di integrazione e
non nasconde i relativi blocchi di esecuzione.

## Sessioni condivise della demo

`session_server.py` è un ingresso alternativo al gateway statico: serve le API
sessioni, il trasporto nativo e la pagina `/demo`. Non avvia nulla all’import.
Una stanza condivide una galleria **ordinata** di template interi in chiaro;
ciascun telefono mantiene la propria chiave privata e ha un evaluator dedicato.
Il protocollo/circuito TFHE esistente non cambia. Il server non riceve foto,
chiavi private o richieste di riconoscimento in chiaro.

La nuova app può creare una stanza, mostrare un invito QR, richiedere l’ingresso,
approvare partecipanti e iscrivere volti. Il backend:

- separa credenziali di creazione, host, partecipanti e osservatore web;
- rende gli inviti validi per 120 secondi e un solo utilizzo; il claim non dà
  accesso a chiavi/query/galleria prima dell’approvazione dell’host;
- replica la stessa galleria nello stesso ordine su evaluator con chiavi diverse;
- impone alle nuove iscrizioni reali la soglia `273` del profilo esistente,
  senza accettarla dal telefono; i preset sintetici fidati conservano la propria
  soglia `4`. Nessuno dei due riusi costituisce una nuova calibrazione su telefono;
- blocca query su repliche parziali o obsolete e conserva epoch/revision locali;
- conserva solo hash delle credenziali nello stato persistente privato, insieme
  ai template canonici; gli inviti leggibili per il QR restano solo in RAM;
- chiude/espira stanze e revoca credenziali. I worker gestiti sono terminati
  soltanto tramite gli handle `Popen` creati da questo servizio.

### Configurazione dell’operatore

Copiare `sessions.example.json` in un file privato e sostituire i segnaposto.
Servono un dominio HTTPS sotto controllo e il suo proxy locale. In modalità
privata serve anche un token di creazione casuale fornito all’host, con il suo
SHA-256 nella configurazione. In modalità pubblica esplicitamente abilitata
non serve un codice da copiare nell’app. Il dominio dell’esempio non
attesta DNS, certificati o deployment effettuati. Gli ospiti usano soltanto QR.

```sh
chmod 600 /percorso/privato/sessions.local.json
python3 mobile/server/session_server.py --config /percorso/privato/sessions.local.json --check
python3 mobile/server/session_server.py --config /percorso/privato/sessions.local.json
```

L’ascolto è solo `127.0.0.1`; inoltrarlo con il proxy HTTPS configurato.
`--check` non apre socket, non scrive lo stato e non lancia processi.

Con `evaluator_binary` il pool avvia evaluator nuovi su porte libere
predeterminate, controlla il banner del proprio processo e non adotta né segnala
processi preesistenti. La capacità del pool limita i dispositivi contemporanei.
Un dispositivo che per `idle_seconds` (900 di default) non fa alcuna richiesta,
neppure la lettura periodica dello stato che l'app esegue finché è aperta,
restituisce il proprio worker: la stanza resta aperta, il dispositivo risulta
`paused` e conserva l'impronta della chiave. Alla richiesta successiva riceve un
worker vuoto e l'app ricarica la stessa chiave, come dopo il riavvio di un
worker; una chiave diversa resta rifiutata. Un worker con la chiave caricata
occupa circa 330 MB di memoria residente.
Dopo un crash del processo padre possono restare worker orfani: le loro porte
vengono saltate, senza terminarli o riusarli. L’operatore deve verificarli
separatamente. Questo servizio non va avviato durante campagne temporizzate
senza aver verificato l’isolamento delle risorse.

Omettendo `evaluator_binary`, le porte devono avere evaluator già predisposti e
**vuoti**. Ogni porta assegnata viene registrata come consumata e non viene mai
riassegnata a un altro dispositivo, nemmeno dopo la chiusura di una stanza.
Alla chiusura la galleria viene cancellata soltanto se il fingerprint dell’evaluator
assegnato corrisponde ancora al dispositivo. Un evaluator offline può richiedere
pulizia separata dell’operatore: non viene promessa cancellazione su un processo
irraggiungibile. Non vengono fermati o resettati evaluator sconosciuti. Lo stato va mantenuto;
non eliminarlo per recuperare capacità su processi ancora vivi.

### API

| Metodo e percorso | Autorizzazione | Corpo / esito |
|---|---|---|
| `GET /capabilities` | nessuna | modalità di creazione e catalogo dei preset disponibili |
| `POST /sessions` | token di creazione oppure modalità pubblica abilitata | `name`, `device_name`, `preset_id` facoltativo → credenziale host e token demo |
| `POST /sessions/join` | invito monouso nel JSON | `invite`, `device_name` → credenziale in attesa |
| `GET /session` | partecipante | stato della stanza, pronto/galleria/versione |
| `POST /session/invites` | host | nuovo invito breve; invalida il QR precedente |
| `POST /session/approve` | host | `member_id` → assegna evaluator dedicato |
| `POST /session/revoke` | host | `member_id` → revoca un ospite |
| `POST /session/enroll` | host | `identity_id`, `name`, `vector` di 512 interi; lo stesso `identity_id` sostituisce il volto |
| `POST /session/unenroll` | host | `identity_id` → rimuove il volto; gli indici successivi scalano |
| `POST /session/leave` | partecipante | lascia; l’host termina la stanza |
| `POST /session/close` | host | termina la stanza |
| `GET /session/demo` | osservatore | riepilogo senza template/credenziali private |
| `GET /stato`, `POST /chiave`, `POST /varco` | partecipante approvato | protocollo nativo invariato |

I corpi JSON hanno un limite di 64KiB; la chiave viene verificata in un file temporaneo privato e inoltrata in streaming,
le query sono limitate a 64KiB e le risposte native conservano gli header del
contratto. Le API native di reset/iscrizione restano irraggiungibili da fuori:
il coordinatore le usa solo verso i propri evaluator assegnati.

I nomi sono unici nella stanza; `identity_id` resta stabile durante una rinomina,
che ricostruisce la galleria senza cambiare l’ordine. Un aggiornamento viene
prima ammesso dal motore dell’host, poi applicato alla galleria canonica e alle
repliche. Un errore di replica marca quel dispositivo non pronto; non autorizza
una query su una galleria vecchia. Mutazioni, stato membro e operazioni native
restano serializzati globalmente, compresi caricamenti e valutazioni: la
capacità del pool non promette throughput parallelo.

Il link osservatore è `/demo#token=...`; quello d’invito è
`/#varco-invite=...`. I frammenti non arrivano al server HTTP. La pagina cancella
subito il token osservatore dall’URL e lo invia solo nell’header Authorization;
non usa CDN, analytics o librerie QR remote. L’invito è un’autorizzazione
all’ingresso da approvare, non contiene una chiave privata né un token membro.

### Reattività e limiti

`GET /session/demo` restituisce una copia del riepilogo osservatore pubblicato
agli aggiornamenti della stanza, senza acquisire il lock globale delle operazioni
native. Il riepilogo conserva l’ordine della galleria e non contiene vettori,
chiavi o credenziali dei membri. Durante una valutazione mostra l’evento di
elaborazione in corso; le letture applicano comunque la scadenza della stanza
e dell’invito.

Il ciclo che accetta le connessioni HTTP non esegue pulizia o persistenza.
Un solo thread dedicato ripete il controllo delle scadenze con pause di
0,5 secondi, saltandolo quando il lock globale è occupato. La chiusura del
server impedisce nuovi avvii e attende quel thread per al massimo un secondo; questo limite
non promette che la pulizia di un worker termini entro un secondo.
Pagina, risorse statiche e riepilogo osservatore possono quindi rispondere
durante upload, valutazioni e pulizia. Il costo FHE è invariato: non viene
promessa una latenza massima o una disponibilità produttiva.

### Verifiche delle sessioni

```sh
python3 -m unittest discover -s mobile/server -p 'test_session*.py' -v
python3 -m unittest discover -s mobile/server -p 'test_worker_pool.py' -v
```

I test offline usano l’handler reale su stream in memoria e un adapter nativo
simulato. Verificano routing, ruoli, inviti concorrenti/riutilizzati/scaduti,
chiavi distinte con roster identico, ammissione/rollback/repliche obsolete,
revoca e persistenza privata. Questi risultati **non** qualificano TLS, socket,
processi TFHE reali, correttezza rumorosa, due telefoni o prestazioni. Non viene
mai simulato un riconoscimento positivo nell’app o nella demo.

`test_session_responsiveness.py` usa anche HTTP reale su loopback, con un
evaluator sintetico bloccato, per verificare la risposta della pagina e
dell’osservatore durante upload, query e pulizia di una stanza scaduta.
Controlla inoltre scadenze, autorizzazione, isolamento delle copie e chiusura
del thread dedicato; non esegue FHE né qualifica TLS o prestazioni pubbliche.

### Creazione pubblica e gallerie predefinite

`allow_public_creation` è `false` per impostazione predefinita. Quando
l’operatore la abilita per la demo, `POST /sessions` accetta la creazione senza
Bearer: non viene inserita una credenziale privilegiata nel binario dell’app.
Le richieste pubbliche sono limitate globalmente da
`public_create_limit_per_minute` (5 per minuto di default, massimo 30), oltre
ai limiti di stanze, partecipanti e worker. Anche il conteggio del minuto viene
conservato nello stato privato per evitare che un riavvio azzeri il limite.
Il limite è della demo intera, non è basato su IP o header inoltrati.

`GET /capabilities` restituisce soltanto metadati pubblici dei preset; il
catalogo è vuoto se l’operatore non ha installato file curati. Non vengono
inventate gallerie o esiti positivi. `preset_id` omesso o `null` crea una galleria
vuota. Un identificativo sconosciuto viene rifiutato, senza ripiego silenzioso.

`gallery_presets` contiene percorsi assoluti di JSON locali con schema
`varco-gallery-preset`, versione `1`, `id`, `name`, `description`, `threshold`
e `entries` ordinate (`identity_id`, `name`, `vector` e `threshold` facoltativa).
Le soglie ammesse nei preset fidati sono solo `4` e `273`; la soglia dell’entry
prevale su quella del preset. L’app non può fornirle nell’enrollment: le nuove
iscrizioni usano sempre `273`. La replica preserva ciascuna soglia e l’ordine,
quindi una galleria mista di volti sintetici predefiniti e iscrizioni reali usa
le due policy originali, non applica impropriamente `273` a template sintetici.

I file curati `presets/digiface-12.json` e `presets/digiface-64.json` derivano
dai vettori pubblici sintetici già usati dalla demo; le rispettive provenienze
sono incluse nei file. Il parser controlla dimensione 512, valori `[-3,3]`,
norma entro il dominio, nomi/identità unici e limiti del catalogo. La galleria
viene copiata nella stanza, ma il dispositivo non è pronto finché il motore
nativo non ne ha ammesso e verificato l’intera replica con la sua chiave.

Alla chiusura, i template canonici vengono rimossi. I riepiloghi delle stanze
chiuse restano consultabili brevemente: lo sweep li elimina dopo 10 minuti,
con un massimo assoluto di 128 tombstone. Il ciclo crea/chiudi non accumula
quindi senza limite metadati o credenziali revocate.

### Catalogo pubblico e preset fino a128

La preparazione standard ora pubblica `public-12/32/64/120/128`, derivati da128
ritratti con crediti pubblico dominio/CCBY-SA e hash verificati. Il generatore
ha eseguito davvero inferenza locale sui modelli fissati; non distribuisce
le fotografie nell’app. `/public-gallery-credits.html` espone le attribuzioni;
la configurazione rifiuta preset pubblici se il file dei crediti manca o
non corrisponde allo SHA256 dichiarato. Il client mostra il collegamento.

`--research-presets` aggiunge DigiFace12/32/64/128, R-UDA non commerciale.
La stanza ammette256 per consentire iscrizioni oltre un preset128; non è una
qualificazione di prestazioni o correttezza FHE a quella dimensione. Per
provenienza, licenze e limiti vedere `presets/README.md`. Il catalogo pubblico raggiunge128 persone distinte; i primi120 template sono
preservati e le8 aggiunte hanno fonti NASA verificate. Il deployment pubblico
su Oracle è descritto in `deploy/README.md`; consultare le ricevute datate
per distinguere test HTTPS/Swift/FHE e verifica dei telefoni reali.
