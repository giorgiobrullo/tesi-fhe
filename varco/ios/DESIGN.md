# Varco: identità e interazioni

Varco riprende la porta dell’icona: menta su inchiostro. Il marchio compare nei
momenti chiave (introduzione, accoglienza, impostazioni, copertura privacy, QR);
tutto il resto usa materiali e componenti di sistema, così Liquid Glass, barre,
fogli e liste si comportano come nelle app Apple. Minimo iOS 26.

## Regole visive

- `VarcoDesign.swift` contiene colori, marchio e componenti condivisi.
- Menta `#8FE598` è il riempimento del marchio in entrambi gli aspetti: pulsanti
  principali, conferme, badge ed esiti, sempre con etichetta inchiostro `#0C1411`
  (il bianco di sistema sulla menta non ha contrasto). Come testo su bianco la menta
  non si legge: testo e icone usano `accent`, verde `#176645` in chiaro e menta in scuro.
- Sfondi, testo secondario e separatori sono semantici di sistema; nessun colore di
  fondo personalizzato sotto barre o liste, per non spegnere l’effetto bordo dello
  scorrimento.
- Il vetro sta solo nello strato di controllo: barre, pulsanti, pannelli sopra la
  fotocamera. Mai sui contenuti delle liste.
- Un’azione principale per stato, in basso e a tutta larghezza (`varcoProminent`,
  `varcoBarControl`): crea, completa preparazione, prova riconoscimento, torna alla
  sessione. Le azioni di conferma nei fogli usano il segno di spunta in alto a destra
  (`VarcoConfirmLabel`), l’annullamento la X in alto a sinistra.
- La sessione è una lista raggruppata con titolo grande (nome) e sottotitolo
  descrittivo («128 volti · 2 dispositivi»); attese e avanzamento stanno nella lista.
  Con la galleria vuota l’azione principale dell’host è «Registra un volto»; la
  ricerca compare oltre 12 volti. Invito e «+» per registrare sono in alto; il menu «…» raccoglie
  demo web, crediti, impostazioni, cambio e chiusura. La ricerca della galleria è
  quella di sistema, in basso come in iOS 26.
- Creazione e ingresso sono fogli: modulo nativo per la creazione; per l’ingresso
  scanner QR a tutto schermo, inserimento manuale e conferma del server.
- Il percorso cifrato (`VarcoPathView`) è l’elemento distintivo: spiega il flusso
  nell’introduzione e ne mostra l’avanzamento reale durante il riconoscimento.
  L’iscrizione non lo usa, perché invia un template in chiaro.
- «Dettagli tecnici» (Impostazioni, attivo di default perché è un prototipo di
  ricerca): spiegazione di ogni fase di preparazione, dimensioni e impronta delle
  chiavi TFHE, durata misurata di ogni fase del riconoscimento, codice 0/ID decifrato,
  byte cifrati inviati e ricevuti, revisione della galleria. Solo dati reali: niente
  stime o percentuali simulate.
- Dynamic Type resta attivo; il testo va a capo. Solo i pulsanti nelle barre si
  fermano alla prima dimensione di accessibilità e mostrano il Large Content Viewer,
  come i controlli di sistema.

## Inserimento del testo

Ogni campo ha un focus esplicito. Invio passa al campo successivo quando serve;
all’ultimo chiude la tastiera. La barra sopra la tastiera offre sempre «Fine».
I contenuti scorrevoli permettono di chiuderla trascinando. Prima di navigare,
aprire scanner/fogli o avviare un’operazione, il focus viene rimosso.
Non si intercettano tutti i tocchi con un gesto globale che interferisca con i pulsanti.

## Ritratti

La galleria visualizza ritratti locali da 56 pt, nomi e ricerca oltre 12 persone.
`Portraits/` contiene i 128 JPEG pubblici originali e un indice con attribuzione,
licenza e hash. Non contiene template numerici, modelli o chiavi. Il bundle
aggiunge circa 9,3 MB; non richiede richieste di rete per mostrare le fotografie.

Il lookup verifica preset, posizione nel prefisso, UUID e nome; controlla hash
sia dell’indice che del JPEG. ImageIO riduce la risoluzione in memoria e una
cache limitata evita di caricare tutti gli originali. Nessuna fotografia viene
scelta per somiglianza o generata. Per i volti registrati da questo telefono si
mostra una miniatura locale (ritaglio del volto, 384 px) salvata solo qui: protezione
file completa, esclusa dal backup, mai inviata, cancellata quando il volto esce dalla
galleria o quando si esce o si chiude la sessione. Gli altri telefoni e le persone
prive di un ritratto mostrano le iniziali. Fonti e licenze restano raggiungibili
anche dalla galleria e dalla scelta dei preset.

## Apertura e recupero della sessione

Caricamento, errore e sessione disponibile sono stati distinti. Lo spinner di
apertura è centrato nell’area disponibile; una sessione non valida non lascia
la schermata in apertura. Le risposte 401 e 410 fermano il polling e offrono
«Scegli una sessione». Si rimuove solo la selezione automatica all’avvio:
credenziali salvate e chiavi locali restano conservate. Errori di rete o server
permettono un nuovo tentativo. Risposte tardive di una sessione precedente
non possono sostituire quella corrente.

## Fotocamera

La guida locale usa il face tracking nativo ARKit quando
`ARFaceTrackingConfiguration.isSupported` lo consente; sugli altri dispositivi
usa AVFoundation e i landmark Vision. Un solo percorso usa la fotocamera alla
volta. Un errore ARKit interrompe l’acquisizione e propone un nuovo tentativo;
non passa silenziosamente all’altro percorso. La scelta tramite `isSupported`
non equivale a richiedere esclusivamente hardware TrueDepth.

ARKit misura distanza, direzione del volto rispetto alla fotocamera e
inclinazione, proiettando la posizione nella stessa area dell’anteprima.
Il fallback Vision usa la posa disponibile e la linea degli occhi; valori
necessari mancanti o non validi non valgono come posa corretta. Il rilevamento
distingue nessun volto, più persone, distanza da correggere, fuori centro,
posa da correggere e posizione accettata. Le istruzioni
«Avvicinati», «Allontanati», «Centra il volto» e «Tieni la testa dritta» indicano
la correzione. L’ovale è bianco in attesa, ambra per le correzioni e verde quando
la posizione è accettata. Testo e simboli accompagnano il colore.

L’acquisizione si completa automaticamente dopo almeno 2 secondi validi accumulati,
per il riconoscimento e per l’iscrizione: il template usa comunque gli ultimi tre
fotogrammi distanziati di almeno 0,4 s, quindi un’attesa più lunga non aggiunge nulla.
Una breve correzione o un movimento sospende l’avanzamento senza aggiungere
tempo; il progresso si conserva solo se il volto torna accettato entro
0,6 secondi dall’ultimo campione valido. Perdita o cambio della traccia, più
volti, intervalli più lunghi o tempi non validi azzerano la raccolta.
Alla consegna servono esattamente tre PNG con timestamp distinti, distanti
almeno 0,4 secondi e tutti acquisiti negli ultimi 1,5 secondi. Ogni PNG del
percorso ARKit richiede anche un nuovo controllo Vision sull’intera immagine
normalizzata, con un solo volto rilevato: il limite degli anchor ARKit non
dimostra da solo che nell’immagine ci sia una sola persona.

La fotocamera è a
tutto schermo su fondo scuro, con l’esterno dell’ovale oscurato; guida in alto,
barra e secondi rimanenti in basso, in pannelli di vetro sempre visibili.
L’ovale è centrato sull’anteprima, dove le guide misurano la centratura; la sua
dimensione è un riferimento visivo, non un criterio di accettazione. Durante
una pausa la guida chiede di fermarsi; il verde e il conto alla rovescia
riprendono quando la posizione torna accettata. Nessuna vibrazione durante
l’inquadratura (HIG, Playing haptics: le vibrazioni non devono disturbare la
fotocamera); un impulso morbido segnala la cattura accettata e l’esito usa le
notifiche di sistema (successo o avviso). VoiceOver annuncia guida ed esito.
L’apertura delle impostazioni e il riavvio camera cancellano lo stato precedente.
I PNG sono immagini intere, fisicamente orientate in verticale e non specchiate;
non viene applicato un nuovo ritaglio di allineamento. La fotocamera viene
fermata prima della consegna all’elaborazione locale. Un errore di codifica
interrompe la fotocamera e mostra «Riprova».
Durante l’elaborazione si mostrano fase e tempo trascorso, senza percentuali
simulate o promesse sulla durata del calcolo.

Questa guida non è una verifica di liveness né una validazione biometrica.
I test host coprono le regole pure e l’orientamento dei pixel sintetici;
orientamento reale del sensore, guida, aptica e completamento su iPhone
richiedono ancora la prova fisica della versione aggiornata.

## Accessibilità e verifica

Gli stati includono testo e simboli; il colore da solo non comunica l’esito.
Le foto sono decorative rispetto al nome leggibile da VoiceOver. Le dimensioni
accessibilità dispongono le azioni in verticale. Quando l’app copre il contenuto
in background, lo nasconde anche all’albero di accessibilità. L’ovale fotocamera
ha un bordo scuro dietro quello chiaro, per restare visibile sul video.

Riferimenti Apple: [branding](https://developer.apple.com/design/human-interface-guidelines/branding),
[tastiere virtuali](https://developer.apple.com/design/human-interface-guidelines/virtual-keyboards),
[colore](https://developer.apple.com/design/human-interface-guidelines/color),
[tipografia](https://developer.apple.com/design/human-interface-guidelines/typography),
[accessibilità](https://developer.apple.com/design/human-interface-guidelines/accessibility),
[feedback](https://developer.apple.com/design/human-interface-guidelines/feedback),
[aptica](https://developer.apple.com/design/human-interface-guidelines/playing-haptics).
Questi criteri guidano il design; non costituiscono una certificazione Apple.

Controllo risorse riproducibile:

```sh
python3 -B mobile/scripts/package_portraits.py --check
python3 -B -m unittest discover -s mobile/scripts -p 'test_package_portraits.py'
```

`VarcoUITests/InteractionTests.swift` contiene prove per i gesti nel simulatore,
compresa la chiusura della tastiera. La prova pubblica della galleria crea e
chiude una propria sessione; può preparare nuove chiavi nel simulatore e
caricare la sola chiave di valutazione. Non apre la fotocamera né esegue FHE.
Il runner Instruments non è partito nella sessione del 21 ottobre: queste
interazioni non risultano eseguite. Le ricevute, i test deterministici del
recupero e le schermate di fixture native sono nei record di ricerca datati;
le fixture non qualificano fotocamera, gesti o riconoscimento su iPhone.

## Conformità HIG (21 ottobre 2026)

Verifica sulle pagine ufficiali (testo salvato in `tmp/mobile-hig-audit-20261021/text/`),
solo sezioni generali e iOS. Applicato: Chiudi (✕) a sinistra nei fogli senza
conferma, conferma con segno di spunta prominente a destra, simboli della barra
monocromatici, un solo pulsante prominente per vista, niente Liquid Glass nei
pulsanti del contenuto, titoli entro 15 caratteri e mai il nome dell’app, un solo
foglio alla volta, introduzione facoltativa («Salta»), progresso a passi,
etichette di caricamento specifiche, varianti a contrasto elevato dei colori,
nessun limite a Dynamic Type nella fotocamera, testi senza riferimenti di genere,
messaggi d’errore con l’azione da compiere, collegamento alle Impostazioni se la
fotocamera è negata, stringhe di permesso complete.

Seconda verifica (63 pagine): `.inactive` copre lo schermo senza interrompere il
riconoscimento; conferma anche con lo scorrimento del foglio modificato; sessioni recenti
rimovibili (solo da questo telefono); esito negativo spiegato con «Riprova»; nessun
simbolo Face ID; schede sulla fotocamera in materiale standard; menta con varianti a
contrasto elevato reali; logo solo in introduzione, impostazioni e QR; pulsante Cancella
nei campi; annunci VoiceOver mai persi; app solo iPhone. Dettagli e motivi delle
esclusioni in `tmp/mobile-hig-audit-20261021/README.md`.
