# Validazione sperimentale del motore FHE mantenuto

11 ottobre 2026. La validazione sperimentale richiesta è conclusa: inventario delle campagne, nuove acquisizioni genuine, confronto cifrato con l'oracolo e diagnostica del percorso packed. Il risultato sostiene la correttezza osservata del motore sui casi provati. La conferma generale di **FPIR≤1% resta non ottenuta**; i limiti del campionamento e della calibrazione sono parte del risultato.

La metrica concordata è **DIR a soglia calibrata sul target FPIR=1%**: riconoscimenti corretti e accettati degli iscritti, alla soglia scelta per limitare gli accessi degli sconosciuti. Non significa 1% di errori complessivi. Non si assume un requisito globale FHE di 2⁻⁶⁴ e non si riapre la vecchia catena di dimostrazioni; le circa 90 pagine LaTeX restano materiale di lavoro.

## Configurazione e metodo

Motore fast TFHE-rs 1.8.1, galleria di 120 template, soglia comune **T=273**, quantizzazione a 512 coordinate in [−3,3], scala 0,04098006 e norma quadratica della query ≤1024. PublicParallel/Both/Repack, Dif4/base1024, 16 thread, G4 disabilitato; parametri crittografici invariati. Binario di produzione SHA256 `5b157b37c74c995f624d049d400cb5c0c62cdf4b71e121ebc926c90d17fec546`, circuito `96269130d3ed5fca499bf5ea04d901760400e2007992dc6feffbd832f739e367`.

L'oracolo usa `score_i = ||g_i||² − 2<g_i,q>`, sceglie il **primo minimo degli score originali**, applica la soglia inclusiva del vincitore e restituisce il suo ID oppure zero, senza ripiego. Per la biometria si riusa il [protocollo esistente](~/.codex/worktrees/tesi-main-20260920/Tesi-FHE/docs/validazione/PROTOCOLLO_BIOMETRICO.md). Il confronto FHE valuta la concordanza aritmetica con questa regola, separatamente dall'esattezza dell'identificazione.

Prima delle nuove esecuzioni sono stati inventariati **1.378 record biometrici** e le campagne FHE/rumore conservate. Gli esperimenti completati non sono stati ripetuti. Nuove selezioni, fonti e target sono stati fissati prima della nuova casualità o inferenza. Dossier finale: [finishing-validation-20261011](tmp/finishing-validation-20261011/root/SOURCE_COPY.json).

## Biometria: conteggi, separazione e incertezza

Le condizioni sotto sono distinte e condividono in parte le persone: non si sommano come ricerche indipendenti. DIR e FPIR hanno come denominatore le ricerche ammissibili, non tutte le coppie query/template. Definizioni coerenti con [NIST FRTE 1:N](https://pages.nist.gov/frvt/html/frvt1N.html).

| Condizione in chiaro, T273 | DIR osservata | FPIR osservata | Fallimenti genuini / sconosciuti |
|---|---:|---:|---:|
| VGG, 2 ottobre, originali, query 1 foto | 110/119 = 92,44% | 1/128 = 0,781% | 1 / 2 |
| VGG, originali, query 3 foto fuse | 119/120 = 99,17% | 2/130 = 1,538% | 0 / 0 |
| VGG, preparazione UI, query 1 foto | 110/119 = 92,44% | 2/129 = 1,550% | 1 / 1 |
| VGG, preparazione UI, query 3 foto fuse | 118/120 = 98,33% | 3/130 = 2,308% | 0 / 0 |
| Demo, sconosciuti MUCT/London, 7 ottobre | Non misurata allora | **2/378 = 0,529%** | — / 0 |
| Demo, nuove acquisizioni genuine, 11 ottobre | **23/23 = 100%, 15 persone** | Non misurata in questa campagna | 0 / — |

La calibrazione storica separa tuning e test entro sette split, poi sceglie T273 come mediana. **Non è attestato un holdout globalmente indipendente per quella mediana**: le persone possono cambiare ruolo fra split. Il riepilogo 37/3500 a T273 non corregge questa limitazione. La prova UI è una sensibilità appaiata su input già osservati. Non è stata ricalibrata la soglia dopo i risultati.

Per i nuovi genuini sono state prefissate 56 alternative per 39 iscritti NASA. Prima di inferenza, 23 asset di 15 persone sono stati ammessi come acquisizioni diverse dal ritratto d'iscrizione; 33 esclusi per derivazione o provenienza insufficiente. Quattro erano già stati valutati. I 19 download inizialmente falliti sono stati recuperati senza sostituire asset: tutti HTTP200, lunghezza e SHA1 attesi. Un distinto tentativo diagnostico ha ricevuto HTTP429 con Retry-After10; non permette di attribuire retroattivamente quel codice ai fallimenti precedenti.

Solo i 19 input mancanti sono stati valutati ora, una volta; i quattro esiti precedenti sono copiati esattamente. Stesso codec UI JPEG0,9/max1280, detector, allineamento, modello e quantizzazione. La galleria numerica di 120 voci coincide esattamente con quella del 7 ottobre. Tutti i 23 campioni superano codec, estrazione e dominio; **23 corretti, zero rifiuti, zero ID errati**. DIR sia per ricerca sia con peso uguale per persona: 100%. Copertura: 23/23 asset pianificati e 15/15 persone selezionate, non tutti i 120 iscritti.

L'intervallo Clopper–Pearson 95% per 23/23 è **[85,18%;100%] soltanto come sensibilità sotto modello IID delle ricerche**, non attestato. Le foto ripetute della stessa persona sono dipendenti; il bootstrap per persona, 10.000 repliche prefissate, dà [100%;100%] degenere e non dimostra precisione sulla popolazione. Il campione è di convenienza; sessioni indipendenti, uso storico completo e sovrapposizione col training non sono tutti attestati. Non è una misura della webcam o della DIR generale dei 120.

Per **2/378**, CP95 bilaterale **[0,0641%;1,8981%]**, upper unilaterale95% **1,6561%**, sempre sotto ipotesi IID esplicita. Quindi il risultato storico **NON_CONFERMATO** resta invariato: non certifica FPIR≤1%, né dimostra FPIR>1%. I due falsi accessi del 7 ottobre erano **in chiaro**. Il successivo confronto cifrato di uno di essi è una prova di concordanza separata e non trasforma l'intera campagna in un test FHE. Intervalli secondo le [formule binomiali NIST](https://www.itl.nist.gov/div898/handbook/prc/section2/prc241.htm).

Conteggi e incertezza completi delle condizioni precedenti: [inventario biometrico](tmp/validation-inventory-20261011/biometric/REPORT.md). Nuovi risultati: [riepilogo combinato](tmp/finishing-validation-20261011/biometric/SUMMARY_COMBINED.json) e [review indipendente](tmp/finishing-validation-20261011/biometric/RESULT_REVIEW.json).

## Correttezza FHE: stesso oracolo, più chiavi

Le campagne storiche sono preservate: in particolare 108/108 risposte del 4 ottobre provengono da **nove ciphertext distinti riusati**, su tre famiglie, e non sono 108 prove IID. Le nuove prove dell'11 ottobre sono:

| Suite | Nuove famiglie | Nuovi GLWE / endpoint | Concordanza osservata |
|---|---:|---:|---|
| N2, soglia esatta, pareggio e rifiuto senza ripiego | 2 | 2 / 6 | 6/6; esiti 1/0/0 in entrambe |
| Quattro query VGG conservate, accettazioni e rifiuti | 2 | 8 / 8 | 8/8; esiti 69/0/35/0 |
| Demo reale: quattro genuini e due sconosciuti conservati | 2 | 12 / 12 | 12/12; esiti 12/12/17/64/5/0 |

Sono **20/20 confronti su query biometriche**, più sei endpoint di confine; nessun retry o ricerca di chiavi favorevoli. I confini N2 sono fixture pubbliche con soglie artificiali, senza cambiare T273 della biometria. Coprono inclusività, primo indice a parità e rifiuto del vincitore senza scegliere un secondo candidato con soglia più permissiva. Non si afferma che ogni confine sia stato riprodotto su una query N120 reale.

Il falso accesso VGG con ID35 e quello demo con ID5 sono riprodotti correttamente dalla FHE: restano errori biometrici dell'oracolo. Il sottoinsieme cifrato è scelto per copertura di correttezza, non per stimare FPIR o DIR. Le 19 foto recuperate dopo la selezione FHE sono valutate in chiaro e non dichiarate tutte provate anche in cifrato.

Per la nuova suite demo si usa il binario originale con CLI e servizio locale; ogni famiglia ha sei cifrature nuove. Verificati circuito, parametri, galleria, cifre canoniche base15 e ledger per endpoint: BR1111, KS1080, marginals1709, PFKS509, initial_samples120. Tutti i 28 processi creati hanno exit registrata e attesa; i due servizi propri sono terminati dopo la run. Controllati 280 pin prima/dopo. [Esiti demo](tmp/finishing-validation-20261011/fhe/run-01/RESULT.json), [review](tmp/finishing-validation-20261011/fhe/RESULT_REVIEW.json), [precedente subset VGG](docs/research-state/2026-10-11/BIOMETRIC_FHE_SUBSET.md).

## Rumore: modelli pertinenti e misure diagnostiche

Si applica il metodo **modelli delle operazioni più confronto con misure**, distinguendo identità algebriche, ipotesi statistiche e garanzie. Il [codice degli autori di Head Start](https://github.com/KULeuven-COSIC/Head_Start/blob/main/parameterTest.py) separa contributi KS/MS/BSK/FFT; [Don't be mean, §§6.1–6.3](https://d-nb.info/1387577298/34) confronta formule e simulazioni. Le code minuscole sono stime di modello, non frequenze misurate direttamente. I [parametri TFHE-rs](https://docs.zama.org/tfhe-rs/fhe-computation/compute/parameters) riguardano configurazioni e operazioni precise: non certificano automaticamente questa composizione custom.

Prima sono stati riusati 12.834 LWE salvati e analizzati 4.248 indirizzi Head già registrati. L'observer del 2 ottobre è distinto dal binario corrente. Le successive prove dirette hanno misurato 64 ingressi normalizzatori/192 cifre e 30 fixture selettore/180 payload, senza errori osservati. Non vengono ripetute.

La nuova diagnostica completa usa **quattro query demo prefissate × due nuove famiglie**, otto GLWE, su una copia verificata dei 134 sorgenti originali. Si aggiungono soltanto moduli `cfg(test)`; nessun corpo originale o runtime mantenuto è cambiato. Il percorso diagnostico conserva nodi intermedi e richiama le primitive originali: per ogni query sono verificati **stesse tre LWE finali parola per parola e stesso ledger** rispetto al percorso originale. È un eseguibile diagnostico compilato separatamente, non il medesimo binario5b. La coppia originale/replay sullo stesso ciphertext non raddoppia le prove indipendenti.

Unità U=2⁵² parole torus, mezza cella canonica64U. I punti interni sono fissati prima delle chiavi: tre foglie per query, nodo0 a ciascun livello e confronto terminale con sentinella.

| Misura nuova packedN120 | Conteggio | Esito osservato |
|---|---:|---|
| Score packed / cifre canoniche foglia | 960 / 2.880 | Tutte corrette; max errore cifra13,2462U, margine minimo50,7538U |
| Cifre dell'ID finale | 24 | Tutte corrette; max0,671635U |
| Foglie normalizzatore / mappe di coppia | 24 / 48 | Chiusure modulari e signed senza wrap tutte esatte |
| Nodi selettore / LWE payload selezionate | 64 / 272 | Tutte identiche parola per parola al percorso conservato; max errore6,16642U |
| Margini discreti refresh, famiglie1/2 | 60 / 62 | Rispetto alla metà LUT sbagliata |
| Margini discreti selection, famiglie1/2 | 116 / 116 | Rispetto alla finestra inclusiva±127 |

Il centro del target BR deriva dall'indirizzo effettivo e dalla LUT fissata; il target del payload deriva dall'albero semantico pubblico, non viene scelto dopo la decifratura. Si distinguono KS, MS, decomposizione PFKS, residuo inferito delle righe e BR dopo packing; BR mantiene insieme BSK/decomposizione/numerica Fourier. I margini refresh non sono un controllo del raggio sufficiente±63 dal centro.

Per MS mean-only ordinario, residui uniformi centrati indipendenti e segreto binario danno il riferimento `Var/U² = 1/12 + 859/48`, RMS **4,24018U**. Su64 punti per famiglia si misurano RMS **4,07226/4,07008U**, rapporti dei secondi momenti **0,92236/0,92138**. Si tratta di confronti descrittivi, senza PASS statistico della varianza.

Per il filtro low, i pesi sono quindici volte−a e una volta15a, a=2/1. Sotto coefficienti IID di uguale varianza il guadagno nominale è960/240. I rapporti secondo momento misurato/nominale residual-carry sono **1,6073/2,4559** nella prima famiglia e **1,1441/0,3604** nella seconda, su12 messaggi ciascuno. Gli scostamenti sono riportati, non dichiarati conformi. La covarianza empirica ricostruisce la varianza filtrata entro arrotondamento numerico: è un'identità sugli stessi dati, non una previsione indipendente.

Il packed condivide errore entro query; stadi adattivi e chiavi riusate introducono dipendenze. Numero di coefficienti, nodi e ciphertext non è numero di prove IID. Non si estrapola una coda globale, non si isola il contributo FFT e non si dichiara validata una legge gaussiana. [Review rumore e confronto nominale](tmp/finishing-validation-20261011/noise/PACKED_RESULT_REVIEW.json), [seconda review indipendente](tmp/finishing-validation-20261011/fhe/PACKED_RESULT_REVIEW.json).

## Chiusura, tempi e lavoro eventuale

Tutte le esecuzioni previste per questo dossier sono concluse. Nessuna evidenza ottenuta richiede di cambiare motore, parametri o soglia. Nuovo confronto FHE demo **26,393s**; recupero trasporto **204,344s**; nuova valutazione inclusa rigenerazione galleria **16,260s** come processo esterno; build offline **24,145s** e test packed **39,729s**, attività diagnostica complessiva **63,882s**. Sono durate di attività, non latenza demo, tempo CPU o costo. Il tempo civile dell'intera fase e gli hash finali sono in [TRACKING.json](tmp/finishing-validation-20261011/root/TRACKING.json).

I sorgenti originali e mantenuti, i record protetti e le tre chiusure precedenti sono ricontrollati nella [ricevuta finale](tmp/finishing-validation-20261011/root/FINAL_POSTCHECK.json). Campagne, fallimenti e stato storico sono preservati. Chiavi/fasi diagnostiche restano in memoria; vettori e fixture necessari sono locali privati. Nessun Git, Linear, upload di dati, calcolo remoto o controllo di esperimenti preesistenti.

Se si vorrà una **conferma generale del punto operativo** servirà uno studio separato con sviluppo/calibrazione/test attestati, copertura e legge campionaria adeguate, senza selezionare soglia sul test. Se si vorrà una **probabilità formale FHE**, serviranno contratti e maggioranti pertinenti alla composizione, incluse covarianze e numerica Fourier. Sono obiettivi ulteriori distinti, non risultati promessi da questa validazione empirica né un motivo per riavviare automaticamente la vecchia catena2⁻⁶⁴.
