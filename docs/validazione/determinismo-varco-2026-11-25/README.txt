Determinismo della valutazione, 25 novembre 2026.
Binario varco-server compilato dal repository varco (codice di valutazione uguale al commit adf7b74), Mac M4 Max.
Due esecuzioni dei 53 casi dell oracolo con le stesse chiavi e gli stessi cifrati delle query (record.py, seconda con --reuse-probes).
compare.py --same-keys: 53/53 cases match, cioe codici, conteggi e SHA-256 del corpo di ogni risposta uguali nelle due esecuzioni.
Chiavi, cifrati e risposte grezze rimossi dopo il confronto; restano results.json e i log.
