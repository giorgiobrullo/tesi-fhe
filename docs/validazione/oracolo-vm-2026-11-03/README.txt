Oracolo di regressione eseguito il 3 novembre 2026 sul server Oracle con il binario installato
(/opt/varco-v10/build/release/varco-server, SHA-256 1d573071d7772266815dff3ec46ee7ba7023d27566051d677441e7295a55fcfe,
costruito dal commit 47bd8aa del repository varco). Copiati dal server il 26 novembre 2026: oracle.log e results.json.
compare.py results.json: 53/53 cases match (codici e conteggi uguali a tools/oracle/reference.json).
Fra 47bd8aa e il codice attuale il codice di valutazione differisce solo per righe sotto cfg(test) (traccia del rumore).
