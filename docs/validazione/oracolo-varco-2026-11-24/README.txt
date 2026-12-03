Oracolo di regressione di Varco, 24 novembre 2026.
Binario: cargo build --offline --release nel repository varco al commit adf7b74 (Mac M4 Max, 16 thread), chiavi nuove.
Comando: python3 tools/oracle/record.py target/release/varco-server <chiavi> <esecuzione>; python3 tools/oracle/compare.py results.json
Esito: 53/53 cases match (codici decifrati e conteggi x-pbs, x-ks, x-pfks, x-marginals, x-initial-samples uguali a tools/oracle/reference.json).
Mediane: u127 1,815 s, u128 1,984 s, m127 2,058 s.
Rispetto al sorgente del 3 novembre (8e0a3ea) il codice di valutazione differisce solo per righe sotto cfg(test) (commit 04d8ec9). Il binario sul server non e stato interrogato: SSH non raggiungibile.
