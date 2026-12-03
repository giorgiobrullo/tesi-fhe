# Contratto e configurazione del client

- `CONTRACT.json` descrive il circuito: parametri TFHE-rs, profilo della query,
  formato dell'uscita, limiti della galleria, magic e limiti HTTP. L'identità
  del circuito è lo SHA-256 dei byte di questo file; chiavi, probe e risposte la
  riportano, quindi un artefatto creato per un altro contratto viene rifiutato
  prima di qualsiasi operazione crittografica.
- `config.json` è la configurazione locale del client: quantizzazione degli
  embedding (`scala`, `bit`, `q_max`) e calibrazione delle soglie. Il client la
  restituisce con `protocol_info_json()`, aggiungendo il contratto compilato
  sotto `contratto`.

Dopo una modifica a `CONTRACT.json`:

```sh
python3 tools/contract.py --write   # forma canonica e nuova identità
python3 tools/contract.py --check   # verifica forma e parametri del core
cargo test --offline -p varco-wire  # verifica le costanti compilate
```

Le chiavi esistenti vanno rigenerate, perché l'identità del circuito cambia.
