#!/bin/sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../../.." && pwd)
work=$(mktemp -d)
# La patch si applica al codice di Varco al commit 8b1e6f4 della sua cronologia di
# sviluppo, che non fa parte di questo archivio: indicare con VARCO_REPO una copia
# di quel repository. La cartella varco/ qui contiene la versione finale.
git -C "${VARCO_REPO:?indicare in VARCO_REPO il repository di Varco}" archive 8b1e6f4 core wire service client Cargo.toml Cargo.lock | tar -x -C "$work"
cd "$work"
patch -s -p1 < "$here/strumentazione.patch"
VARCO_NOISE_FAMILIES=2 VARCO_NOISE_DATA="$repo/docs/validazione/rumore-2026-11-09/data.txt" cargo test --locked --offline --release -p varco_core noise_of_every_traced_value -- --ignored --nocapture --test-threads=1
