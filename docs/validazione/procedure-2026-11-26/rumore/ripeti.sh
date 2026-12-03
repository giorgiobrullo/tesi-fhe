#!/bin/sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../../.." && pwd)
work=$(mktemp -d)
git -C "$repo/varco" archive 8b1e6f4 core wire service client Cargo.toml Cargo.lock | tar -x -C "$work"
cd "$work"
patch -s -p1 < "$here/strumentazione.patch"
VARCO_NOISE_FAMILIES=2 VARCO_NOISE_DATA="$repo/tesi/revisioni/2026-11-09/rumore/data.txt" cargo test --locked --offline --release -p varco_core noise_of_every_traced_value -- --ignored --nocapture --test-threads=1
