#!/bin/sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../.." && pwd)
private_folder=${1:?directory delle fixture private}
private_folder=$(cd "$private_folder" && pwd)
output=${2:?directory nuova per i risultati}
mkdir "$output"
output=$(cd "$output" && pwd)
dep="$root/varco/target/release/deps"
cd "$root/varco"
cargo build --offline --locked --release -p varco_core -p varco_wire
# These artifact names pin the local release profile used in the audit.
rustc --edition=2021 -C opt-level=3 -L "dependency=$dep" \
    --extern "varco_core=$dep/libvarco_core-39a6a37b29eaefee.rlib" \
    --extern "varco_wire=$dep/libvarco_wire-09314804c186174d.rlib" \
    --extern "tfhe=$dep/libtfhe-f4172ae713283527.rlib" \
    --extern "rayon=$dep/librayon-499fd8ab42effed6.rlib" \
    "$here/tempo.rs" -o "$output/tempo"
"$output/tempo" "$private_folder" > "$output/tempi.csv"
