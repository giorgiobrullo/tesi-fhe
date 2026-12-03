#!/bin/sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../.." && pwd)
binary="$root/tmp/indirizzi-varco-20261126/varco-address-test"
expected=fc116bb6b5be76a64bbdcc129aea5a99c810ac4018b453b81aca49f0e9d322c6
actual=$(shasum -a 256 "$binary" | cut -d ' ' -f 1)
test "$actual" = "$expected"
for b in 3 1; do
    VARCO_NOISE_FAMILIES=1 VARCO_NOISE_DATA="$root/tmp/ternaria-20261126/B$b.txt" "$binary" --ignored --exact noise_diagnostics::noise_of_every_traced_value_stays_within_its_margin --nocapture > "$here/fhe-B$b.log" 2>&1
    grep -q '1 passed' "$here/fhe-B$b.log"
done
python3 "$here/verifica-log.py"
