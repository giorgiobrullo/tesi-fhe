#!/usr/bin/env python3
"""Write or check binding/CONTRACT.json and print its circuit id.

The circuit id is the SHA-256 of the canonical CONTRACT.json bytes. Keys, probes and responses
carry it, so changing any field of the contract invalidates every older artifact. --check also
verifies that the parameter fields agree with core/src/params.rs; the Rust tests in varco-wire
check the remaining protocol constants against the same file.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "binding" / "CONTRACT.json"
PARAMS = ROOT / "core" / "src" / "params.rs"


def canonical(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()


def circuit_id(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rust_string(source: str, name: str) -> str:
    match = re.search(rf'pub const {name}: &str =\s*"([^"]*)";', source)
    if not match:
        raise ValueError(f"{name} not found in {PARAMS.relative_to(ROOT)}")
    return match.group(1)


def problems(data: bytes, params_source: str) -> list[str]:
    found = []
    contract = json.loads(data)
    if canonical(contract) != data:
        found.append("CONTRACT.json is not in canonical form; run tools/contract.py --write")
    parameters = contract["parameters"]
    canonical_parameters = rust_string(params_source, "PARAMETER_CANONICAL")
    expected = {
        "id": rust_string(params_source, "PARAMS_ID"),
        "fingerprint_sha256": rust_string(params_source, "PARAMETER_FINGERPRINT_SHA256"),
    }
    for field, value in expected.items():
        if parameters.get(field) != value:
            found.append(f"parameters.{field} differs from core/src/params.rs")
    if hashlib.sha256(canonical_parameters.encode()).hexdigest() != expected["fingerprint_sha256"]:
        found.append("PARAMETER_FINGERPRINT_SHA256 is not the digest of PARAMETER_CANONICAL")
    core_id = rust_string(params_source, "ID_CONTRACT")
    if contract["circuit"].get("core_id") != core_id:
        found.append("circuit.core_id differs from ID_CONTRACT in core/src/params.rs")
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--check", action="store_true", help="fail if the contract is stale")
    action.add_argument("--write", action="store_true", help="rewrite the contract canonically")
    options = parser.parse_args()
    data = CONTRACT.read_bytes()
    if options.write:
        data = canonical(json.loads(data))
        CONTRACT.write_bytes(data)
    found = problems(data, PARAMS.read_text())
    if found:
        print("\n".join(found), file=sys.stderr)
        return 1
    print(f"circuit id {circuit_id(data)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
