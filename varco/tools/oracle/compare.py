#!/usr/bin/env python3
"""Check a recorded run: decrypted codes, operation counts against reference.json, and timing.

usage: compare.py RESULTS.json [--reference reference.json] [--same-keys OTHER_RESULTS.json]

--same-keys also requires byte-identical response bodies, which only holds for two runs with the
same keys and probes (evaluation is deterministic).
"""
import argparse, json, pathlib, statistics, sys

HERE = pathlib.Path(__file__).resolve().parent
COUNTS = ["x-pbs", "x-ks", "x-pfks", "x-marginals", "x-initial-samples"]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("results", type=pathlib.Path)
    parser.add_argument("--reference", type=pathlib.Path, default=HERE / "reference.json")
    parser.add_argument("--same-keys", type=pathlib.Path)
    options = parser.parse_args()
    run = {r["case"]: r for r in json.loads(options.results.read_text())}
    reference = {r["case"]: r for r in json.loads(options.reference.read_text())["cases"]}
    other = {r["case"]: r for r in json.loads(options.same_keys.read_text())} if options.same_keys else None
    failures = 0
    for case, ref in reference.items():
        got = run.get(case)
        problems = []
        if got is None:
            problems.append("missing")
        else:
            if got["code"] != got["expected"] or got["expected"] != ref["expected"]:
                problems.append(f"code {got['code']} expected {ref['expected']}")
            for header in COUNTS:
                if got["headers"].get(header) != ref["counts"][header]:
                    problems.append(f"{header} {got['headers'].get(header)} != {ref['counts'][header]}")
            if other is not None and other[case]["body_sha256"] != got["body_sha256"]:
                problems.append("body differs")
        if problems:
            failures += 1
            print("FAIL", case, problems)
    print(f"{len(reference) - failures}/{len(reference)} cases match")
    for prefix in ["u127", "u128", "m127"]:
        ref = statistics.median(r["seconds"] for c, r in reference.items() if c.startswith(prefix + "-"))
        new = statistics.median(r["seconds"] for c, r in run.items() if c.startswith(prefix + "-"))
        print(f"{prefix}: reference {ref:.3f}s  run {new:.3f}s")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
