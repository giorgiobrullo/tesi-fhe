"""Audit balanced orders, correctness and paired within-block timings."""
import csv
import json
import statistics as st
from collections import Counter
from pathlib import Path

base = Path(__file__).resolve().parent
rows = [{k: int(v) for k,v in r.items()} for r in csv.DictReader((base/"tempi.csv").open())]
assert len(rows) == 42
assert all(r["decoded"] == r["expected"] and (r["br"],r["ks"],r["pfks"]) == (1184,1152,542) for r in rows)
assert all(r["expected"] == (1 if r["query"] == 0 else 0) for r in rows)
samples = [r for r in rows if r["block"] != 0]
orders = {}
blocks = []
for family in (0,1):
    for i in range(1,7):
        group = [r for r in samples if (r["family"],r["block"])==(family,i)]
        assert [r["position"] for r in group] == [0,1,2]
        assert len({r["query"] for r in group}) == 1
        key = family,i
        orders[key] = tuple(r["dimension"] for r in group)
        blocks.append({r["dimension"]: r["elapsed_ns"]/1e9 for r in group})
assert len(set(orders.values()))==6
for family in (0,1):
    assert len({orders[(family,i)] for i in range(1,7)})==6
for q in (0,1):
    q_orders = [orders[r["family"],r["block"]] for r in samples if r["position"]==0 and r["query"]==q]
    assert len(set(q_orders))==6
summary = {}
for dim in (512,128,64):
    secs = [b[dim] for b in blocks]
    faster = [100*(1-b[dim]/b[512]) for b in blocks]
    differences=[b[512]-b[dim] for b in blocks]
    summary[dim] = dict(n=len(secs),median_seconds=st.median(secs),min_seconds=min(secs),max_seconds=max(secs),
                        paired_seconds_saved_median=st.median(differences),paired_percent_saved_median=st.median(faster),
                        faster_blocks=sum(v>0 for v in differences),
                        paired_median_by_family=[st.median(faster[:6]),st.median(faster[6:])])
print(json.dumps(summary,indent=2))
