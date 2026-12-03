"""Abbina i risultati per sonda; conserva esclusivamente ID ordinali ed esiti."""
import csv
import hashlib
import json
from collections import Counter
from pathlib import Path

here = Path(__file__).resolve().parent
root = here.parents[3]
tmp = root / 'tmp/native-originals-ios-exif-20261201'
def load(path):
    return json.loads(path.read_text())
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
def records(path):
    data = [json.loads(line) for line in path.read_text().splitlines()]
    result = {row['id']: row for row in data}
    assert len(data) == len(result)
    return result

inputs = load(here / 'inputs.json')
raw = records(tmp / 'results.jsonl')
gallery_path = root / 'varco/server/presets/public-120.json'
gallery = load(gallery_path)
vectors = [entry['vector'] for entry in gallery['entries']]
norms = [sum(x*x for x in v) for v in vectors]
assert gallery['threshold'] == 273 and len(vectors) == 120
def decide(v):
    assert len(v) == 512 and all(-3 <= x <= 3 for x in v)
    assert sum(x*x for x in v) <= 1024
    scores = [norm - 2*sum(x*y for x,y in zip(v,g)) for norm,g in zip(norms,vectors)]
    w = min(range(len(scores)),key=scores.__getitem__)
    return w+1 if scores[w]<=273 else 0

nasa_path = root / 'tesi/revisioni/2026-11-26-immagini/iscritti/esiti.csv'
nasa = {r['candidate_id']: r for r in csv.DictReader(nasa_path.open())}
unknown_path = root / 'tmp/concordanza-20261126/private/unknown-original-decisions.json'
unknown = {str(r['index']): r for r in load(unknown_path)}
old = root / 'tesi/revisioni/2026-11-05/parita-catena-app/private'
old_unk = records(old / 'swift-unknowns.jsonl')
old_nasa = records(old / 'swift-nasa.jsonl')
assert len(inputs) == len(raw) == 401 and len(unknown) == 378 and len(nasa) == 23
counts = {}
out = []
for probe in inputs:
    k=probe['id']
    r=raw[k]
    assert probe['sha256'] == r['frames'][0]['sha256']
    if k in nasa:
        group='NASA'
        pycode=int(nasa[k]['python_id'])
        older=old_nasa[k+':encoded']
    else:
        group='unknown'
        pycode=unknown[k]['code']
        older=old_unk[k]
    c=counts.setdefault(group,Counter())
    c['planned']+=1
    webcode=decide(older['vector'])
    code=decide(r['vector']) if r.get('vector') is not None else None
    if code is None:
        c[r['engine_status']]+=1
    else:
        c['ios_admissible']+=1
        c['ios_accepts']+=int(code!=0)
        if group=='NASA': c['ios_correct']+=int(code==int(nasa[k]['expected_id']))
        if pycode is not None:
            c['jointly_admissible']+=1
            c['same_python_code']+=int(code==pycode)
        c['same_ios_web_code']+=int(code==webcode)
    out.append(dict(id=k,group=group,ios_status=r['engine_status'],ios_original=code,ios_web=webcode,python_original=pycode))
with (here/'decisions.csv').open('w') as f:
    w=csv.DictWriter(f,fieldnames=list(out[0]));w.writeheader();w.writerows(out)
files=[tmp/'results.jsonl',tmp/'job.json',gallery_path,nasa_path,unknown_path,old/'swift-unknowns.jsonl',old/'swift-nasa.jsonl',root/'varco/ios/ParityHarness/Sources/AppChain/Harness.swift']
files += list((root/'varco/ios/Varco/Models/assets').glob('*.onnx'))
files += [root/'varco/ios/Varco/Services'/name for name in ['LocalEmbeddingEngine.swift','ImagePreprocessing.swift','CoreBridge.swift']]
summary=dict(environment=load(tmp/'results.env.json'),counts=counts,sha256={str(f.relative_to(root)):digest(f) for f in files})
(here/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
print(json.dumps(counts,indent=2))
