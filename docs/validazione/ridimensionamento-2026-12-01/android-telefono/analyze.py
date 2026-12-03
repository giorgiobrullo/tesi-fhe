"""Abbina i risultati Android per sonda con Python e con iOS; conserva solo ID ordinali ed esiti."""
import csv, hashlib, json
from collections import Counter
from pathlib import Path

here = Path(__file__).resolve().parent
root = here.parents[3]
tmp = root / 'tmp/native-originals-android-telefono-20261201'
ios_tmp = root / 'tmp/native-originals-ios-20261201'
def load(p): return json.loads(p.read_text())
def digest(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def records(p):
    data = [json.loads(l) for l in p.read_text().splitlines() if l.strip()]
    out = {r['id']: r for r in data}; assert len(out) == len(data); return out

inputs = load(here.parent / 'ios/inputs.json')
raw = records(tmp / 'results.jsonl')
ios = records(ios_tmp / 'results.jsonl')
gallery_path = root / 'varco/server/presets/public-120.json'
gallery = load(gallery_path)
vectors = [e['vector'] for e in gallery['entries']]
norms = [sum(x*x for x in v) for v in vectors]
assert gallery['threshold'] == 273 and len(vectors) == 120
def decide(v):
    assert len(v) == 512 and all(-3 <= x <= 3 for x in v) and sum(x*x for x in v) <= 1024
    scores = [n - 2*sum(x*y for x, y in zip(v, g)) for n, g in zip(norms, vectors)]
    w = min(range(len(scores)), key=scores.__getitem__)
    return w+1 if scores[w] <= 273 else 0
nasa_path = root / 'tesi/revisioni/2026-11-26-immagini/iscritti/esiti.csv'
nasa = {r['candidate_id']: r for r in csv.DictReader(nasa_path.open())}
unknown_path = root / 'tmp/concordanza-20261126/private/unknown-original-decisions.json'
unknown = {str(r['index']): r for r in load(unknown_path)}
assert len(inputs) == len(raw) == len(ios) == 401
counts, out, diffs = {}, [], Counter()
for probe in inputs:
    k = probe['id']; r = raw[k]
    assert probe['sha256'] == r['sha256']
    group = 'NASA' if k in nasa else 'unknown'
    py = int(nasa[k]['python_id']) if group == 'NASA' else unknown[k]['code']
    ios_code = decide(ios[k]['vector'])
    c = counts.setdefault(group, Counter()); c['planned'] += 1
    code = decide(r['vector']) if r['engine_status'] == 'ok' else None
    if code is None:
        c[r['engine_status']] += 1
    else:
        c['android_admissible'] += 1
        c['android_accepts'] += int(code != 0)
        if group == 'NASA': c['android_correct'] += int(code == int(nasa[k]['expected_id']))
        c['same_python_code'] += int(code == py)
        c['same_ios_code'] += int(code == ios_code)
        d = max(abs(a-b) for a, b in zip(r['vector'], ios[k]['vector']))
        diffs[d] += 1
        c['identical_vector_to_ios'] += int(d == 0)
    c['resized'] += int(max(r.get('width', 0), r.get('height', 0)) == 4096)
    out.append(dict(id=k, group=group, android_status=r['engine_status'], android=code, ios=ios_code, python=py))
with (here/'decisions.csv').open('w') as f:
    w = csv.DictWriter(f, fieldnames=list(out[0])); w.writeheader(); w.writerows(out)
files = [tmp/'results.jsonl', ios_tmp/'results.jsonl', gallery_path, nasa_path, unknown_path,
         root/'varco/android/app/src/main/java/it/tesifhe/varco/model/StillImage.kt',
         root/'varco/android/app/src/main/java/it/tesifhe/varco/model/OnDeviceFacePipeline.kt',
         root/'varco/android/app/src/androidTest/java/it/tesifhe/varco/model/StillImageParityTest.kt']
summary = dict(environment=load(tmp/'environment.json'), counts=counts,
               max_coordinate_difference_vs_ios={str(k): v for k, v in sorted(diffs.items())},
               sha256={str(f.relative_to(root)): digest(f) for f in files})
(here/'summary.json').write_text(json.dumps(summary, indent=2)+'\n')
print(json.dumps(summary['counts'], indent=2)); print(summary['max_coordinate_difference_vs_ios'])
