"""Valuta gli esiti dell'applicazione usando esclusivamente triplette intere."""
import csv
import hashlib
import json
from collections import Counter
from pathlib import Path

import numpy as np

here = Path(__file__).resolve().parent
root = here.parents[3]
tmp = root / 'tmp/strict-vgg-ios-20261126'
archive = root / 'tmp/biometric-transfer-20261002/followup-3enrollment'
def read(path):
    return json.loads(path.read_text())
def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
raw_path = tmp/'results.jsonl'
rows = [json.loads(line) for line in raw_path.read_text().splitlines()]
records = {r['id']:r for r in rows}
job = read(tmp/'job.json')
assert len(records) == len(rows) == len(job['items']) == 623
for item in job['items']:
    r = records[item['id']]
    assert [f['sha256'] for f in r['frames']] == [sha(Path(p)) for p in item['paths']]
    if r['engine_status']=='ok':
        assert r['engine_frames']==3 and len(r['vector'])==512
        assert sum(x*x for x in r['vector'])<=1024 and all(-3<=x<=3 for x in r['vector'])
    else:
        assert 'vector' not in r
manifest = read(archive/'MANIFEST.json')
gallery_order = [p['identity'] for p in sorted((p for p in manifest['persons'] if p['role']=='enrolled'), key=lambda r:r['gallery_order'])]
assert len(gallery_order) == 120 and len(set(gallery_order))==120
freeze = read(here/'freeze.json')
assert sha(archive/'MANIFEST.json')==freeze['manifest_sha256']
failed = [identity for identity in gallery_order if records[identity+':enrollment']['engine_status']!='ok']
assert failed==['n005425'],failed
winner_retry = next(r['id'] for r in freeze['retries'] if records[r['id']]['engine_status']=='ok')
g = np.array([records[winner_retry if i in failed else i+':enrollment']['vector'] for i in gallery_order],dtype='int64')
relaxed_g = g.copy()
relaxed_g[gallery_order.index(failed[0])] = records[failed[0]+':enrollment']['vector_detected']
norms=(g*g).sum(axis=1)
relaxed_norms=(relaxed_g*relaxed_g).sum(axis=1)
def final_code(q, gallery=g, gallery_norms=norms):
    scores = gallery_norms-2*gallery@q
    index = int(np.argmin(scores))
    return (index+1 if int(scores[index])<=273 else 0, int(scores[index]))
python = {r['attempt']:r for r in read(archive/'SEARCHES.json')}
summary={}
details=[]
for role,archive_role in [('primary','primary_1photo'),('secondary','secondary_3photos_disjoint')]:
    totals={}
    for p in manifest['persons']:
        identity=p['identity']
        known=p['role']=='enrolled'
        group='enrolled' if known else 'unknown'
        count=totals.setdefault(group,Counter())
        count['planned']+=1
        r=records[identity+':'+role]
        pr=python[identity+':'+archive_role]
        pycode=pr.get('output_code') if pr['status']=='admissible' else None
        code=score=None
        expected=gallery_order.index(identity)+1 if known else 0
        if r['engine_status']=='ok':
            code,score=final_code(r['vector'])
            count['admissible']+=1
            count['correct_enrolled']+=int(known and code==expected)
            count['wrong_identity']+=int(known and code not in (0,expected))
            count['accepted_unknown']+=int(not known and code!=0)
            count['rejections']+=int(code==0)
            if pycode is not None:
                count['jointly_admissible_python']+=1
                count['identical_python_code']+=int(code==pycode)
        else:
            count['no_query']+=1
            assert r['engine_status']=='error: noFace'
        partial=r.get('vector',r.get('vector_detected'))
        relaxed_code=final_code(partial,relaxed_g,relaxed_norms)[0] if partial is not None else None
        if relaxed_code is not None and code is not None:
            count['jointly_admissible_relaxed']+=1
            count['identical_relaxed_code']+=int(relaxed_code==code)
        details.append(dict(relaxed_native_code=relaxed_code,identity=identity,role=role,group=group,expected=expected,native_status=r['engine_status'],native_code=code,native_min=score,archived_python_status=pr['status'],archived_python_code=pycode))
    summary[role]=totals
with (here/'decisions.csv').open('w') as f:
    w=csv.DictWriter(f,fieldnames=list(details[0]))
    w.writeheader()
    w.writerows(details)
result=dict(simulator=read(tmp/'results.env.json'),original_enrollment_failures=failed,chosen_retry=winner_retry,candidate_retry_statuses={r['id']:records[r['id']]['engine_status'] for r in freeze['retries']},counts=summary,hashes={str(p.relative_to(root)):sha(p) for p in [tmp/'job.json',raw_path,archive/'SEARCHES.json',archive/'MANIFEST.json',here/'freeze.json',here/'decisions.csv',root/'varco/ios/ParityHarness/Sources/AppChain/Harness.swift',root/'varco/ios/Varco/Services/LocalEmbeddingEngine.swift']})
(here/'summary.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps(result['counts'],indent=2))
