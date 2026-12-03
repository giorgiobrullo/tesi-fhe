"""Confronto appaiato dei limiti B=3 e B=1 a scala fissa con il protocollo intero."""
import ast
import hashlib
import json
import math
import os
from pathlib import Path

import numpy as np

here = Path(__file__).resolve().parent
root = here.parents[3]
private = root / "tmp/ternaria-20261126"
private.mkdir(mode=0o700, exist_ok=True)
def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
source = root / "demo/calibra.py"
functions = {"soglia_inclusiva", "ceil_sqrt", "dominio_score_cauchy"}
definitions = [n for n in ast.parse(source.read_text()).body if isinstance(n, ast.FunctionDef) and n.name in functions]
local = dict(np=np, math=math, TARGET_FPIR=.01, PROBE_NORM2_MAX=1024, SCORE_DOMAIN_WIDTH_MAX=4096)
exec(compile(ast.Module(body=definitions,type_ignores=[]),str(source),"exec"),local)
def normalize(x):
    return x / (np.linalg.norm(x, axis=-1, keepdims=True)+1e-9)
archive = root / 'benchmark/results/_emb_reale_extra.npz'
data = np.load(archive)
labels = data['y']
representations = normalize(data['rn100'].astype(np.float32))
people, counts = np.unique(labels, return_counts=True)
assert np.all(counts==6)
photos = np.argsort(labels, kind='stable').reshape(-1,6)
assert np.array_equal(labels[photos[:,0]],people)
orders=[np.random.RandomState(s).permutation(len(people))[:1128] for s in range(7)]
unused = np.setdiff1d(np.arange(len(people)), np.unique(np.concatenate(orders)))
assert len(unused)==3235
pool=np.random.RandomState(0).permutation(unused)
fit, held=pool[:1500], pool[1500:]
scale=float(np.percentile(np.abs(representations[photos[fit].flatten()]),99.5)/3)
baseline=next(r for r in json.loads((here.parent/'pca/interi.json').read_text()) if r['method']=='unprojected')
assert scale==baseline['scale']
fused=[normalize(representations[photos[:,a:b]].mean(1)) for a,b in [(0,2),(2,5),(0,3)]]
observed={}
result={}
for bound in (3,1):
    ref,genuine,unknown=[np.clip(np.round(x/scale),-bound,bound).astype(np.int64) for x in fused]
    groups=[]
    for order in orders:
        ids,dev,test=order[:128],order[128:628],order[628:]
        templates=ref[ids]
        norm=(templates**2).sum(1)
        score=lambda q: norm-2*q@templates.T
        cal=score(unknown[dev]).min(1)
        actual=score(genuine[ids])
        groups.append(dict(threshold=local['soglia_inclusiva'](cal),cal=cal,proper=actual.argmin(1)==np.arange(128),known=actual.min(1),unknown=score(unknown[test]).min(1),domain=local['dominio_score_cauchy'](templates)))
    thresholds=[g['threshold'] for g in groups]
    t=int(np.median(thresholds))
    first_gallery=ref[orders[0][:128]]
    norm=(first_gallery**2).sum(1)
    hold=(norm-2*unknown[held]@first_gallery.T).min(1)
    success=np.array([g['proper'] & (g['known']<=t) for g in groups])
    false=np.array([g['unknown']<=t for g in groups])
    observed[bound]=(success,false,hold<=t)
    domains=[]
    for group in groups:
        d=group['domain']
        assert d['lower']<=t<d['upper']
        aligned= t-1023<=d['lower'] and 1<=d['upper']-(t-1023)+1<=4096
        lower=t-1023 if aligned else d['lower']
        width=d['upper']-lower+1
        domains.append(dict(cauchy=d,execution_lower=lower,execution_upper=d['upper'],execution_width=width,minimum_bits=(width-1).bit_length(),aligned=aligned))
    probes=[genuine[orders[0][0]],unknown[orders[0][628]]]
    rows=[str(len(first_gallery))]
    oracle=[]
    for g in first_gallery: rows.append(' '.join(map(str,[t,int(g@g),*g.tolist()])))
    rows.append(str(len(probes)))
    for q in probes:
        scores=norm-2*first_gallery@q
        idx=int(scores.argmin())
        code=idx+1 if int(scores[idx])<=t else 0
        oracle.append(dict(expected_code=code,minimum=int(scores[idx]),count=len(scores)))
        rows.append(' '.join(map(str,[code,*q.tolist()])))
    path=private/f'B{bound}.txt'
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600),'w') as f: f.write('\n'.join(rows)+'\n')
    result[str(bound)]=dict(scale=scale,thresholds=thresholds,threshold=t,correct_by_gallery=success.sum(1).tolist(),fp_by_gallery=false.sum(1).tolist(),correct=int(success.sum()),fp=int(false.sum()),held_fp=int((hold<=t).sum()),domains=domains,default_max_qnorm=1024,observed_max_qnorm=int(max((a*a).sum(1).max() for a in [genuine,unknown])),fixture=sha(path),oracle=oracle)
assert result['3']['correct']==890 and result['3']['fp']==37 and result['3']['held_fp']==11
assert result['3']['thresholds']==baseline['thresholds'] and result['3']['fixture']==next(v for k,v in json.loads((here.parent/'pca/prove-cifrate.json').read_text()).items() if k.endswith('/unprojected-512.txt'))
result['paired']={}
for name,a,b in zip(('known_correct','unknown_accept','held_accept'),observed[3],observed[1]):
    result['paired'][name]=dict(both=int((a&b).sum()),seven_only=int((a&~b).sum()),three_only=int((~a&b).sum()),neither=int((~a&~b).sum()))
result['source_sha256']={str(p.relative_to(root)):sha(p) for p in [archive,source,here.parent/'pca/interi.py',root/'varco/core/src/plan.rs',root/'varco/core/src/digits.rs',root/'varco/core/src/counts.rs']}
(here/'interi.json').write_text(json.dumps(result,indent=2)+'\n')
