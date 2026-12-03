"""Seven calibration splits and an independent probe pool, fixed before projection."""
import ast
import os
import json
import math
from pathlib import Path
import numpy as np
from sklearn.decomposition import PCA

root=Path(__file__).resolve().parents[4]
source=root/"demo/calibra.py"
names={"soglia_inclusiva","ceil_sqrt","dominio_score_cauchy"}
selected=[n for n in ast.parse(source.read_text()).body if isinstance(n,ast.FunctionDef) and n.name in names]
ns=dict(np=np,math=math,TARGET_FPIR=.01,PROBE_NORM2_MAX=1024,SCORE_DOMAIN_WIDTH_MAX=4096)
exec(compile(ast.Module(body=selected,type_ignores=[]),str(source),"exec"),ns)
data=np.load(root/"benchmark/results/_emb_reale_extra.npz")
labels=data["y"]; embeddings=data["rn100"].astype(np.float32)
embeddings/=np.linalg.norm(embeddings,axis=1,keepdims=True)+1e-9
people,counts=np.unique(labels,return_counts=True)
assert np.all(counts==6)
photos=np.argsort(labels,kind="stable").reshape(-1,6)
assert np.array_equal(labels[photos[:,0]],people)
orders=[np.random.RandomState(seed).permutation(len(people))[:1128] for seed in range(7)]
unused=np.setdiff1d(np.arange(len(people)),np.unique(np.concatenate(orders)))
assert len(unused)==3235
rng=np.random.RandomState(0)
pool=rng.permutation(unused)
train,holdout=pool[:1500],pool[1500:]
train_images=photos[train].flatten()
fitted=PCA(n_components=128,svd_solver="full").fit(embeddings[train_images])
normalize=lambda x:x/(np.linalg.norm(x,axis=-1,keepdims=True)+1e-9)
arms=[]
reference=None
published=None
for method,dim in [("published",512),("unprojected",512),("projected",128),("projected",64)]:
    if method=="projected":
        reps=normalize(fitted.transform(embeddings)[:,:dim])
    else:
        reps=embeddings
    scale=float(np.percentile(np.abs(reps if method=="published" else reps[train_images]),99.5)/3)
    def quant(start,end):
        means=normalize(reps[photos[:,start:end]].mean(axis=1))
        return np.clip(np.round(means/scale),-3,3).astype(np.int64)
    gall,genuine,unknown=quant(0,2),quant(2,5),quant(0,3)
    query_norm_max=int(max((genuine**2).sum(1).max(),(unknown**2).sum(1).max()))
    assert query_norm_max<=1024
    runs=[]
    for order in orders:
        ids,dev,test=order[:128],order[128:628],order[628:1128]
        gallery=gall[ids]
        norm=(gallery**2).sum(1)
        distances=lambda probes:norm-2*probes@gallery.T
        cal=distances(unknown[dev]).min(1)
        threshold=ns["soglia_inclusiva"](cal)
        actual=distances(genuine[ids])
        impostors=distances(unknown[test]).min(1)
        bounds=ns["dominio_score_cauchy"](gallery)
        runs.append(dict(t=threshold,domain=bounds,genuine_min=actual.min(1),
                         is_winner=actual.argmin(1)==np.arange(128),impostor_min=impostors))
    median=int(np.median([r["t"] for r in runs]))
    if method=="published":
        assert [r["t"] for r in runs]==[258,245,288,244,273,296,273]
    gallery=gall[orders[0][:128]]
    if destination:=os.environ.get("VARCO_PCA_FIXTURE_DIR"):
        # Same two anonymous probe positions in each arm, selected without inspecting scores.
        probes=[genuine[orders[0][0]],unknown[orders[0][628]]]
        padded=lambda v:v.tolist()+[0]*(512-len(v))
        rows=[str(len(gallery))]
        for template in gallery:
            rows.append(" ".join(map(str,[median,int(template@template),*padded(template)])))
        rows.append(str(len(probes)))
        for probe in probes:
            score=(gallery**2).sum(1)-2*(gallery@probe)
            winner=int(score.argmin())
            code=winner+1 if score[winner]<=median else 0
            rows.append(" ".join(map(str,[code,*padded(probe)])))
        target=Path(destination)/f"{method}-{dim}.txt"
        fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w") as fixture:
            fixture.write("\n".join(rows)+"\n")
    held=((gallery**2).sum(1)-2*unknown[holdout]@gallery.T).min(1)
    def totals(fixed):
        return dict(correct=sum(int((r["is_winner"] & (r["genuine_min"]<=(median if fixed else r["t"]))).sum()) for r in runs),
                    false_accepts=sum(int((r["impostor_min"]<=(median if fixed else r["t"])).sum()) for r in runs))
    known=np.stack([r["is_winner"] & (r["genuine_min"]<=median) for r in runs])
    unknown_hits=np.stack([r["impostor_min"]<=median for r in runs])
    held_hits=held<=median
    observed=(known,unknown_hits,held_hits)
    def transitions(left,right):
        groups={}
        for name,base,variant in zip(("correct_known","accepted_unknown","accepted_holdout"),left,right):
            groups[name]={"both":int((base & variant).sum()),"base_only":int((base & ~variant).sum()),
                          "variant_only":int((~base & variant).sum()),"neither":int((~base & ~variant).sum())}
        return groups
    if method=="published":
        published=observed
    if method=="unprojected":
        reference=observed
    by_gallery=[dict(correct_known=int(k.sum()),accepted_unknown=int(u.sum())) for k,u in zip(known,unknown_hits)]
    arms.append(dict(method=method,dimension=dim,scale=scale,by_gallery=by_gallery,
                     transitions_vs_published=transitions(published,observed),
                     transitions_vs_fair_unprojected=transitions(reference,observed) if reference else None,
                     thresholds=[r["t"] for r in runs],
                     thresholds_median=median,per_split_threshold=totals(False),median_threshold=totals(True),
                     genuine_count=896,test_unknown_count=3500,holdout_count=len(held),holdout_false_accepts=int((held<=median).sum()),
                     domains=[r["domain"] for r in runs],max_quantized_query_norm=query_norm_max,
                     aligned=[median-1023<=r["domain"]["lower"] and r["domain"]["upper"]-(median-1023)+1<=4096 for r in runs]))
print(json.dumps(arms,indent=2))
