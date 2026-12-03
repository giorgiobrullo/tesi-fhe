"""Paired PCA comparisons with a fit restricted to enrollment images."""
import csv
import json
import sys
from pathlib import Path

import numpy as np
from sklearn.decomposition import PCA

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0,str(ROOT))
from core.dataset import split_openset


def nearest(probes, gallery, classes):
    score, predicted = [], []
    norms = np.einsum("ij,ij->i",gallery,gallery)
    for start in range(0,len(probes),256):
        block=probes[start:start+256]
        distances=np.einsum("ij,ij->i",block,block)[:,None] - 2*(block@gallery.T) + norms
        idx=distances.argmin(1)
        score.extend(distances[np.arange(len(idx)),idx])
        predicted.extend(classes[idx])
    return np.array(score),np.array(predicted)


out=ROOT/"benchmark/results"
archive=np.load(out/"_emb_reale.npz")
extra=np.load(out/"_emb_reale_extra.npz")
assert np.array_equal(archive["y"],extra["y"])
labels=archive["y"]
people=np.unique(labels)
cohort=np.flatnonzero(np.isin(labels,people[:2000]))
calibration=np.flatnonzero(np.isin(labels,people[2000:3000]))
split=split_openset(cohort,labels[cohort],seed=0)
g,g_id=split["galleria"]; q,q_id=split["probe_noti"]; u,u_id=split["probe_ignoti"]
assert (len(g),len(q),len(u),len(calibration))==(3000,3000,6000,6000)
assert not set(g)&set(q) and not set(g_id)&set(u_id) and not set(labels[calibration])&set(labels[cohort])
previous={int(r["dim"]):float(r["ResNet50"]) for r in csv.DictReader((out/"scaling_dimensione.csv").open())}
rows=[]
for name,vectors in [("ResNet50",archive["rn"]),("ResNet100",extra["rn100"])]:
    for fit in ["original","historical","gallery"]:
        if fit=="historical" and name!="ResNet50":
            continue
        for dim in ([512] if fit=="original" else [512,128,64]):
            pca=None if fit=="original" else PCA(n_components=dim,random_state=0).fit(vectors[cohort if fit=="historical" else g])
            def transformed(index):
                a=vectors[index] if pca is None else pca.transform(vectors[index])
                return a/(np.linalg.norm(a,axis=1,keepdims=True)+1e-9)
            gallery=transformed(g)
            genuine,pred=nearest(transformed(q),gallery,g_id)
            impostor,_=nearest(transformed(u),gallery,g_id)
            calib,_=nearest(transformed(calibration),gallery,g_id)
            for mode,scores in [("same_unknowns",impostor),("separate_people",calib)]:
                threshold=float(np.quantile(scores,.01))
                correct=int(np.sum((pred==q_id)&(genuine<=threshold)))
                accepts=int(np.sum(impostor<=threshold))
                if fit=="historical" and mode=="same_unknowns":
                    assert round(correct/len(q),4)==previous[dim],(dim,correct/len(q),previous[dim])
                rows.append(dict(model=name,fit=fit,dim=dim,calibration=mode,registered_probes=len(q),
                                 correct=correct,unknown_probes=len(u),unknown_accepts=accepts,
                                 dir=correct/len(q),fpir=accepts/len(u),threshold=threshold))
print(json.dumps(rows,indent=2))
