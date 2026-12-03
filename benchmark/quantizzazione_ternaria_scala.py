import numpy as np, sys
R=""
sys.path.insert(0,R)
from core import dataset
from core.metriche import dir_at_fpir
B=np.load(R+"benchmark/results/_emb_reale_extra.npz"); y=B["y"]
E=B["rn100"].astype(np.float32); E/=np.linalg.norm(E,axis=1,keepdims=True)
IDS=np.unique(y); ID2={p:np.where(y==p)[0] for p in IDS}
def scena(N,Mx,seed):
    rng=np.random.RandomState(seed); ids=IDS.copy(); rng.shuffle(ids); sel=ids[:2*N]; keep=[]
    for p in sel:
        px=ID2[p].copy(); rng.shuffle(px); keep+=list(px[:Mx])
    return np.array(keep)
p=float(np.percentile(np.abs(E),99.5)); print("p99.5",p)
for sc in (p, p/1.5, p/2, p/3, p/4):
    v=[]; z=[]
    for s in range(5):
        idx=scena(1000,10,s); X=np.clip(np.rint(E[idx]/sc),-1,1).astype(np.float32); z.append(float((X==0).mean()))
        sp=dataset.split_openset(X,y[idx],0.5,0.5,seed=s)
        v.append(dir_at_fpir(*sp["galleria"],*sp["probe_noti"],sp["probe_ignoti"][0],blocco=2048))
    print(f"B=1 scala {sc:.4f}: DIR media {100*np.mean(v):.2f}  coordinate a zero {100*np.mean(z):.1f}%")
