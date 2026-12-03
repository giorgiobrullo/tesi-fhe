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
p=np.percentile(np.abs(E),99.5)
for lab,qm,sc in (("3bit scala globale p99.5/3",3,p/3),("2bit scala globale p99.5/1",1,p/1),("2bit scala p99.5/1.5 (Bdelta=1.5delta)",1,p/1.5),("3bit delta=0.04098006",3,0.04098006)):
    v=[]
    for s in range(5):
        idx=scena(1000,10,s); X=np.clip(np.rint(E[idx]/sc),-qm,qm).astype(np.float32)
        sp=dataset.split_openset(X,y[idx],0.5,0.5,seed=s)
        v.append(dir_at_fpir(*sp["galleria"],*sp["probe_noti"],sp["probe_ignoti"][0],blocco=2048))
    print(lab,"media %.2f"%(100*np.mean(v)),[round(100*x,2) for x in v])
