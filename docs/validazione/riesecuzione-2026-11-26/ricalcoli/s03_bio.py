import numpy as np, sys, csv, time
R=""
sys.path.insert(0,R)
from core import dataset
from core.metriche import dir_at_fpir
A=np.load(R+"benchmark/results/_emb_reale.npz"); B=np.load(R+"benchmark/results/_emb_reale_extra.npz")
y=A["y"]
def l2(E): 
    E=E.astype(np.float32); return E/(np.linalg.norm(E,axis=1,keepdims=True)+1e-9)
M={"MobileFaceNet":l2(A["mfn"]),"ResNet50":l2(A["rn"]),"ResNet100":l2(B["rn100"]),"AdaFace":l2(B["ada"])}
IDS=np.unique(y); ID2={p:np.where(y==p)[0] for p in IDS}
def scena(N,Mx,seed):
    rng=np.random.RandomState(seed); ids=IDS.copy(); rng.shuffle(ids); sel=ids[:min(2*N,len(ids))]; keep=[]
    for p in sel:
        px=ID2[p].copy(); rng.shuffle(px); keep+=list(px[:Mx])
    return np.array(keep)
t0=time.time()
print("== 1. rimisura per seed (protocollo rimisura_1n.py, M=10, K=15)")
for N in (50,250,1000,2000,4300):
    per={k:[] for k in M}
    for s in range(15):
        idx=scena(N,10,s)
        for k,E in M.items():
            sp=dataset.split_openset(E[idx],y[idx],0.5,0.5,seed=s)
            per[k].append(dir_at_fpir(*sp["galleria"],*sp["probe_noti"],sp["probe_ignoti"][0],blocco=2048))
        if s==0: print("   N",N,"gall",len(sp["galleria"][1]),"foto/iscritto",len(sp["galleria"][1])/len(np.unique(sp["galleria"][1])),"iscritti",len(np.unique(sp["galleria"][1])),"probe noti",len(sp["probe_noti"][1]),"ignoti",len(sp["probe_ignoti"][1]))
    r=np.array(per["ResNet100"])
    line=f"N={N}: "+" ".join(f"{k} {np.mean(v)*100:.2f}" for k,v in per.items())
    wins={k:int(np.sum(r>np.array(v))) for k,v in per.items() if k!="ResNet100"}
    ties={k:int(np.sum(r==np.array(v))) for k,v in per.items() if k!="ResNet100"}
    strict_all=int(np.sum(np.all([r>np.array(v) for k,v in per.items() if k!="ResNet100"],axis=0)))
    print(line,"| R100 > altri (seed su 15):",wins,"pari:",ties,"| R100 primo stretto in",strict_all,"/15", f"[{time.time()-t0:.0f}s]",flush=True)
print("== 2. adaface_per_seed.csv (20 seed)")
rows=list(csv.DictReader(open(R+"benchmark/results/adaface_per_seed.csv")))
for N in ("4000","4300"):
    d={}
    for x in rows:
        if x["iscritti"]==N: d.setdefault(x["modello"],{})[int(x["seed"])]=float(x["dir_fpir1"])
    r=d["resnet100"]
    print(N,{k:round(np.mean(list(v.values()))*100,2) for k,v in d.items()},"R100 strettamente primo in",sum(all(r[s]>d[k][s] for k in d if k!="resnet100") for s in range(20)),"/20")
