import numpy as np, sys, time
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
def q(E,qm,sc=None):
    if sc is None: sc=np.percentile(np.abs(E),99.5)/qm
    return np.clip(np.rint(E/sc),-qm,qm).astype(np.float32), sc
print("== quantizzazione, protocollo rimisura (N=1000, M=10, seed 0-4)")
res={"float":[],"3bit(B=3)":[],"2bit(B=1)":[]}
for s in range(5):
    idx=scena(1000,10,s); Es=E[idx]; ys=y[idx]
    for name,X in (("float",Es),("3bit(B=3)",q(Es,3)[0]),("2bit(B=1)",q(Es,1)[0])):
        sp=dataset.split_openset(X,ys,0.5,0.5,seed=s)
        res[name].append(dir_at_fpir(*sp["galleria"],*sp["probe_noti"],sp["probe_ignoti"][0],blocco=2048))
for k,v in res.items(): print("  ",k,"media %.2f"%(100*np.mean(v)),[round(100*x,2) for x in v])
print("   scala 3bit sul pool della scena seed0:",q(E[scena(1000,10,0)],3)[1],"2bit:",q(E[scena(1000,10,0)],1)[1])
print("== variante: primi 2000 id (stile adaface_per_seed), seed 0-4")
sel=set(IDS[:2000].tolist()); m=np.array([v in sel for v in y]); Em=E[m]; ym=y[m]
res={"float":[],"3bit":[],"2bit":[]}
for s in range(5):
    for name,X in (("float",Em),("3bit",q(Em,3)[0]),("2bit",q(Em,1)[0])):
        sp=dataset.split_openset(X,ym,0.5,0.5,seed=s)
        res[name].append(dir_at_fpir(*sp["galleria"],*sp["probe_noti"],sp["probe_ignoti"][0]))
for k,v in res.items(): print("  ",k,"media %.2f"%(100*np.mean(v)),[round(100*x,2) for x in v])
print("== troncamento dello score (protocollo precisione_punteggio.py ma B=3), N=1000, 20 seed, 2000 impostori")
Ef=B["rn100"].astype(np.float32)
out=[]
for seed in range(20):
    rng=np.random.RandomState(seed); ids=np.unique(y); rng.shuffle(ids); isc,altri=ids[:1000],ids[1000:]
    gi=[];ji=[]
    for sid in isc:
        ix=ID2[sid]; gi.append(ix[0]); ji+=list(ix[1:])
    pool=np.where(np.isin(y,altri))[0]; ii=rng.choice(pool,2000,replace=False)
    Gf,Agf,Aif=Ef[gi],Ef[ji],Ef[ii]; yg,ygen=y[gi],y[ji]
    sc=np.percentile(np.abs(np.vstack([Gf,Agf,Aif])),99.5)/3
    G,Ag,Ai=[np.clip(np.round(X/sc),-3,3).astype(np.int64) for X in (Gf,Agf,Aif)]
    bsq=(G*G).sum(1); Sg=bsq[None,:]-2*(Ag@G.T); Si=bsq[None,:]-2*(Ai@G.T)
    smin,smax=int(min(Sg.min(),Si.min())),int(max(Sg.max(),Si.max())); Wb=int(np.ceil(np.log2(smax-smin+1))); C=-smin
    def dec(Sg,Si,T=None):
        jg=Sg.argmin(1); mg=Sg[np.arange(len(Sg)),jg]; mi=Si.min(1)
        if T is None: T=np.quantile(mi,0.01,method="lower")
        return float(np.mean((yg[jg]==ygen)&(mg<=T))),float(np.mean(mi<=T)),T,mi
    rec={"W":Wb,"sc":sc}
    d0,f0,_,_=dec(Sg,Si); rec["full"]=(d0,f0)
    for k in (5,8):
        t=Wb-k; a,b=(Sg+C)>>t,(Si+C)>>t
        d,f,T,mi=dec(a,b)
        # soglia piu' alta che resta entro l'1%
        cand=[v for v in np.unique(mi) if np.mean(mi<=v)<=0.01]
        if cand: d2,f2,_,_=dec(a,b,T=max(cand))
        else: d2,f2=0.0,0.0
        rec[k]=(d,f,d2,f2)
    out.append(rec)
print("  W (bit occupati):",sorted(set(r["W"] for r in out)),"scala media",np.mean([r["sc"] for r in out]))
print("  intero: DIR %.2f FPIR %.2f"%(100*np.mean([r["full"][0] for r in out]),100*np.mean([r["full"][1] for r in out])))
for k in (5,8):
    v=np.array([r[k] for r in out])*100
    print(f"  {k} bit: soglia al quantile 1%: DIR {v[:,0].mean():.2f} FPIR {v[:,1].mean():.2f} | soglia piu' alta entro 1%: DIR {v[:,2].mean():.2f} FPIR {v[:,3].mean():.2f} | perdita DIR vs intero {100*np.mean([r['full'][0] for r in out])-v[:,2].mean():.2f} punti")
