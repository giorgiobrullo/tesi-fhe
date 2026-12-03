import numpy as np, math
R=""
z=np.load(R+"benchmark/results/_emb_reale_extra.npz"); E=z["rn100"].astype(np.float32); y=z["y"]
E/=np.linalg.norm(E,axis=1,keepdims=True)+1e-9
scala=float(np.percentile(np.abs(E),99.5)/3); print("scala",scala)
per={}
for i,l in enumerate(y): per.setdefault(int(l),[]).append(i)
ids=np.array(sorted(k for k,v in per.items() if len(v)>=5))
def nz(v): return v/(np.linalg.norm(v)+1e-9)
def qz(v): return np.clip(np.round(v/scala),-3,3).astype(np.int64)
def fuso(s,a,k): return nz(E[per[int(s)][a:a+k]].mean(0))
def soglia(m,t=0.01):
    v,c=np.unique(m.astype(np.int64),return_counts=True); cum=np.cumsum(c)/len(m); ok=np.flatnonzero(cum<=t)
    return int(v[ok[-1]]) if len(ok) else int(v[0]-1)
T=[];G=[];TS=[];W=[];test_sets=[];dev_sets=[];n2max=0
for seed in range(7):
    rng=np.random.RandomState(seed); s=ids.copy(); rng.shuffle(s)
    isc,dev,test=s[:128],s[128:628],s[628:1128]
    gal=np.array([qz(fuso(x,0,2)) for x in isc]); gen=np.array([qz(fuso(x,2,3)) for x in isc])
    d=np.array([qz(fuso(x,0,3)) for x in dev]); t=np.array([qz(fuso(x,0,3)) for x in test])
    b=(gal*gal).sum(1); n2max=max(n2max,int(b.max()))
    lo=min(int(v)-2*math.isqrt(int(v)*1024-1)-2 if False else int(v)-2*(math.isqrt(int(v)*1024)+(0 if math.isqrt(int(v)*1024)**2==int(v)*1024 else 1)) for v in b)
    hi=max(int(v)+2*(math.isqrt(int(v)*1024)+(0 if math.isqrt(int(v)*1024)**2==int(v)*1024 else 1)) for v in b); W.append(hi-lo+1)
    sd=b[None,:]-2*(d@gal.T); T.append(soglia(sd.min(1)))
    G.append(b[None,:]-2*(gen@gal.T)); TS.append(b[None,:]-2*(t@gal.T)); test_sets.append(set(test.tolist())); dev_sets.append(set(dev.tolist()))
Tm=int(np.median(T)); print("soglie",T,"mediana",Tm,"larghezze dominio",W,"max",max(W),"norma2 max galleria",n2max)
acc=sum(int((s.min(1)<=Tm).sum()) for s in TS); n=sum(len(s) for s in TS)
dirs=[float(((g.argmin(1)==np.arange(128))&(g.min(1)<=Tm)).mean()) for g in G]
wrong=sum(int(((g.argmin(1)!=np.arange(128))&(g.min(1)<=Tm)).sum()) for g in G)
print(f"T={Tm}: accettati test {acc}/{n} = {100*acc/n:.3f}%  DIR media {100*np.mean(dirs):.3f}%  iscritti attribuiti ad altri: {wrong}")
allt=set().union(*test_sets); alld=set().union(*dev_sets); print("persone di test che in un'altra suddivisione sono di calibrazione:",len(allt&alld),"su",len(allt))
