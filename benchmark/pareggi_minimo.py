import numpy as np, pathlib
ROOT=pathlib.Path(".")
QM=3; N=128; K_GAL,K_PROBE=2,3; ND=NT=500; SEED_N=7
def normalizza(v): return v/(np.linalg.norm(v)+1e-9)
z=np.load(ROOT/"benchmark/results/_emb_reale_extra.npz")
E,y=z["rn100"].astype(np.float32),z["y"]
E/=np.linalg.norm(E,axis=1,keepdims=True)+1e-9
scala=float(np.percentile(np.abs(E),99.5)/QM); print("scala",scala)
q=lambda v: np.clip(np.round(v/scala),-QM,QM).astype(np.int64)
per={}
for i,l in enumerate(y): per.setdefault(int(l),[]).append(i)
ids=np.array(sorted(k for k,v in per.items() if len(v)>=K_GAL+K_PROBE))
def ties(S):
    m=S.min(1,keepdims=True); return int(((S==m).sum(1)>=2).sum())
tot=dict(dev=0,test=0,gen=0); n=dict(dev=0,test=0,gen=0)
for seed in range(SEED_N):
    rng=np.random.RandomState(seed); sel=ids.copy(); rng.shuffle(sel)
    isc=sel[:N]; dev=sel[N:N+ND]; test=sel[N+ND:N+ND+NT]
    f=lambda sid,a,k: normalizza(E[per[int(sid)][a:a+k]].mean(0))
    G=np.array([q(f(s,0,K_GAL)) for s in isc]); bsq=(G*G).sum(1)
    for nome,ins,a in [("gen",isc,K_GAL),("dev",dev,0),("test",test,0)]:
        P=np.array([q(f(s,a,K_PROBE)) for s in ins]); S=bsq[None,:]-2*(P@G.T)
        t=ties(S); tot[nome]+=t; n[nome]+=len(P); print(seed,nome,t,len(P))
print("VGGFace2",tot,n, "sconosciuti", (tot['dev']+tot['test'])/(n['dev']+n['test']), "dev",tot['dev']/n['dev'],"test",tot['test']/n['test'])
c=np.load(ROOT/"datasets/digiface/_q_demo_calibrazione_resnet100.npz")
G=c["G"].astype(np.int64); P=c["P"].astype(np.int64); print("digiface",G.shape,P.shape)
bsq=(G*G).sum(1); ns=127
for nome,X in [("gen",P[:ns]),("dev",P[ns:ns+500]),("test",P[ns+500:ns+1000]),("holdout",P[ns+500:]),("sconosciuti tutti",P[ns:])]:
    S=bsq[None,:]-2*(X@G.T); t=ties(S); print("DigiFace",nome,t,len(X),round(100*t/len(X),2))
