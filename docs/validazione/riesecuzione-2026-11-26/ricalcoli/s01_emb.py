import numpy as np, json
R=""
A=np.load(R+"benchmark/results/_emb_reale.npz"); B=np.load(R+"benchmark/results/_emb_reale_extra.npz")
print({k:A[k].shape for k in A.files},{k:B[k].shape for k in B.files})
y=A["y"]; u,c=np.unique(y,return_counts=True); print("ids",len(u),"img/id hist",np.bincount(c))
E=B["rn100"].astype(np.float64); n=np.linalg.norm(E,axis=1); print("norme raw min/med/max",n.min(),np.median(n),n.max())
U=E/n[:,None]
delta=0.04098006
a=np.abs(U).ravel()
print("p99.5 |u| =",np.percentile(a,99.5),"3*delta=",3*delta, "frac<=3delta",(a<=3*delta).mean())
print("frac > 3.5 delta (saturate) =",(a>3.5*delta).mean())
Q=np.clip(np.rint(U/delta),-3,3)
n2=(Q*Q).sum(1); print("norm2 quant min/p0.1/med/p99.9/max",n2.min(),np.percentile(n2,0.1),np.median(n2),np.percentile(n2,99.9),n2.max(), "frac>700",(n2>700).mean(),"frac<570",(n2<570).mean())
print("sat frac coords", (np.abs(np.rint(U/delta))>3).mean())
