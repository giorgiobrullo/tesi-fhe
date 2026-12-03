"""Giro 16, registro dei numeri. Ricalcolo indipendente di:
- PCA 1-NN su Olivetti e LFW (cap. 3, 98,8% e 32,4%), stesso protocollo di experiments/05_pca/demo.py
  (split per persona seed 0, 20% test, 50 componenti su Olivetti e 150 su LFW), solo float in chiaro;
- soglia DigiFace 4 (cap. 2) dalla cache esatta della demo, con la regola di demo/calibra.py.
Uso: cd Tesi-FHE && uv run --no-sync python tesi/revisioni/2026-11-26-giro16/numeri/r02_pca_soglia.py"""
import sys, pathlib
import numpy as np
R = pathlib.Path(".")
sys.path.insert(0, str(R)); sys.path.insert(0, str(R / "experiments/05_pca"))
from core import dataset
import embedding
for nome, nc in (("olivetti", 50), ("lfw", 150)):
    (Xg, yg), (Xp, yp) = dataset.carica(nome)
    m = embedding.fit(Xg, nc); G = m.transform(Xg); P = m.transform(Xp)
    pred = [yg[np.argmin(((G - p) ** 2).sum(1))] for p in P]
    print(f"PCA {nome}: galleria {len(yg)}, probe {len(yp)}, persone {len(set(yg))}, 1-NN float {100*np.mean(np.array(pred)==yp):.2f}%")
c = np.load(R / "datasets/digiface/_q_demo_calibrazione_resnet100.npz")
G = c["G"].astype(np.int64); P = c["P"].astype(np.int64); b = (G * G).sum(1)
dev = P[127:627]; S = b[None, :] - 2 * dev @ G.T; m = S.min(1)
v, k = np.unique(m, return_counts=True); cum = np.cumsum(k) / len(m); ok = np.flatnonzero(cum <= 0.01)
T = int(v[ok[-1]]) if len(ok) else int(v[0] - 1)
print("DigiFace soglia (regola calibra.py, 500 sconosciuti di calibrazione):", T, "accettati", int((m <= T).sum()), "/", len(m))
