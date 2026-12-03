"""Ricalcola con il modello ResNet100 (glintr100.onnx) l'embedding di 400 crop scelti a caso e lo confronta con la cache."""
import sys, pathlib, numpy as np
R = pathlib.Path(".")
sys.path.insert(0, str(R)); sys.path.insert(0, str(R / "experiments" / "08_cnn"))
import embedding as ec
c = np.load(R / "benchmark/results/_crops_reale.npz"); A, y = c["crops"], c["y"]
z = np.load(R / "benchmark/results/_emb_reale_extra.npz"); E = z["rn100"]
print("crop", A.shape, "cache", E.shape, "etichette uguali", bool(np.array_equal(y, z["y"])))
idx = np.random.RandomState(26).choice(len(A), 400, replace=False)
F = ec.embedding(A[idx], "resnet100").astype(np.float64)
G = E[idx].astype(np.float64)
cos = (F * G).sum(1) / np.linalg.norm(F, axis=1) / np.linalg.norm(G, axis=1)
print("coseno nuovo/cache: min %.6f mediana %.6f" % (cos.min(), np.median(cos)))
print("norma della cache: min %.4f max %.4f" % (np.linalg.norm(G, axis=1).min(), np.linalg.norm(G, axis=1).max()))
