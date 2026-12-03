"""Tempo della decisione 0/ID in chiaro con NumPy: score S_i = ||g_i||^2 - 2<q,g_i>, primo minimo, soglia inclusiva.
Galleria public-128 (prime 120 o 127 voci), soglia 273, query = vettore di un iscritto. Mediana di 7 serie da 20.000 ripetizioni."""
import json, time, statistics, numpy as np, platform
d = json.load(open('varco/server/presets/public-128.json'))
G_all = np.array([e['vector'] for e in d['entries']], dtype=np.int64)
def decide(G, n2, T, q):
    s = n2 - 2 * (G @ q)
    i = int(np.argmin(s))
    return i + 1 if s[i] <= T[i] else 0
for n in (120, 127):
    G = G_all[:n]; n2 = (G * G).sum(1); T = np.full(n, 273); q = G[17].copy()
    assert decide(G, n2, T, q) == 18
    runs = []
    for _ in range(7):
        k = 20000; t = time.perf_counter()
        for _ in range(k): decide(G, n2, T, q)
        runs.append((time.perf_counter() - t) / k * 1e6)
    print(f"N={n}: mediana {statistics.median(runs):.1f} us (serie {', '.join(f'{r:.1f}' for r in runs)})")
print(platform.platform(), np.__version__)
