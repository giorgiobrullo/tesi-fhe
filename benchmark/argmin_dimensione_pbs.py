import pathlib, sys, time, json
import numpy as np
from concrete import fhe
ROOT = pathlib.Path(".")
B = np.load(ROOT/"benchmark/results/_emb_reale_extra.npz")
E_full = B["rn100"].astype(np.float64); y = B["y"]
rng = np.random.RandomState(0); N = 4
def proietta(dim):
    if dim >= E_full.shape[1]: return E_full
    X = E_full - E_full.mean(0)
    _, _, Vt = np.linalg.svd(X[:2000], full_matrices=False)
    return X @ Vt[:dim].T
def quant(E, q=4):
    qm = 2**(q-1)-1; sc = np.percentile(np.abs(E), 99.5)/qm
    return np.clip(np.round(E/sc), -qm, qm).astype(np.int64)
for dim in [512,128,64]:
    Ep = quant(proietta(dim)); ids = np.unique(y)[:N]
    G = Ep[np.array([np.where(y==s)[0][0] for s in ids])]; bsq = np.sum(G*G,axis=1)
    def costruisci(G,bsq,N):
        def fn(a):
            p = bsq - 2*(G@a); idx = fhe.zeros(()); val = p[0]
            for i in range(1,N):
                with fhe.tag(f"lt{i}"):
                    lt = (p[i] < val).astype(np.int64)
                with fhe.tag(f"sel{i}"):
                    idx = lt*i + (1-lt)*idx
                with fhe.tag(f"min{i}"):
                    val = np.minimum(val,p[i])
            return idx
        return fn
    fn = costruisci(G,bsq,N)
    iset = [Ep[k] for k in rng.choice(len(Ep),100,replace=False)]
    cfg = fhe.Configuration(comparison_strategy_preference=[fhe.ComparisonStrategy.CHUNKED],
                            min_max_strategy_preference=[fhe.MinMaxStrategy.CHUNKED])
    t=time.time(); circ = fhe.Compiler(fn,{"a":"encrypted"}).compile(iset,cfg)
    print("=====", dim, "compila", round(time.time()-t,1))
    st = circ.statistics
    print("PBS", st["programmable_bootstrap_count"])
    for k in ["programmable_bootstrap_count_per_parameter","programmable_bootstrap_count_per_tag","key_switch_count","packing_key_switch_count"]:
        print(k, st.get(k))
    # punteggi sull'inputset
    P = np.array([bsq - 2*(G@a) for a in iset])
    print("score inputset min/max", P.min(), P.max(), "per colonna", P.min(0), P.max(0))
    print(circ.graph.format(show_bounds=True, show_assigned_bit_widths=True))
    sys.stdout.flush()
