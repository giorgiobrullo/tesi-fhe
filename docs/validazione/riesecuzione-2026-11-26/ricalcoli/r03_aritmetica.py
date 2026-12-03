"""Giro 16, registro dei numeri: ricalcoli aritmetici e dai CSV grezzi non coperti da s01-s08.
Uso: cd Tesi-FHE && uv run --no-sync python tesi/revisioni/2026-11-26-giro16/numeri/r03_aritmetica.py"""
import csv, json, math, statistics as st
from scipy.stats import beta
R = ""
def cp(k, n, a=0.05):
    lo = 0.0 if k == 0 else beta.ppf(a / 2, k, n - k + 1); hi = 1.0 if k == n else beta.ppf(1 - a / 2, k + 1, n - k)
    return 100 * lo, 100 * hi
print("== regola del tre e limiti esatti per 0 errori")
for t in (26, 1000):
    print(f"  t={t}: 3/t={300/t:.2f}%  unilaterale esatto 1-0,05^(1/t)={100*(1-0.05**(1/t)):.2f}%  CP bilaterale sup={cp(0,t)[1]:.2f}%")
print("== progressione 20 settembre: mediane dalle 300 misure (misure.csv)")
rows = list(csv.DictReader(open(R + "output/figures/progressione-fhe/selettori-corretti-20260920/misure.csv")))
arms = []
for r in rows:
    if r["arm"] not in arms: arms.append(r["arm"])
med = {}
for a in arms:
    v = [int(r["duration_ns"]) / 1e9 for r in rows if r["arm"] == a and r["phase"] != "warmup"]
    med[a] = st.median(v); print(f"  {a}: n={len(v)} mediana {med[a]:.3f} s, tutte corrette: {all(r['semantic_pass']=='True' for r in rows if r['arm']==a)}")
print("  generale/head_m = %.4f ; a28->final = %.3f -> %.3f" % (med["general"] / med["head_m"], med["a28"], med["final"]))
print("== migrazione 1.7.0 -> 1.8.1 (audit 4 ottobre): +2,0855 +1,3989 +0,8826 -> intervallo", round(0.8826, 1), round(2.0855, 1))
print("== composizione rotazioni")
for n, one, two in ((120, 88, 31), (127, 94, 32)):
    sel = one + 2 * two + 1
    print(f"  N={n}: 4N={4*n}, confronti+soglia={4*n}, selezioni={sel}, totale={8*n+sel}, media per confronto {(4*n+sel)/n:.3f}")
print("== rumore: 64-13,73 =", round(64 - 13.73, 2), "quota", round((64 - 13.73) / 64, 3), "; 13,73/64 =", round(13.73 / 64, 3))
print("  RMS combinato run2(2 fam,4,21) run-final(4,4,24) run3(2,4,26):", round(math.sqrt((2*4.21**2 + 4*4.24**2 + 2*4.26**2) / 8), 3),
      " media combinata:", round((2*0.04 + 4*(-0.03) + 2*0.14) / 8, 3), " modello:", round(math.sqrt(1/12 + 859/48), 3))
print("  conteggi: 120*3*40 =", 120*3*40, "; 509*40 =", 509*40, "; 2*40 =", 80, "; 120*40 =", 120*40, "; 8 fam*4 query*240 =", 8*4*240)
print("== dimensioni")
print("  chiave segreta 23.545 B =", 23545 / 1e3, "kB ; chiave valutazione 306.562.040 B =", 306562040 / 1e6, "MB")
print("  query 2*2048*8 =", 2*2048*8, "B ; risposta 3*2049*8 =", 3*2049*8, "B (oracolo: 49.336 B)")
print("  modelli 2.524.817 + 260.665.334 =", (2524817 + 260665334) / 1e6, "MB ; quota riconoscitore", round(260665334 / (2524817 + 260665334), 4))
print("  BGV chiave pubblica 3.150.947.064 B =", 3150947064 / 1e9, "GB ; memoria Linux 101.059.309.568 B =", round(101059309568 / 2**30, 2), "GiB ; Mac 68.719.476.736 B =", 68719476736 / 2**30, "GiB")
print("== tempi")
print("  VM/Mac 120:", round(18.558 / 1.876, 2), " 127:", round(19.547 / 1.959, 2), "; 20,4-19,1 =", round(20.4 - 19.1, 1), "; 1,959+1,3 =", round(1.959 + 1.3, 2))
print("  TFHE-rs interi N=8: totale 49,86 s, minimo 1,05 s, score", round(49.86 - 1.05, 2), "s")
print("  CKKS sqrt(32768) =", round(math.sqrt(32768), 1), "; Tetris 23,688/14,2355 =", round(23.688078 / 14.2355, 4))
print("  Head generale 2,401/2,373 =", round(2.400851 / 2.372767, 4), "; common-mask stage 118,279/39,688 =", round(118.279 / 39.688, 2))
print("== percentuali e intervalli del capitolo 5")
for k, n in ((37, 3500), (2, 130), (2, 378), (23, 23), (110, 119), (119, 120), (118, 120), (1, 128), (2, 129), (3, 130)):
    lo, hi = cp(k, n); print(f"  {k}/{n} = {100*k/n:.3f}%  CP95 [{lo:.3f}; {hi:.3f}]")
print("  3/26 =", round(3 / 26 * 100, 2), "%")
print("== aritmetica degli esempi del capitolo 2")
q, g1, g2 = (2, 3), (3, 2), (-3, 2)
dot = lambda a, b: sum(x * y for x, y in zip(a, b))
print("  S1 =", dot(g1, g1) - 2 * dot(q, g1), " S2 =", dot(g2, g2) - 2 * dot(q, g2), " |q|^2 =", dot(q, q),
      " D1,D2 =", dot(g1, g1) - 2 * dot(q, g1) + dot(q, q), dot(g2, g2) - 2 * dot(q, g2) + dot(q, q))
print("  non normalizzati: |(3,4)-(12,9)|^2 =", (3-12)**2 + (4-9)**2, " |(3,4)-(-4,3)|^2 =", (3+4)**2 + (4-3)**2)
print("  coseni: 0,6*0,8+0,8*0,6 =", round(0.6*0.8 + 0.8*0.6, 2), "; distanze 2-2c =", round(2 - 2*0.96, 2), 2.0)
print("  LWE: <(5,12,7),(1,0,1)> =", 5 + 7, "; b = 12+32+1 =", 45, "; fase", 45 - 12, "; con e=9: b =", 12 + 32 + 9, "fase", 12 + 32 + 9 - 12)
print("  rotazione: fase 28-10 =", 28 - 10, "= 2*8+2 ; indirizzo 14-5 =", 14 - 5)
print("  cifre: 459 =", 1*256 + 12*16 + 11, "=", 1*256 + 11*16 + 27, "; 120 =", 7*16 + 8, "; 95 =", 5*16 + 15,
      "; somma segni 4*0+2*1+1*(-1)-0,5 =", 4*0 + 2*1 + 1*(-1) - 0.5)
print("  base 15: 15^3-1 =", 15**3 - 1, "; 15^2-1 =", 15**2 - 1, "; somma pesata da", -7.5, "a", 6.5, "valori:", len([x/2 for x in range(-15, 14, 2)]))
print("  2^64/(2*16) = 2^%d ; 2048/16 = %d ; 2^59/2^52 = %d ; 4096 = 2^%d" % (64 - 5, 2048 // 16, 2**7, 12))
