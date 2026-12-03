import csv, statistics as st
R=""
rows=list(csv.DictReader(open(R+"experiments/14_pipeline_tfhe_rs/results/precisione_punteggio.csv")))
for N in ("64","128","1000"):
    r=[x for x in rows if x["N"]==N]
    print("N",N,"seeds",len({x['seed'] for x in r}),"bit_totali",sorted({x['bit_totali'] for x in r}),"bit_signed",sorted({x['bit_signed'] for x in r}))
    full=[x for x in r if x["shift"]=="0"]
    print("  full dir %.4f fpir %.4f float %.4f"%(st.mean(float(x['dir']) for x in full),st.mean(float(x['fpir_eff']) for x in full),st.mean(float(x['dir_float']) for x in full)))
    for k in ("12","11","10","9","8","7","6","5","4"):
        s=[x for x in r if x["bit_tenuti"]==k and x["shift"]!="0"]
        if s: print("  k",k,"n",len(s),"dir %.4f fpir %.4f"%(st.mean(float(x['dir']) for x in s),st.mean(float(x['fpir_eff']) for x in s)))
