import json, csv, math, statistics as st
import numpy as np
from scipy.stats import beta
R=""
def cp(k,n,a=0.05):
    lo=0.0 if k==0 else beta.ppf(a/2,k,n-k+1); hi=1.0 if k==n else beta.ppf(1-a/2,k+1,n-k)
    return 100*lo,100*hi
print("== Clopper-Pearson 95%")
for k,n in ((37,3500),(2,130),(2,378),(23,23)): print(f"  {k}/{n} = {100*k/n:.3f}%  CP [{cp(k,n)[0]:.3f}; {cp(k,n)[1]:.3f}]")
print("== tabella 5.1")
for k,n in ((110,119),(119,120),(118,120),(1,128),(2,130),(2,129),(3,130)): print(f"  {k}/{n} = {100*k/n:.2f}%")
print("== soglie"); t=[258,245,288,244,273,296,273]; print("  mediana",st.median(t), "3/26=",3/26, "sqrt(1/12+859/48)=",math.sqrt(1/12+859/48))
print("== tempi server (mediana/min/max di X-Tempo, 10 misure dopo il warm-up)")
for f in ("misure-server-mac.csv","misure-server-vm.csv"):
    rows=list(csv.DictReader(open(R+"tesi/revisioni/2026-11-05/"+f)))
    for lab in sorted({r["label"] for r in rows}):
        for n in ("120","127"):
            v=[float(r["x_tempo_ms"])/1000 for r in rows if r["label"]==lab and r["n"]==n and r["warmup"]=="0"]
            codes={(r["code"],r["expected_code"]) for r in rows if r["label"]==lab and r["n"]==n}; pbs={r["x_pbs"] for r in rows if r["label"]==lab and r["n"]==n}; thr={r["threads"] for r in rows if r["label"]==lab}
            print(f"  {lab} N={n}: n={len(v)} mediana {st.median(v):.3f} min {min(v):.3f} max {max(v):.3f} codes {codes} pbs {pbs} threads {thr}")
m=json.load(open(R+"docs/validazione/oracolo-varco-2026-11-24/results.json"))
print("== oracolo 24 nov: casi",len(m),"match",sum(x["code"]==x["expected"] for x in m))
grp={}
for x in m: grp.setdefault(x["case"].split("-")[0],[]).append(x)
for g,v in grp.items(): print("  ",g,len(v),"pbs",sorted({x['headers']['x-pbs'] for x in v}),"ks",sorted({x['headers']['x-ks'] for x in v}),"pfks",sorted({x['headers']['x-pfks'] for x in v}),"mediana s %.3f"%st.median(float(x['headers']['x-tempo-ms'])/1000 for x in v),"bytes",{x['bytes'] for x in v})
print("   uniformi",sum(len(v) for g,v in grp.items() if g[0]=="u"),"misti",sum(len(v) for g,v in grp.items() if g[0]=="m"))
print("== figura 1.2: query Jessica Meir sulla galleria public-120")
P=json.load(open(R+"varco/server/presets/public-120.json")); G=np.array([e["vector"] for e in P["entries"]],dtype=np.int64); names=[e["name"] for e in P["entries"]]
print("  soglia preset",P["threshold"],"N",len(G),"norme2 galleria min/max",(G*G).sum(1).min(),(G*G).sum(1).max())
for line in open(R+"tesi/revisioni/2026-11-05/parita-catena-app/private/python-nasa.jsonl"):
    d=json.loads(line)
    if "id" in d and d["id"].startswith(("nasa-alt-010","nasa-alt-011")):
        vk=[k for k in d if isinstance(d[k],list) and len(d[k])==512]
        for k in vk:
            q=np.array(d[k],dtype=np.int64)
            if np.abs(q).max()>3: continue
            S=(G*G).sum(1)-2*G@q; o=np.argsort(S,kind="stable")[:3]
            print("  ",d["id"],k,"|q|^2=",int(q@q),[(int(i)+1,names[i],int(S[i])) for i in o],"D1=",int(S[o[0]]+q@q))
print("== simulazione dei gruppi del selettore (soglia comune, <=224 iscritti)")
def sim(n):
    level=[(i,i) for i in range(1,n+1)]; one=two=0
    while len(level)>1:
        nxt=[]
        for j in range(0,len(level)-1,2):
            a,b=level[j],level[j+1]; lo,hi=a[0],b[1]
            mid_known=(lo//15)==(hi//15)
            pay=3+1+(0 if mid_known else 1)
            if pay<=4: one+=1
            else: two+=1
            nxt.append((lo,hi))
        if len(level)%2: nxt.append(level[-1])
        level=nxt
    return one,two
for n in (120,127,128):
    one,two=sim(n); merges=n-1; sel=one+2*two+1
    print(f"  N={n}: confronti con un gruppo {one}, con due {two}; selezioni {sel}; rotazioni {4*n}+{4*(merges+1)}+{sel} = {4*n+4*(merges+1)+sel}; KS {4*n+5*merges+5}; PFKS {4*one+5*two+2}; media per confronto {(4*(merges+1)+sel)/(merges+1):.3f}")
print("== dimensioni: query",2*2048*8,"+ header 7 parole =",2*2048*8+56,"; risposta 3*2049*8 =",3*2049*8,"+10 parole =",3*2049*8+80,"; chiave 306562040 B =",306562040/1e6,"MB =",306562040/2**20,"MiB; modelli",(2524817+260665334)/1e6,"MB")
print("== rapporti: VM/Mac 120",18.558/1.876,"127",19.547/1.959,"; 64-13.73=",64-13.73,(64-13.73)/64,13.73/64,"; Head generale/Head",2.401/2.373,"; 7.787->1.821",1.821/7.787)
