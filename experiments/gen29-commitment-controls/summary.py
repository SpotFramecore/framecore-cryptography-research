import csv, sys
from pathlib import Path
from statistics import median
base=Path(sys.argv[1])
engines=("FCR-batch","FCR-prepared-batch","FCR-test-seal","GCM","GCM-CTX","AEGIS","AEGIS-CTX")
print("backend,bytes,"+",".join(engines))
for backend in ("aesni","vaes256"):
    rows=list(csv.DictReader((base/(backend+".csv")).open()))
    for n in (32,256,16777216):
        cells=[]
        for e in engines:
            med=[]
            for p in range(1,6):
                cell=[r for r in rows if (r["bytes"],r["engine"],r["process"])==(str(n),e,str(p))]
                assert sorted(int(r["round"]) for r in cell)==[1,2,3,4,5]
                med.append(median(int(r["ns"])/int(r["records"]) for r in cell))
            cells.append(round(median(med),1))
        print(backend,n,*cells,sep=",")
rows=list(csv.DictReader((base/"phases.csv").open()))
for op,name in enumerate(("E16","32-byte tail","POLYVAL trailer","SHA-256 binding")):
    groups=[[float(r["ns"]) for r in rows if (r["phase"],r["process"])==(str(op),str(p))] for p in range(1,6)]
    assert all(len(g)==5 for g in groups)
    print(name, round(median(map(median,groups)),1), file=sys.stderr)
