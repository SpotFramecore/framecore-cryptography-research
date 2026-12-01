import csv, sys
from statistics import median
rows=list(csv.DictReader(open(sys.argv[1])))
print("bytes,op,Opt7,SIV32,AES-256-GCM-SIV,AES-256-GCM,AEGIS-256X4")
for n in (32,256,4194304,16777216):
    for op in ("seal","open"):
        cells=[]
        for engine in ("Opt7","SIV32","AES-256-GCM-SIV","AES-256-GCM","AEGIS-256X4"):
            group=[]
            for pid in range(1,6):
                cell=[r for r in rows if (r["bytes"],r["op"],r["engine"],r["process"])==(str(n),op,engine,str(pid))]
                assert sorted(int(r["round"]) for r in cell)==[1,2,3]
                group.append(median(int(r["ns"])/int(r["reps"]) for r in cell))
            cells.append(round(median(group),1))
        print(n,op,*cells,sep=",")
