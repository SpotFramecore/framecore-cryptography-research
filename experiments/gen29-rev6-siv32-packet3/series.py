import csv,sys
from pathlib import Path
from statistics import median

def cell(rows,n,op,engine):
    per_process=[]
    for p in range(1,6):
        group=[r for r in rows if (r['bytes'],r['op'],r['engine'],r['process'])==
               (str(n),str(op),str(engine),str(p))]
        assert sorted(int(r['round']) for r in group)==[1,2,3,4]
        per_process.append(median(float(r['ns']) for r in group))
    return round(median(per_process),1)

src=Path(sys.argv[1])
writer=csv.writer(sys.stdout,lineterminator='\n')
writer.writerow(['series','bytes','op','Packet2','Packet3','GCM','AEGIS'])
for series in ('a','b'):
    with (src/f'benchbase-{series}.csv').open() as f: base=list(csv.DictReader(f))
    with (src/f'full-{series}.csv').open() as f: final=list(csv.DictReader(f))
    for n in (32,64,128,256,512,972,1200,1500):
        for op,name in enumerate(('seal','open','cycle')):
            writer.writerow([series,n,name,cell(base,n,op,0),*(cell(final,n,op,e) for e in range(3))])
