import csv,sys
from statistics import median
with open(sys.argv[1]) as f:
    rows=list(csv.DictReader(f))
print('operation,opt4_ms,opt5_ms,gcm_ms,aegis_ms')
for op in ('seal','open'):
    cells=[]
    for engine in ('Opt4','Opt5','AES-GCM','AEGIS-256X4'):
        meds=[]
        for p in range(1,6):
            group=[r for r in rows if (r['op'],r['engine'],r['process'])==(op,engine,str(p))]
            assert sorted(int(r['round']) for r in group)==[1,2,3]
            meds.append(median(int(r['elapsed_ns'])/int(r['records'])/1e6 for r in group))
        cells.append(f'{median(meds):.4f}')
    print(op,*cells,sep=',')
