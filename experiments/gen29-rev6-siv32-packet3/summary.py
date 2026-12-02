import csv,sys
from collections import defaultdict
from statistics import median
from pathlib import Path
src=Path(sys.argv[1])
engines=[('base',0),('1',0),('2',0),('4',0),('1',1),('1',2)]
writer=csv.writer(sys.stdout,lineterminator='\n')
writer.writerow(['bytes','op','Packet2','Packet3','unroll2','unroll4','GCM','AEGIS'])
cells=defaultdict(list)
for file in {f for f,e in engines}:
    for row in csv.DictReader((src/(file+'.csv')).open()):
        k=tuple(int(row[i]) for i in ('bytes','op','engine','process'))
        cells[(file,*k)].append(float(row['ns']))
for n in (32,64,128,256,512,972,1200,1500):
    for op,name in enumerate(('seal','open','cycle')):
        vals=[]
        for f,e in engines:
            seq=[cells[(f,n,op,e,p)] for p in range(1,6)]
            assert all(len(s)==4 for s in seq)
            vals.append(round(median(median(s) for s in seq),1))
        writer.writerow([n,name,*vals])
