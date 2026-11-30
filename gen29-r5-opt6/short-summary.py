import csv,sys
from statistics import median
from collections import defaultdict
d=defaultdict(dict)
with open(sys.argv[1]) as f:
    for r in csv.DictReader(f):
        key=int(r['bytes']),int(r['count']),r['engine'],int(r['process'])
        rnd=int(r['round']); assert rnd not in d[key]
        d[key][rnd]=int(r['elapsed_ns'])/int(r['records'])
print('bytes,count,opt5_batch_ns,candidate_single_ns,candidate_batch_ns,gcm_ns,aegis_ns,opt5_single_ns')
for n in (32,256):
    for c in (1,2,4,8):
        cells=[]
        for e in ('Opt5-batch','Candidate-single','Candidate-batch','AES-GCM','AEGIS-256X4','Opt5-single'):
            meds=[]
            for p in range(1,6):
                rounds=d.pop((n,c,e,p)); assert set(rounds)==set(range(1,6))
                meds.append(median(rounds.values()))
            cells.append(f'{median(meds):.1f}')
        print(n,c,*cells,sep=',')
assert not d
