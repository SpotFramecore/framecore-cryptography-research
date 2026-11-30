import csv
import sys
from statistics import median
with open(sys.argv[1]) as f:
    rows = list(csv.DictReader(f))
print('op,bytes,opt5_ns,candidate_ns,candidate_throughput_over_opt5,wins_out_of_5')
for op in ('seal','open'):
    for n in (32,256,4194304,16777216):
        times = []
        for version in (5,6):
            medians = []
            for process in range(1,6):
                selected = [r for r in rows if (r['op'],r['bytes'],r['opt'],r['process']) ==
                            (op,str(n),str(version),str(process))]
                assert sorted(int(r['round']) for r in selected) == [1,2,3]
                medians.append(median(int(r['elapsed_ns'])/int(r['reps']) for r in selected))
            times.append(medians)
        a,b = map(median,times)
        print(f'{op},{n},{a:.1f},{b:.1f},{a/b:.3f},{sum(y<x for x,y in zip(*times))}')
