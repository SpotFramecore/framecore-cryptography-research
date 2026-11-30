import csv
import sys
from statistics import median
from collections import defaultdict
data = defaultdict(list)
with open(sys.argv[1]) as f:
    for r in csv.DictReader(f):
        data[int(r['bytes']), int(r['opt']), int(r['process'])].append(int(r['elapsed_ns'])/int(r['reps']))
print('bytes,opt2_ns,opt3_ns,delta_percent')
for n in (32,256,4194304,16777216):
    a,b = [median(median(data[n,i,p]) for p in range(1,6)) for i in (2,3)]
    print(f'{n},{a:.2f},{b:.2f},{100*(b/a-1):.2f}')
