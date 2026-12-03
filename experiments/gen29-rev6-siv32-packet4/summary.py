import csv
import statistics
import sys
from collections import defaultdict
from pathlib import Path

root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent / "results"
out = csv.writer(sys.stdout, lineterminator="\n")
out.writerow(("series","bytes","operation","packet3_ns","packet4_ns","gcm_ns","aegis_ns","paired_time_reduction_pct","faster_pairs"))
for series in ("a","b"):
    cells = defaultdict(list)
    for version in ("base","new"):
        with (root / f"{series}-{version}.csv").open() as f:
            for row in csv.DictReader(f):
                key = (version, int(row["bytes"]), int(row["op"]), int(row["engine"]), int(row["process"]))
                cells[key].append(float(row["ns"]))
    def medians(version, n, op, engine):
        groups = [cells[version,n,op,engine,p] for p in range(1,9)]
        if any(len(group) != 4 for group in groups):
            raise ValueError("Incomplete timing series")
        return [statistics.median(group) for group in groups]
    for n in (32,64,128,256,512,972,1200,1500):
        for op, label in enumerate(("seal","open","cycle")):
            base = medians("base",n,op,0)
            new = medians("new",n,op,0)
            ratios = [v / u for u,v in zip(base,new)]
            controls = [medians("new",n,op,k) for k in (1,2)]
            times = [round(statistics.median(group),2) for group in [base,new,*controls]]
            out.writerow((series,n,label,*times,round(100*(1-statistics.median(ratios)),2),sum(r<1 for r in ratios)))
