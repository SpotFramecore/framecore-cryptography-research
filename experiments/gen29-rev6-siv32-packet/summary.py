import csv
import sys
from statistics import median

engines = ["Opt7", "SIV32", "SIV32-packet8", "AES-256-GCM", "AEGIS-256X4", "AES-256-GCM-SIV"]
sizes = [32, 64, 128, 256, 512, 972, 1200, 1500]
with open(sys.argv[1]) as source:
    rows = list(csv.DictReader(source))
if len(rows) != len(sizes) * len(engines) * 25:
    raise ValueError("Incomplete or duplicated series")
writer = csv.writer(sys.stdout, lineterminator="\n")
writer.writerow(["bytes", *engines])
for size in sizes:
    values = []
    for engine in engines:
        processes = []
        for pid in range(1, 6):
            cell = [r for r in rows if (r["bytes"], r["engine"], r["process"]) ==
                    (str(size), engine, str(pid))]
            if sorted(int(r["round"]) for r in cell) != list(range(1, 6)):
                raise ValueError("Incomplete or duplicated rounds")
            processes.append(median(float(r["ns"]) for r in cell))
        values.append(round(median(processes), 1))
    writer.writerow([size, *values])
