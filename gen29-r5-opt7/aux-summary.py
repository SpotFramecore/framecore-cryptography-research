import csv
import sys
from pathlib import Path
from statistics import median

d = Path(sys.argv[1])
with (d / "random.csv").open() as f:
    rows = list(csv.DictReader(f))
assert len(rows) == 200
print("bytes,batch,syscall_ns,libc_ns")
for size in ("32", "256"):
    for count in ("1", "8"):
        medians = []
        for mode in ("0", "1"):
            processes = []
            for p in range(1, 6):
                cell = [r for r in rows if (r["bytes"], r["count"], r["libc"], r["process"])
                        == (size, count, mode, str(p))]
                assert sorted(int(r["round"]) for r in cell) == list(range(1, 6))
                processes.append(median(float(r["ns"]) for r in cell))
            medians.append(median(processes))
        print(size, count, *(round(x, 1) for x in medians), sep=",")
with (d / "profile.csv").open() as f:
    rows = list(csv.DictReader(f))
for op in ("forward_body", "inverse_body", "trailer"):
    cell = [int(r["ns"]) for r in rows if r["component"] == op]
    assert len(cell) == 7
    print(op, round(median(cell)/1e6, 3), "ms", file=sys.stderr)
