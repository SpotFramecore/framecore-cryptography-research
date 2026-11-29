"""Summary of rev5/runs in the method of opt4/summary.py: the median of five rounds in each process, then the
median over the five processes; wins = processes in which Rev5 was faster."""
from collections import defaultdict
from pathlib import Path
from statistics import median
import csv

base = Path(__file__).parent
print("series,bytes,operation,rev5_ns,reader_ns,aes_ns,rev5_over_reader,aes_over_reader,wins_vs_rev5,wins_vs_aes")
for group in ("t1", "budget", "aad"):
    samples = defaultdict(lambda: defaultdict(list))
    for path in sorted((base / "runs").glob(group + "-*.csv")):
        run = defaultdict(list)
        for row in csv.DictReader(path.open()):
            run[int(row["bytes"]), row["mode"], row["engine"]].append(float(row["ns_per_record"]))
        for (n, mode, engine), values in run.items():
            assert len(values) == 5
            samples[n, mode][engine].append(median(values))
    for (n, op), series in samples.items():
        old, new, aes = (series[k] for k in ("Rev5", "Reader", "AES"))
        assert len(old) == len(new) == len(aes) == 5
        a, b, g = (median(v) for v in (old, new, aes))
        print(group, n, op, round(a, 1), round(b, 1), round(g, 1), round(a / b, 3), round(g / b, 3),
              sum(x < y for x, y in zip(new, old)), sum(x < y for x, y in zip(new, aes)), sep=",")
