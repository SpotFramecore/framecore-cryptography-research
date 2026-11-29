import csv
import sys
from collections import defaultdict
from statistics import median

groups = defaultdict(dict)
with open(sys.argv[1], newline="") as source:
    for row in csv.DictReader(source):
        size, pid, rnd = (int(row[k]) for k in ("MiB", "process", "round"))
        key = (size, row["contract"], row["engine"], pid)
        if rnd in groups[key]:
            raise ValueError("Duplicate timing")
        groups[key][rnd] = int(row["elapsed_ns"]) / int(row["reps"]) / 1e6

print("MiB,contract,FCR_ms,AEGIS_256X4_ms,AEGIS_time_over_FCR_time,FCR_paired_wins_out_of_5")
for size in (4, 16):
    for contract in ("copy", "exchange"):
        samples = []
        for engine in ("FCR", "AEGIS-256X4"):
            values = []
            for pid in range(1, 6):
                rounds = groups.pop((size, contract, engine, pid))
                if set(rounds) != set(range(1, 9)):
                    raise ValueError("Missing or unexpected round")
                values.append(median(rounds.values()))
            samples.append(values)
        fcr, aes = map(median, samples)
        wins = sum(x < y for x, y in zip(*samples))
        print(f"{size},{contract},{fcr:.6f},{aes:.6f},{aes/fcr:.4f},{wins}")
if groups:
    raise ValueError("Unexpected timing group")
