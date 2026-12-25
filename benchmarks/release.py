"""Compare the private library with a trusted local revision on one quiet host."""
import argparse
import csv
import math
from pathlib import Path
import re
import shutil
from statistics import median
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from compare_cache import ROOT, OUTPUT, build_benches, export_baseline, medians

EXPECTED = {  # checked operations, UDP messages, TCP messages
    "header": (500 * 4096, 0, 0),
    "cold": (128, 256, 0),
    "tcp": (128, 128, 128),
    "readers_1": (32768, 0, 0),
    "readers_4": (131072, 0, 0),
    "cold_plus_1ms": (128, 256, 0),
}
PERCENTILES = ("p50_ns", "p95_ns", "p99_ns")


def validate(log):
    rows = list(csv.DictReader(log.splitlines()))
    if sorted(row["workload"] for row in rows) != sorted(EXPECTED):
        raise ValueError("Missing, duplicate or unexpected workload")
    for row in rows:
        counts = tuple(int(row[k]) for k in ("operations", "udp", "tcp"))
        if counts != EXPECTED[row["workload"]]:
            raise ValueError(f"Unexpected work or network traffic: {row}")
        p50, p95, p99 = (float(row[k]) for k in PERCENTILES)
        if not 0 < p50 <= p95 <= p99 or not math.isfinite(p99):
            raise ValueError(f"Invalid percentiles: {row}")
    data = {row["workload"]: row for row in rows}
    if float(data["cold_plus_1ms"]["p50_ns"]) - float(data["cold"]["p50_ns"]) < 500_000:
        raise ValueError("Missed the injected 1 ms slowdown")
    return rows


def check_headers(log):
    # Divan 0.1.21 prints extra rows for nonzero allocation activity.
    if re.search(r"(?:alloc|grow|shrink):", log):
        raise ValueError("Allocation during header workload")
    medians(log, "headers")  # Require all adapters and baseline operations.


def measure(binaries, path):
    log = subprocess.check_output(
        [binaries["headers"], "--bench", "--color", "never",
         "--sample-count", "500", "--sample-size", "4096"], text=True)
    path.with_suffix(".txt").write_text(log)
    check_headers(log)
    log = subprocess.check_output([binaries["recursion"], "--release-check"], text=True)
    path.with_suffix(".csv").write_text(log)
    return validate(log)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", help="trusted local Git revision")
    args = parser.parse_args()
    out = OUTPUT / "release"
    out.mkdir(parents=True, exist_ok=True)
    run = Path(tempfile.mkdtemp(dir=out))
    print("Logs", run, flush=True)
    with tempfile.TemporaryDirectory() as work:
        base = export_baseline(args.baseline, Path(work))
        support = Path("tests/support/mod.rs")
        (base.parent / support).parent.mkdir(parents=True)
        shutil.copyfile(ROOT.parent / support, base.parent / support)
        bins = {label: build_benches(folder, out / label, ["headers", "recursion"])
                for label, folder in [("main", base), ("candidate", ROOT)]}
        results = []
        for n in range(6):
            order = list(bins) if n % 2 else list(reversed(bins))
            for label in order:
                rows = measure(bins[label], run / f"{n}-{label}")
                if n:  # The entire first pair is a warmup.
                    results.extend(dict(round=n, first=order[0], build=label, **row)
                                   for row in rows)
    with (run / "rounds.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=results[0].keys(), lineterminator="\n")
        writer.writeheader()
        writer.writerows(results)
    for name in EXPECTED:
        for label in bins:
            subset = [r for r in results if r["workload"] == name and r["build"] == label]
            p50 = [float(r["p50_ns"]) for r in subset]
            print(name, label, *(median(float(r[k]) for r in subset) for k in PERCENTILES),
                  "p50 range", min(p50), max(p50))


if __name__ == "__main__":
    main()
