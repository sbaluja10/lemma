"""Run both compiler profiles and save raw Divan logs plus per-operation medians."""
import csv
import os
from pathlib import Path
import re
from statistics import median
import subprocess

ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT / "target" / "measurements"
COMMAND = ["cargo", "bench", "--locked", "--bench", "headers"]
READERS = {"lemma", "dns_parser", "domain", "hickory_proto"}
BASELINES = {"parse", "serialize", "encode_flags", "decode_flags", "short_header"}
UNITS = {"ps": 0.001, "ns": 1, "µs": 1000, "us": 1000, "ms": 1e6, "s": 1e9}


def medians(log):
    # Divan 0.1.21 prints a Unicode table. Fail loudly on missing rows.
    batch = int(re.search(r"Headers per batch: (\d+)", log)[1])
    results = {}
    for line in log.splitlines():
        row = re.search(r"─ (\w+) +\d", line)
        if row:
            name = row[1]
            value, unit = line.split("│")[-4].split()
            results[name] = float(value) * UNITS[unit] / (batch if name in READERS else 1)
    if results.keys() != READERS | BASELINES:
        raise ValueError(f"Unexpected Divan output: {results.keys()}")
    return results


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    runs = {"default": [], "thin": []}
    environments = {}
    for profile in runs:
        env = os.environ.copy()
        env["CARGO_PROFILE_BENCH_LTO"] = "false" if profile == "default" else "thin"
        environments[profile] = env
        subprocess.run(COMMAND + ["--no-run"], cwd=ROOT, env=env, check=True)

    for i in range(5):
        order = "--sort" if i % 2 == 0 else "--sortr"
        args = ["--color", "never", "--sample-count", "500", "--sample-size", "4096", order, "name"]
        for profile in runs:
            log = subprocess.check_output(COMMAND + ["--", *args], cwd=ROOT,
                                          env=environments[profile], text=True)
            (OUTPUT / f"{profile}-{i + 1}.txt").write_text(log)
            runs[profile].append(medians(log))

    with (OUTPUT / "summary.csv").open("w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(["profile", "operation", "median_ns", "run1", "run2", "run3", "run4", "run5"])
        for profile, series in runs.items():
            for name in sorted(series[0]):
                times = [run[name] for run in series]
                writer.writerow([profile, name, median(times), *times])
                print(f"{profile:8} {name:16} {median(times):6.3f} ns")


if __name__ == "__main__":
    main()
