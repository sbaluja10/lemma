"""Run both compiler profiles and save raw Divan logs plus per-operation medians."""
import argparse
import csv
import os
from pathlib import Path
import re
from statistics import median
import subprocess

ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT / "target" / "measurements"
NAME_CASES = {"encode_labels", "write_compressed", "reject_cycle"}
NAME_CASES.update(f"{prefix}{case}_{lib}" for prefix in ("", "native_")
                  for case in ("plain", "compressed")
                  for lib in ("lemma", "domain", "hickory"))
READERS = {"lemma", "dns_parser", "domain", "hickory_proto"}
BASELINES = {"parse", "serialize", "encode_flags", "decode_flags", "short_header"}
UNITS = {"ps": 0.001, "ns": 1, "µs": 1000, "us": 1000, "ms": 1e6, "s": 1e9}


def medians(log, suite):
    # Divan 0.1.21 prints a Unicode table. Fail loudly on missing rows.
    batch = int(re.search(r"Headers per batch: (\d+)", log)[1]) if suite == "headers" else 1
    results = {}
    for line in log.splitlines():
        row = re.search(r"─ (\w+) +\d", line)
        if row:
            name = row[1]
            value, unit = line.split("│")[-4].split()
            results[name] = float(value) * UNITS[unit] / (batch if name in READERS else 1)
    expected = {
        "headers": READERS | BASELINES,
        "names": NAME_CASES,
        "cache": {"one_type_hit", "two_type_hit", "mixed_case_hit", "maximum_hit",
                  "root_hit", "uncached_one", "replace_one", "replace_four", "replace_twelve"},
        "messages": {"first_a_lemma", "first_a_domain", "first_a_hickory"},
    }[suite]
    if results.keys() != expected:
        raise ValueError(f"Unexpected Divan output: {results.keys()}")
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("suite", choices=["headers", "names", "messages", "cache"], nargs="?", default="headers")
    suite = parser.parse_args().suite
    output = OUTPUT if suite == "headers" else OUTPUT / suite
    output.mkdir(parents=True, exist_ok=True)
    command = ["cargo", "bench", "--locked", "--bench", suite]
    runs = {"default": [], "thin": []}
    environments = {}
    for profile in runs:
        env = os.environ.copy()
        env["CARGO_PROFILE_BENCH_LTO"] = "false" if profile == "default" else "thin"
        environments[profile] = env
        subprocess.run(command + ["--no-run"], cwd=ROOT, env=env, check=True)

    for i in range(5):
        order = "--sort" if i % 2 == 0 else "--sortr"
        args = ["--color", "never", "--sample-count", "500", "--sample-size", "4096", order, "name"]
        for profile in runs:
            log = subprocess.check_output(command + ["--", *args], cwd=ROOT,
                                          env=environments[profile], text=True)
            (output / f"{profile}-{i + 1}.txt").write_text(log)
            runs[profile].append(medians(log, suite))

    with (output / "summary.csv").open("w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(["profile", "operation", "median_ns", "run1", "run2", "run3", "run4", "run5"])
        for profile, series in runs.items():
            for name in sorted(series[0]):
                times = [run[name] for run in series]
                writer.writerow([profile, name, median(times), *times])
                print(f"{profile:8} {name:16} {median(times):6.3f} ns")


if __name__ == "__main__":
    main()
