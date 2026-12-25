"""Measure a trusted local revision against the working tree with one cache fixture."""
import argparse
import csv
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from statistics import median

sys.dont_write_bytecode = True
from measure import ROOT, OUTPUT, medians

OUT = OUTPUT / "cache-comparison"


def build_benches(folder, target_dir, suites):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir),
               CARGO_PROFILE_BENCH_LTO="false")
    benches = [arg for name in suites for arg in ("--bench", name)]
    result = subprocess.check_output(
        ["cargo", "bench", "--locked", *benches, "--no-run", "--message-format=json"],
        cwd=folder, env=env, text=True,
    )
    binaries = {item["target"]["name"]: item["executable"]
                for item in map(json.loads, result.splitlines()) if item.get("executable")}
    return {name: binaries[name] for name in suites}


def build(folder, label):
    return build_benches(folder, OUT / label, ["cache"])["cache"]


def export_baseline(revision, folder):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT.parent)
    commit = git("rev-parse", "--verify", "--end-of-options", revision + "^{commit}").decode().strip()
    print("Baseline", commit, flush=True)
    for name in git("ls-tree", "-r", "--name-only", commit, "--", "Cargo.toml", "Cargo.lock", "src").decode().splitlines():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(git("show", f"{commit}:{name}"))
    bench = folder / "benchmarks"
    shutil.copytree(ROOT / "benches", bench / "benches")
    for name in ("Cargo.toml", "Cargo.lock", "build.rs"):
        (bench / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, bench / name)
    # Keep the identical benchmark dependencies while matching the local
    # path package's version on either side of a library version change.
    metadata = subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--no-deps"],
        cwd=folder, text=True)
    version = json.loads(metadata)["packages"][0]["version"]
    lock = bench / "Cargo.lock"
    contents, count = re.subn(r'(?<=name = "lemma"\nversion = ")[^"]+', version, lock.read_text())
    if count != 1:
        raise ValueError("Expected one local lemma package")
    lock.write_text(contents)
    return bench


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", help="trusted local Git revision")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as work:
        before = export_baseline(args.baseline, Path(work))
        binaries = {"before": build(before, "before"), "after": build(ROOT, "after")}
        paired = []
        for i in range(13):
            # Each binary goes first equally often in both workload orders.
            order = list(binaries) if i % 2 else list(reversed(binaries))
            sort = "--sort" if i % 4 < 2 else "--sortr"
            pair = {}
            for label in order:
                log = subprocess.check_output(
                    [binaries[label], "--bench", "--color", "never", "--sample-count", "300",
                     "--sample-size", "1024", sort, "name"], text=True)
                (OUT / f"{label}-{i}.txt").write_text(log)
                pair[label] = medians(log, "cache")
            if i:
                paired.append((order[0], sort, pair))

    with (OUT / "summary.csv").open("w", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(["workload", "round", "first", "order", "before_ns", "after_ns"])
        for name in sorted(paired[0][2]["before"]):
            for i, (first, sort, pair) in enumerate(paired, 1):
                writer.writerow([name, i, first, sort, pair["before"][name], pair["after"][name]])
            print(name, *(median(pair[label][name] for _, _, pair in paired) for label in binaries))


if __name__ == "__main__":
    main()
