"""Run Kani and publish scope counts only after a complete successful run."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import subprocess
import sys

from evidence import ROOT, inventory, measured, verified_names

# These SAT instances need the runner's memory to themselves.
SERIAL = {"machine.rs", "rdata_writer.rs", "referral.rs", "transport.rs"}


def verify(filename):
    print(f"Verifying {filename}", flush=True)
    result = subprocess.run(
        [os.getenv("KANI", "kani"), f"proofs/{filename}", "--output-format", "terse"],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    # Keep each file's output together when two workers are active.
    print(result.stdout, flush=True)
    if result.returncode:
        print(f"Kani failed for {filename} (exit {result.returncode})", file=sys.stderr)
        return []
    try:
        return verified_names(result.stdout, filename)
    except ValueError as error:
        print(error, file=sys.stderr)
        return []


def run_suite(rules, harnesses, workers):
    files = sorted(set(harnesses.values()))
    results = {file: verify(file) for file in files if file in SERIAL}
    parallel = [file for file in files if file not in SERIAL]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results.update(zip(parallel, pool.map(verify, parallel)))

    completed = {}
    for file, names in results.items():
        for name in names:
            if name in completed:
                raise ValueError(f"Repeated verification of {name}")
            completed[name] = file
    return measured(rules, harnesses, completed)


def main():
    rules, harnesses = inventory()
    workers = 2 if os.getenv("GITHUB_ACTIONS") == "true" else 1
    evidence = run_suite(rules, harnesses, workers)
    summary = (
        f"### Kani passed all {len(harnesses)} harnesses\n\n"
        f"Of {evidence['total']} indexed requirements, {evidence['direct']} have direct "
        f"evidence, {evidence['partial']} have partial evidence and {evidence['open']} "
        "have no linked proof.\n\n"
        "The scope grades are reviewed in `specs/evidence.md`. Partial evidence can "
        "cover a single bounded case. These counts do not measure overall correctness.\n"
    )
    print(summary)
    if path := os.getenv("GITHUB_STEP_SUMMARY"):
        with Path(path).open("a") as output:
            output.write(summary)


if __name__ == "__main__":
    main()
