"""Run Kani and publish scope counts only after a complete successful run."""

from concurrent.futures import ThreadPoolExecutor
import argparse
import json
from collections import Counter
from functools import partial
import os
from pathlib import Path
import subprocess
import sys

from evidence import ROOT, inventory, measured, verified_names

# These SAT instances need the runner's memory to themselves.
SERIAL = {"machine.rs", "negative.rs", "query_wire.rs", "rdata_writer.rs",
          "referral.rs", "transport.rs"}


def verify(filename, *, jobs=1):
    print(f"Verifying {filename}", flush=True)
    command = [os.getenv("KANI", "kani"), f"proofs/{filename}", "--output-format", "terse"]
    if jobs > 1:
        command.extend(["--jobs", str(jobs)])
    result = subprocess.run(
        command,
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


# Balance whole files using Actions runs 51851989362, 51852852629 and 51852912104.
# Keep the two halves of each long suite on different runners.
GROUPS = {
    "compression": ("compression.rs",),
    "negative": ("negative.rs",),
    "response": ("response.rs",),
    "transport": ("transport.rs", "edns.rs"),
    "queries": ("query_wire.rs",),
    "writer": ("rdata_writer.rs", "rdata.rs", "message.rs"),
    "wire": ("header.rs", "encoding.rs"),
    "answers": ("answer.rs",),
    "delegation": ("referral.rs", "minimise.rs", "routes.rs"),
    "names": ("name.rs", "suffix.rs", "name_limits.rs"),
    "records": ("records.rs", "srv.rs"),
    "resolution": ("resolution.rs", "cache.rs", "cache_key.rs", "hash_input.rs"),
    "iteration": ("iteration.rs", "dname.rs"),
    "machine": ("machine.rs", "shared_work.rs"),
}


def partition(harnesses):
    files = set(harnesses.values())
    groups = {}
    for group, members in GROUPS.items():
        for filename in members:
            files.remove(filename)  # Reject stale or duplicate assignments.
        groups[group] = members
    if files:
        groups["other"] = sorted(files)
    return groups


def run_files(harnesses, workers, *, harness_jobs=1):
    if workers > 1 and harness_jobs > 1:
        raise ValueError("Parallelize files or harnesses, never both")
    files = sorted(set(harnesses.values()))
    results = {file: verify(file) for file in files if file in SERIAL}
    parallel = [file for file in files if file not in SERIAL]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results.update(zip(parallel, pool.map(partial(verify, jobs=harness_jobs), parallel)))

    completed = {}
    for file, names in results.items():
        for name in names:
            if name in completed:
                raise ValueError(f"Repeated verification of {name}")
            completed[name] = file
    if completed != harnesses:
        raise ValueError(f"Incomplete proof run: {set(completed.items()) ^ set(harnesses.items())}")
    return completed


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--plan", action="store_true")
    mode.add_argument("--shard")
    args = parser.parse_args()
    rules, harnesses = inventory()
    if args.plan:
        if path := os.getenv("GITHUB_STEP_SUMMARY"):
            counts = Counter(row["scope"] for row in rules.values())
            with Path(path).open("a") as output:
                output.write(f"Index only: {len(harnesses)} harnesses, {len(rules)} requirements "
                             f"({counts['Direct']} direct, {counts['Partial']} partial, "
                             f"{counts['Open']} open). These grades describe proof scope, "
                             "not overall correctness or proof completion.\n")
        print(json.dumps(list(partition(harnesses))))
        return
    workers = 2 if os.getenv("GITHUB_ACTIONS") == "true" else 1
    if args.shard is not None:
        files = partition(harnesses)[args.shard]
        expected = {name: f for name, f in harnesses.items() if f in files}
        run_files(expected, 1, harness_jobs=workers)
        print(f"Shard {args.shard} passed {len(expected)} harnesses")
        return
    evidence = measured(rules, harnesses, run_files(harnesses, workers))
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
