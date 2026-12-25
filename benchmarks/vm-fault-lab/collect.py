"""Collect randomized observations on isolated Linux pairs."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import random
import secrets
import argparse
import subprocess as sp
import tempfile

from run import OUT, build


def collect(work, results, index, schedule):
    path = results / f"pair-{index}.log"
    with path.open("wb") as log:
        proc = sp.Popen(["./pair"], cwd=work, stdout=log, stderr=sp.STDOUT,
                        env=dict(os.environ, LAB_ORDER=schedule))
        try:
            for _ in range(600):
                try:
                    proc.wait(timeout=.1)
                    break
                except sp.TimeoutExpired:
                    data = path.read_bytes()
                    if any(t in data for t in (b"LAB_COMPLETE\n", b"panicked at", b"Kernel panic")):
                        break
        finally:
            proc.kill()
            proc.wait()
    lines = path.read_text(errors="replace").splitlines()
    if "LAB_COMPLETE" not in lines or sum(s.startswith("SAMPLE ") for s in lines) != len(schedule):
        raise RuntimeError(f"Invalid run, see {path}")
    print(f"Pair {index} complete", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--challenge", action="store_true")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    results = Path(tempfile.mkdtemp(prefix="blind-", dir=OUT))
    print(results, flush=True)
    seed = secrets.randbits(64)
    rng = random.Random(seed)
    orders = ["".join(rng.sample("012345" * 10, 60)) for _ in range(36)]
    if args.challenge:
        orders = ["".join(rng.sample("567" * 10, 30)) for _ in range(3)]
    (results / "truth.json").write_text(json.dumps(dict(seed=seed, orders=orders)))
    with tempfile.TemporaryDirectory(dir=results) as temp:
        build(Path(temp))
        with ThreadPoolExecutor(max_workers=5) as pool:
            jobs = [pool.submit(collect, temp, results, i, order) for i, order in enumerate(orders)]
            for job in jobs:
                job.result()


if __name__ == "__main__":
    main()
