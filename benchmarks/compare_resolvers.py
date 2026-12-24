"""Two passes of the serial loopback suites. Needs UNBOUND_PREFIX."""
import csv
import io
import itertools
import os
from pathlib import Path
from statistics import median
import subprocess

HERE = Path(__file__).resolve().parent
OUT = HERE / "target" / "resolver-results"
HIERARCHY = {"cold": 128, "same_zone": 256, "hit": 8192}
DIRECT = {"cold_a": 64, "zone_a": 256, "zone_aaaa": 256, "alias": 128,
          "nxdomain": 128, "nodata": 128, "hit_a": 4096, "hit_nx": 1024}
CLIENTS = ["lemma", "lemma_minimised", "hickory"]


def check(rows, suite):
    direct = suite == "direct"
    clients = CLIENTS + (["lemma_edns", "unbound", "unbound_worker",
                          "unbound_worker_full"] if direct else [])
    sizes = DIRECT if direct else HIERARCHY
    remaining = set(itertools.product(range(1, 8 if direct else 10), sizes, clients))
    for row in rows:
        work = row["workload"]
        remaining.remove((int(row["round"]), work, row["library"]))
        n = sizes[work]
        fields = ("a", "aaaa", "ns", "other") if direct else ("root", "bench", "child", "site")
        counts = [int(row[k]) for k in fields]
        packets = sum(counts)
        valid = (int(row["lookups"]) == n and min(counts) >= 0
                 and 0 < int(row["median_ns"]) <= int(row["p95_ns"])
                 and (packets == 0 if work.startswith("hit") else packets >= n))
        if direct:
            valid &= 0 <= int(row["with_opt"]) <= packets
            if work == "cold_a":
                valid &= 0 < int(row["startup_median_ns"]) <= int(row["startup_p95_ns"])
        else:
            valid &= packets == int(row["datagrams"])
            if work == "cold":
                valid &= min(counts[:2 if suite == "one" else 4]) >= n
        if not valid:
            raise ValueError(row)
        row["packets"] = packets
    if remaining:
        raise ValueError(remaining)


def run():
    OUT.mkdir(parents=True, exist_ok=True)
    env = {k: v for k, v in os.environ.items()
           if k not in {"LEMMA_REVERSE", "LEMMA_SMOKE", "LEMMA_DEEP", "LEMMA_READERS"}}
    cmd = ["cargo", "bench", "--locked", "--features", "unbound"]
    subprocess.run(cmd + ["--bench", "recursion", "--bench", "resolvers", "--no-run"],
                   env=env, cwd=HERE, check=True)
    suites = ["one", "three", "direct"]
    for order in ("forward", "reverse"):
        if order == "reverse":
            env["LEMMA_REVERSE"] = "1"
            suites.reverse()
        for suite in suites:
            bench = "resolvers" if suite == "direct" else "recursion"
            output = subprocess.check_output(
                cmd + ["--bench", bench], cwd=HERE, text=True,
                env=dict(env, LEMMA_DEEP="1") if suite == "three" else env)
            rows = list(csv.DictReader(io.StringIO(output)))
            check(rows, suite)
            (OUT / f"{suite}-{order}.csv").write_text(output)
            for key, group in itertools.groupby(
                    sorted(rows, key=pair), key=pair):
                samples = list(group)
                values = [median(int(r[k]) for r in samples)
                          for k in ("median_ns", "p95_ns")]
                traffic = sorted({r["packets"] / int(r["lookups"]) for r in samples})
                print(order, suite, *key, *values, traffic, flush=True)


def pair(row):
    return row["workload"], row["library"]


if __name__ == "__main__":
    run()
