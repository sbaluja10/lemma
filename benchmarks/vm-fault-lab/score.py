"""Score the label-blind classifier and optionally replay Lemma scope findings."""
from collections import Counter
import csv
import json
from pathlib import Path
import random
import statistics
import subprocess as sp
import sys
import tempfile

HERE = Path(__file__).resolve().parent
LABELS = ["dns", "ports", "snat", "loss", "policy", "healthy", "loss", "policy"]


def records(folder):
    samples = []
    for path in sorted(folder.glob("pair-*.log")):
        pair = int(path.stem.split("-")[1])
        lines = path.read_text().splitlines()
        if lines.count("LAB_COMPLETE") != 1:
            raise ValueError(f"Incomplete run {pair}")
        count = 0
        for line in lines:
            if line.startswith("SAMPLE "):
                _, dns, tcp, udp, elapsed = line.split()
                samples.append((pair, count, dns, tcp, udp, int(elapsed)))
                count += 1
    random.SystemRandom().shuffle(samples)
    return samples


def inference(command, samples, cwd):
    payload = "".join(" ".join(row[2:5]) + "\n" for row in samples)
    answers = sp.run(command, input=payload, text=True, cwd=cwd, check=True,
                     stdout=sp.PIPE).stdout.splitlines()
    if len(answers) != len(samples):
        raise ValueError("Prediction count mismatch")
    return answers


def evaluate(folder, source=None):
    samples = records(folder)
    with tempfile.TemporaryDirectory() as tmp:
        predictions = inference([sys.executable, HERE / "classify.py"], samples, tmp)
        baseline = ["skipped"] * len(samples)
        if source:
            for name in ("egress.rs", "diagnosis.rs"):
                (Path(tmp) / name).write_bytes((source / name).read_bytes())
            (Path(tmp) / "baseline.rs").write_bytes((HERE / "baseline.rs").read_bytes())
            sp.run(["rustc", "--edition=2021", "-Adead_code", "baseline.rs"], cwd=tmp, check=True)
            baseline = inference(["./baseline"], samples, tmp)

    orders = json.loads((folder / "truth.json").read_text())["orders"]
    truth = {(i, j): LABELS[int(code)] for i, order in enumerate(orders)
             for j, code in enumerate(order)}
    if not truth or len(samples) != len(truth) or {r[:2] for r in samples} != truth.keys():
        raise ValueError("Missing or duplicate case")
    rows = sorted([(*r, truth[r[:2]], p, b) for r, p, b in zip(samples, predictions, baseline)])
    with (folder / "scores.csv").open("w", newline="") as output:
        writer = csv.writer(output)
        writer.writerow("pair case dns tcp udp elapsed_us actual predicted scope".split())
        writer.writerows(rows)
    for label in sorted(set(truth.values())):
        group = [r for r in rows if r[6] == label]
        print(label, "predictions", dict(Counter(r[7] for r in group)),
              "median probe us", statistics.median(r[5] for r in group))
    print("scope", dict(Counter(r[8] for r in rows)))
    return rows


if __name__ == "__main__":
    evaluate(*map(Path, sys.argv[1:]))
