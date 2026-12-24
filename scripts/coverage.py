"""Measure source lines reached by Kani and integration tests, independently."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from evidence import inventory, measured, verified_names

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "target" / "coverage"


def fingerprint():
    """Identify the inputs even in an exported source tree without Git."""
    digest = hashlib.sha256()
    for pattern in ("Cargo.toml", "Cargo.lock", "src/**/*.rs", "proofs/**/*.rs",
                    "tests/**/*.rs", "specs/*.md", "scripts/*.py"):
        for path in sorted(ROOT.glob(pattern)):
            digest.update(str(path.relative_to(ROOT)).encode() + b"\0")
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def run(*args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs)


def sources(path, root):
    path = (root / path).resolve()
    if path.is_relative_to(root / "src"):
        return str(path.relative_to(root))
    return None


def integration_coverage(work):
    # Only integration binaries link the normal library without cfg(test).
    # This excludes in-module test bodies from the denominator.
    sysroot = Path(run("rustc", "--print", "sysroot").strip())
    target = run("rustc", "-vV").split("host: ")[1].splitlines()[0]
    tools = Path(os.getenv("LLVM_BIN", sysroot / "lib/rustlib" / target / "bin"))
    if not (tools / "llvm-cov").exists():
        raise SystemExit("Install rustup component llvm-tools-preview or set LLVM_BIN")
    env = dict(os.environ, RUSTFLAGS="-C instrument-coverage",
               LLVM_PROFILE_FILE=str(work / "%p-%m.profraw"))
    build = run("cargo", "test", "--locked", "--test", "*", "--message-format=json",
                "--target-dir", work / "target", env=env, cwd=ROOT)
    bins = []
    for line in build.splitlines():
        if line.startswith("{"):
            item = json.loads(line)
            if item.get("executable") and item["target"]["kind"] == ["test"]:
                bins.extend(["-object", item["executable"]])
    if not bins:
        raise RuntimeError("No integration test binaries")
    profile = work / "tests.profdata"
    run(tools / "llvm-profdata", "merge", "-sparse", *work.glob("*.profraw"), "-o", profile)
    data = run(tools / "llvm-cov", "export", "-format=lcov",
               "-instr-profile", profile, *bins[1:], cwd=ROOT)
    executable, tested = set(), set()
    source = None
    for line in data.splitlines():
        if line.startswith("SF:"):
            source = sources(line[3:], ROOT)
        if source and line.startswith("DA:"):
            number, hits = map(int, line[3:].split(",")[:2])
            executable.add((source, number))
            if hits:
                tested.add((source, number))
    if not executable:
        raise RuntimeError("No executable source lines")
    return executable, tested


def kani_coverage(work):
    covered = set()
    for folder in ("src", "proofs"):
        shutil.copytree(ROOT / folder, work / folder,
                        ignore=lambda path, files: [f for f in files
                            if not f.endswith(".rs") and not (Path(path) / f).is_dir()
                            or f.startswith("kanicov_")])
    completed = {}
    for proof in sorted((work / "proofs").glob("*.rs")):
        print(f"Checking {proof.name}", flush=True)
        log = OUTPUT / (proof.stem + ".log")
        with log.open("w") as output:
            subprocess.run([os.getenv("KANI", "kani"), "-Z", "source-coverage",
                            "--coverage", str(proof.relative_to(work))],
                           cwd=work, stdout=output, stderr=subprocess.STDOUT, check=True)
        for name in verified_names(log.read_text(), proof.name):
            if name in completed:
                raise RuntimeError(f"Repeated verification of {name}")
            completed[name] = proof.name
    expected = len(completed)
    files = list((work / "proofs").glob("kanicov_*/*_kaniraw.json"))
    if not files or len(files) != expected:
        raise RuntimeError(f"Found {len(files)} coverage reports for {expected} harnesses")
    for path in files:
        for file, regions in json.loads(path.read_text())["data"].items():
            source = sources(file, work)
            if not source:
                continue
            for region in regions:
                if region["status"] == "COVERED":
                    start, _ = region["region"]["start"]
                    end, column = region["region"]["end"]
                    covered.update((source, line) for line in range(start, end + int(column > 1)))
    return covered, completed


def check_report(path):
    """Check provenance and inventory consistency without invoking the verifier."""
    report = json.loads(path.read_text())
    if not isinstance(report, dict) or report.get("inputs_sha256") != fingerprint():
        raise ValueError("Stale report or missing fingerprint. Run scripts/coverage.py again.")
    rows, harnesses = inventory()
    expected = measured(rows, harnesses, report["completed"])
    if report["requirements"] != expected or report["harnesses"] != len(harnesses):
        raise ValueError("Report disagrees with the current requirement index")
    files = report["files"]
    modules = [metrics for name, metrics in files.items() if name != "total"]
    if not modules:
        raise ValueError("No source measurements")
    for metrics in modules:
        lines, kani, tests, either = (metrics[k] for k in ("lines", "kani", "integration", "either"))
        if not (0 <= min(kani, tests) <= max(kani, tests) <= either <= min(lines, kani + tests)):
            raise ValueError("Inconsistent line counts")
        missing = metrics["unreached_by_kani"]
        if len(missing) != lines - kani or missing != sorted(set(missing)):
            raise ValueError("Inconsistent list of unreached lines")
    for key in ("lines", "kani", "integration", "either"):
        if sum(m[key] for m in modules) != files["total"][key]:
            raise ValueError(f"Inconsistent total for {key}")
    print(f"Matching inputs and inventory for {len(harnesses)} harnesses. No proofs run.")
    print(report["toolchain"]["kani"])
    print(report["toolchain"]["rustc"])
    print(files["total"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", nargs="?", type=Path, const=OUTPUT / "summary.json",
                        metavar="REPORT", help="check an existing report without running Kani")
    args = parser.parse_args()
    if args.check:
        try:
            check_report(args.check)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            raise SystemExit(f"Invalid coverage report: {exc}") from exc
        return
    OUTPUT.mkdir(parents=True, exist_ok=True)
    (OUTPUT / "summary.json").unlink(missing_ok=True)
    toolchain = {
        "kani": run(os.getenv("KANI", "kani"), "--version").strip(),
        "rustc": run("rustc", "-vV").strip(),
    }
    before = fingerprint()
    rows, harnesses = inventory()
    with tempfile.TemporaryDirectory(dir=OUTPUT) as folder:
        work = Path(folder).resolve()
        lines, tests = integration_coverage(work)
        proofs, completed = kani_coverage(work)
    if before != fingerprint():
        raise RuntimeError("Measurement inputs changed during the run")
    evidence = measured(rows, harnesses, completed)
    report = {"inputs_sha256": before, "harnesses": len(completed),
              "completed": completed, "toolchain": toolchain,
              "requirements": evidence, "files": {}}
    print(f"Requirement evidence ({evidence['total']} rules): "
          f"{evidence['direct']} direct, {evidence['partial']} partial, "
          f"{evidence['open']} open")
    for name in sorted({file for file, _ in lines}) + ["total"]:
        selected = {line for line in lines if name == "total" or line[0] == name}
        metrics = {"lines": len(selected), "kani": len(selected & proofs),
                   "integration": len(selected & tests), "either": len(selected & (proofs | tests))}
        if name != "total":
            metrics["unreached_by_kani"] = sorted(n for _, n in selected - proofs)
        report["files"][name] = metrics
        print(f"{name:24} Kani {metrics['kani']:4}/{len(selected):4} "
              f"({metrics['kani']/len(selected):.1%})  integration {metrics['integration']:4}")
    (OUTPUT / "summary.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
