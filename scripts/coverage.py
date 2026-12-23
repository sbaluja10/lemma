"""Measure source lines reached by Kani and integration tests, independently."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "target" / "coverage"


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
    expected = 0
    for proof in sorted((work / "proofs").glob("*.rs")):
        print(f"Checking {proof.name}", flush=True)
        log = OUTPUT / (proof.stem + ".log")
        with log.open("w") as output:
            subprocess.run([os.getenv("KANI", "kani"), "-Z", "source-coverage",
                            "--coverage", str(proof.relative_to(work))],
                           cwd=work, stdout=output, stderr=subprocess.STDOUT, check=True)
        summary = re.search(r"Complete - (\d+) successfully verified harnesses?,", log.read_text())
        if not summary or not int(summary[1]):
            raise RuntimeError(f"Missing successful harness summary for {proof.name}")
        expected += int(summary[1])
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
    return covered, len(files)


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    (OUTPUT / "summary.json").unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(dir=OUTPUT) as folder:
        work = Path(folder).resolve()
        lines, tests = integration_coverage(work)
        proofs, count = kani_coverage(work)
        for path in (work / "src").rglob("*.rs"):
            if path.read_bytes() != (ROOT / path.relative_to(work)).read_bytes():
                raise RuntimeError("Source changed during measurement")
    report = {"harnesses": count, "files": {}}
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
