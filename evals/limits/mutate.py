"""Check the frozen cases against single faults in isolated Rust source copies."""
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
FAULTS = [
    ("work", "checked_sub(1)", "checked_sub(0)"),
    ("query", "self.remaining -= 1;", "self.remaining -= 0;"),
    ("query", "if self.remaining == 0 {", "if key.protocol == Protocol::Tcp {return Ok(());} if self.remaining == 0 {"),
    ("retry", "limit: 1 + max_retries", "limit: 2 + max_retries"),
    ("time", "self.attempt.min(C::remaining(self.end, now))", "self.attempt"),
]


def run():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        shutil.copytree(ROOT / "evals/limits", root / "evals/limits")
        shutil.copytree(ROOT / "src/limits", root / "src/limits")
        shutil.copy(ROOT / "src/name.rs", root / "src")
        shutil.copytree(ROOT / "specs", root / "specs")
        subprocess.run(["sh", "evals/limits/check.sh"], cwd=root, check=True)
        for module, original, change in FAULTS:
            path = root / f"src/limits/{module}.rs"
            clean = path.read_text()
            if clean.count(original) != 1:
                raise ValueError(f"Update mutation for {module}: {original}")
            path.write_text(clean.replace(original, change))
            result = subprocess.run(["sh", "evals/limits/check.sh"], cwd=root,
                                    capture_output=True, text=True)
            path.write_text(clean)
            if result.returncode != 1 or ", event " not in result.stderr:
                raise RuntimeError(f"Expected a trace mismatch for {change}: {result.stderr}")
            print(module, result.stderr.strip().splitlines()[-1])


if __name__ == "__main__":
    run()
