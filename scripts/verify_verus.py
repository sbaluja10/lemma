"""Verify the resolver work loop and negative controls with the standalone Verus CLI."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ENTRY = Path("verification/verus/work.rs")
DRIVER = Path("src/limits/work.rs")
VERUS = os.getenv("VERUS", "verus")


def verify(root):
    result = subprocess.run([VERUS, str(ENTRY)], cwd=root, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return result.returncode, result.stdout


def main():
    global VERUS
    if not shutil.which(VERUS):
        local = ROOT / "target/verus/verus-arm64-macos/verus"
        if "VERUS" in os.environ or not local.is_file():
            raise SystemExit("Set VERUS to the standalone Verus executable.")
        VERUS = str(local)
        if (ROOT / "target/verus/rustup/toolchains").is_dir():
            os.environ["RUSTUP_HOME"] = str(ROOT / "target/verus/rustup")
    VERUS = str(Path(shutil.which(VERUS)).resolve())
    status, log = verify(ROOT)
    print(log, end="")
    if status or "0 errors" not in log:
        raise SystemExit("Production verification failed")
    changes = [
        ("missing debit", "let permit = self.step()?;", "let permit = StepPermit(());",
         "postcondition not satisfied"),
        ("double debit", "let permit = self.step()?;", "self.step()?; let permit = self.step()?;",
         "postcondition not satisfied"),
        ("non-progressing loop", "return Err(Denied::Timeout);", "continue;",
         "decreases not satisfied"),
    ]
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        for file in [ENTRY, DRIVER, Path("src/limits/types.rs")]:
            (root / file).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / file, root / file)
        clean = (ROOT / DRIVER).read_text()
        for name, before, after, expected in changes:
            if clean.count(before) != 1:
                raise SystemExit(f"Update negative control: {name}")
            (root / DRIVER).write_text(clean.replace(before, after))
            status, log = verify(root)
            if status == 0 or expected not in log:
                raise SystemExit(f"Unexpected verification result for {name}\n{log}")
            print(f"Rejected {name} ({expected})")


if __name__ == "__main__":
    main()
