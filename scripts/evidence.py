"""Check the requirement index. Only a complete Kani run provides evidence."""

from collections import Counter
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
RULE = re.compile(r"^(?:\| |- |\[)([A-Z]+-R?\d{2,3})(?=[ .])", re.M)
PROOF = re.compile(r"#\[kani::proof\]\s*(?:#\[[^\n]+\]\s*)*fn\s+(\w+)\s*\(")


def inventory(root=ROOT):
    specs = root / "specs"
    index = specs / "evidence.md"
    expected = set()
    for path in specs.glob("*.md"):
        if path != index:
            expected.update(RULE.findall(path.read_text()))
    if not expected:
        raise ValueError("No numbered requirements found")

    harnesses = {}
    for path in sorted((root / "proofs").glob("*.rs")):
        source = path.read_text()
        names = PROOF.findall(source)
        if not names or len(names) != source.count("#[kani::proof]"):
            raise ValueError(f"Missing or unrecognized harness in {path.name}")
        for name in names:
            if name in harnesses:
                raise ValueError(f"Ambiguous harness name {name}")
            harnesses[name] = path.name

    rows = {}
    for line in index.read_text().splitlines():
        if not RULE.match(line):
            continue
        rule, scope, links, boundary = (c.strip() for c in line.strip("|").split("|"))
        if scope not in ("Direct", "Partial", "Open") or rule in rows or not boundary:
            raise ValueError(f"Invalid or duplicate entry for {rule}")
        names = [] if links == "-" else links.split()
        if (scope == "Open") != (not names) or len(names) != len(set(names)):
            raise ValueError(f"Inconsistent links for {rule}")
        missing = set(names) - harnesses.keys()
        if missing:
            raise ValueError(f"{rule} references unknown harnesses {sorted(missing)}")
        rows[rule] = {"scope": scope, "harnesses": names, "boundary": boundary}
    mismatch = expected.symmetric_difference(rows)
    if mismatch:
        raise ValueError(f"Requirement/index mismatch: {sorted(mismatch)}")
    return rows, harnesses


def verified_names(log, filename):
    """Use only after the verifier exited successfully for this file."""
    # With --jobs, Kani prefixes individual harnesses but not the summary.
    names = [name.split("::")[-1] for name in
             re.findall(r"^(?:Thread [0-9]+: )?Checking harness ([\w:]+)\.\.\.", log, re.M)]
    summary = re.findall(
        r"^Complete - (\d+) successfully verified harness(?:es)?, 0 failures?, (\d+) total\.",
        log, re.M)
    if (not names or len(names) != len(set(names))
            or summary != [(str(len(names)), str(len(names)))]):
        raise ValueError(f"Incomplete or ambiguous verification log for {filename}")
    return names


def measured(rows, harnesses, completed):
    # Include unlinked harnesses in this check too. A filtered run cannot
    # accidentally receive the status of a full suite.
    if completed != harnesses:
        difference = set(completed.items()) ^ set(harnesses.items())
        raise ValueError(f"Run differs from harness inventory: {sorted(difference)}")
    counts = Counter(row["scope"] for row in rows.values())
    linked = {name for row in rows.values() for name in row["harnesses"]}
    return {"total": len(rows), "direct": counts["Direct"],
            "partial": counts["Partial"], "open": counts["Open"],
            "unlinked_harnesses": sorted(harnesses.keys() - linked), "rules": rows}


if __name__ == "__main__":
    rules, declarations = inventory()
    print(f"Index only: {len(rules)} requirements, {len(declarations)} harnesses. No proofs run.")
