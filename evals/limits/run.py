"""Check frozen scenarios against the specification model or a candidate process."""
import re
import subprocess
import sys
from collections import Counter
from itertools import zip_longest
from pathlib import Path

sys.dont_write_bytecode = True
from query_retry import CASES as NETWORK
from work_time import CASES as DRIVER

DEFAULTS = dict(work=256, queries=64, retries=2, start=0, timeout=8000, attempt=900)
MAX = 2**64 - 1
CASES = NETWORK + DRIVER


def model(c, events, fault=None):
    """Independent event ledger. Recompute usage from history instead of debiting counters."""
    now = c["start"]
    end = now + c["timeout"]
    if (min(c.values()) < 0 or end > MAX or not c["attempt"] or c["retries"] > 2
            or max(c["work"], c["queries"]) > 65535 or c["attempt"] > MAX):
        yield "invalid"
        return
    history = Counter()
    steps = 0
    until = None
    pending = False
    for event in events:
        op, *args = event.split()
        result = "ok"
        if op == "time":
            assert now <= int(args[0]) <= MAX
            now = int(args[0])
        elif op in ("child", "resume"):
            if fault == "reset child":
                history.clear()
                steps = 0
        elif op == "step":
            if now >= end:
                result = "timeout"
            elif steps >= c["work"]:
                result = "work"
            elif fault != "free steps":
                steps += 1
        elif op == "begin":
            if now >= end:
                result = "timeout"
            else:
                until = min(end, now + c["attempt"])
                result = f"until {until}"
        elif op == "issue":
            proto, name, ty, addr = args
            key = (proto, name.lower(), ty, addr)
            if now >= until:
                result = "timeout"
            elif sum(history.values()) >= c["queries"] and not (fault == "free TCP" and proto == "TCP"):
                result = "queries"
            elif history[key] >= 1 + c["retries"] + (fault == "extra retry"):
                result = "retries"
            else:
                assert not pending
                history[key] += 1
                pending = True
        elif op in ("send", "drop"):
            if not pending:
                result = "spent"
            elif op == "send" and now >= until and fault != "late send":
                result = "timeout"
            pending = False
        elif op == "wait":
            if now >= until:
                result = "timeout"
        else:
            raise ValueError(event)
        yield result


def run(command):
    rules = set(re.findall(r"^- ([A-Z]+-\d+) —", (Path(__file__).resolve().parents[2]
                / "specs/resolution-limits.md").read_text(), re.M))
    tags = {tag for _, ids, _, _ in CASES for tag in ids.split()}
    if rules != tags or len(tags) != 19:
        raise ValueError(f"Check requirement tags: {rules ^ tags}")
    faults = {"free steps", "reset child", "extra retry", "free TCP", "late send"}
    for name, _, overrides, trace in CASES:
        if overrides.keys() - DEFAULTS.keys():
            raise ValueError(name)
        config = {**DEFAULTS, **overrides}
        events, expected = map(list, zip(*trace))
        for fault in faults.copy():
            if any(a != b for a, b in zip_longest(model(config, events, fault), expected)):
                faults.remove(fault)
        actual = list(model(config, events))
        if command:
            text = " ".join(map(str, config.values())) + "\n" + "\n".join(events) + "\n"
            actual = subprocess.run(command, input=text, text=True, stdout=subprocess.PIPE,
                                    check=True, timeout=5).stdout.splitlines()
        if actual != expected:
            for i, (got, want) in enumerate(zip(actual, expected)):
                if got != want:
                    sys.exit(f"{name}, event {i+1} ({events[i]}): expected {want}, got {got}")
            sys.exit(f"{name}: expected {len(expected)} outcomes, got {len(actual)}")
    if faults:
        sys.exit(f"Undetected model mutations: {faults}")
    target = "candidate" if command else "model only"
    print(f"{target}: {len(CASES)} cases, {len(tags)} requirement tags, 5 model mutations detected")


if __name__ == "__main__":
    run(sys.argv[1:])
