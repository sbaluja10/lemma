"""Build and run the private two-guest fault lab on Apple Silicon."""
import csv
import gzip
import hashlib
from pathlib import Path
import shutil
import subprocess as sp
import tempfile
import zlib

HERE = Path(__file__).resolve().parent
OUT = HERE.parents[1] / "target" / "vm-fault-lab"


def build(work):
    cache = OUT / "packages"
    cache.mkdir(exist_ok=True)
    root = work / "root"
    root.mkdir()
    for line in (HERE / "packages.sha256").read_text().splitlines():
        digest, name = line.split()
        apk = cache / name
        if not apk.exists():
            url = "https://dl-cdn.alpinelinux.org/alpine/v3.25/main/aarch64/" + name
            sp.run(["curl", "-fsSL", "--retry", "2", url, "-o", apk], check=True)
        if hashlib.sha256(apk.read_bytes()).hexdigest() != digest:
            raise ValueError(f"Bad digest for {apk}")
        sp.run(["tar", "xf", apk, "-C", root], check=True)

    kernel = (root / "boot/vmlinuz-virt").read_bytes()
    image = zlib.decompress(kernel[kernel.index(b"\x1f\x8b\x08"):], 31)
    (work / "Image").write_bytes(image)
    shutil.rmtree(root / "boot")
    modules = next((root / "lib/modules").glob("*-virt"))
    deps = {}
    for line in (modules / "modules.dep").read_text().splitlines():
        path, needs = line.split(":")
        deps[Path(path).name.split(".")[0]] = (path, needs.split())
    loaded = []

    def load(name):
        path, needs = deps[name]
        if name in loaded:
            return
        for need in needs:
            load(Path(need).name.split(".")[0])
        (root / name).write_bytes(gzip.decompress((modules / path).read_bytes()))
        loaded.append(name)

    for name in ("virtio_net sch_netem nf_tables nft_compat nft_chain_nat "
                 "nft_nat xt_nat xt_tcpudp").split():
        load(name)
    shutil.rmtree(root / "lib/modules")
    (root / "modules").write_text("".join(name + "\n" for name in loaded))
    for folder in ("dev", "proc", "sys", "tmp", "run", "etc"):
        (root / folder).mkdir(exist_ok=True)
    (root / "bin/busybox").symlink_to("busybox.static")
    (root / "bin/sh").symlink_to("busybox")
    shutil.copy(HERE / "init", root / "init")
    (root / "init").chmod(0o755)
    sp.run(["rustc", "--edition=2021", "-O", "--target", "aarch64-unknown-linux-musl",
            "-C", "linker=rust-lld", HERE / "probe.rs", "-o", root / "probe"], check=True)
    with (work / "guest.gz").open("wb") as out:
        sp.run(["bash", "-o", "pipefail", "-c", "find . | cpio -o -H newc | gzip -1"],
               cwd=root, stdout=out, check=True)
    sp.run(["swiftc", HERE / "pair.swift", "-o", work / "pair"], check=True)
    sp.run(["codesign", "-s", "-", "--entitlements", HERE / "entitlement.plist",
            work / "pair"], check=True)


def trial(work, index):
    log = work / f"trial-{index}.log"
    with log.open("wb") as out:
        vm = sp.Popen(["./pair"], cwd=work, stdout=out, stderr=sp.STDOUT)
        try:
            for _ in range(300):
                try:
                    vm.wait(timeout=.1)
                    break
                except sp.TimeoutExpired:
                    if any(token in log.read_bytes() for token in (b"LAB_COMPLETE\n", b"panicked at", b"Kernel panic")):
                        break
        finally:
            vm.kill()
            vm.wait()
    log = log.replace(work.parent / log.name)
    data = log.read_text(errors="replace")
    print(data, flush=True)
    if "LAB_COMPLETE" not in data.splitlines():
        raise RuntimeError(f"Trial failed or timed out, see {log}")


    rows = [line.split(" ", 4)[1:] for line in data.splitlines() if line.startswith("OBS ")]
    expected = [(fault, phase) for fault in ("dns", "ports", "snat", "loss", "policy")
                for phase in ("before", "fault", "after")]
    if [(row[0], row[1]) for row in rows] != expected:
        raise RuntimeError("Incomplete or unexpected observation sequence")
    return [[index, *row] for row in rows]


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    results = Path(tempfile.mkdtemp(prefix="results-", dir=OUT))
    print(results, flush=True)
    with tempfile.TemporaryDirectory(dir=results) as temp:
        build(Path(temp))
        rows = []
        for index in range(3):
            rows.extend(trial(Path(temp), index))
    with (results / "observations.csv").open("w", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(["trial", "injection", "phase", "elapsed_us", "result"])
        writer.writerows(rows)
