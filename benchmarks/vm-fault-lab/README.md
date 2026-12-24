# Isolated network fault lab

Run `python3 benchmarks/vm-fault-lab/run.py` from the repository root on an
Apple Silicon Mac with virtualization enabled, Xcode command line tools,
Python 3.9+ and Rust with the aarch64-unknown-linux-musl target. The first
build downloads pinned Alpine 3.25 packages and checks SHA-256 before
extraction. The cache and each run's logs and observations.csv are under
target/vm-fault-lab. Package builds can disappear from Alpine mirrors.
Keep the local package cache for repeat runs.

Each trial boots two diskless Linux guests (one vCPU and 384 MiB each)
linked by a private datagram socket. Neither has an external interface.
The Rust probe runs as guest PID 1. Do not run it on the host. Guest network
changes disappear when the launcher exits. The host enforces a 30-second
trial limit and shuts down the pair after completion or failure.

Three fresh pairs each perform five before, fault and recovery checks.
The runner fails on unexpected outcomes or incomplete logs.

| Injection | Expected evidence on this kernel |
| --- | --- |
| DNS outage | Drop outbound UDP 53. The musl lookup fails while direct TCP succeeds. The fixture only answers fixed lab.test A and AAAA questions. |
| TCP port exhaustion | Restrict the guest ephemeral range to eight ports and bind them all. Connect returns EADDRNOTAVAIL. |
| Source NAT exhaustion | The peer observes four distinct translated UDP ports. A fifth mapping returns EPERM while an existing mapping still works. Remove SNAT for recovery. |
| Packet loss | Linux netem discards all outbound packets. UDP receive times out. The queue counters are logged. |
| Policy conflict | A TCP DROP rule precedes an ACCEPT rule for the same port. TCP times out while UDP works. Removing DROP restores TCP. |

These results label controlled faults for future diagnostic tests. Keep
injection labels hidden from classifiers. The trials use a fixed order and
one kernel. They do not measure Lemma classification accuracy or reproduce
a specific cloud provider's architecture. No resolver code is changed.
