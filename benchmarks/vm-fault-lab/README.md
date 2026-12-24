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

## Blind evaluation

From this directory run `python3 collect.py` for 36 isolated pairs, five
pairs at a time. Each runs ten random permutations' worth of six cases
shuffled together (60 observations). The five injections above and healthy
controls each occur 360 times. Run `python3 collect.py --challenge` for three
additional pairs with ten each of 30% netem loss, a UDP 8001 firewall drop,
and healthy controls per pair. The runner prints a unique results directory.
It saves a seed, the exact schedules in truth.json, and each pair's raw log.
Allow several minutes and roughly 4 GiB guest memory for the main run.
Every injection retains baseline and recovery checks. The measured
observation has no expected-outcome assertion.

Run `python3 score.py RESULTS [LEMMA_SOURCE]` on each directory. The optional
source is a trusted local directory containing egress.rs and diagnosis.rs
from the sandbox egress branch. The scorer compiles those modules for the
host to replay each independent observation with a fresh Diagnoser, one
sandbox, one host and three destination IDs. Each non-success is reported
to the engine. The adapter treats DNS errors as resolution failures, TCP
errors as connect failures and UDP permission errors as write failures
(other UDP errors as reads). Those stages are approximations. Scope findings
are reported separately because the current engine does not assign these
five cause labels. No deployment or customer traffic is involved.

Every observation launches the same DNS, TCP and UDP checks in parallel.
Only three outcome tokens per shuffled observation reach either predictor
over stdin. IDs, timing, schedules, injection logs and outcomes of recovery
checks are excluded. The scorer joins labels after inference and rejects
incomplete runs. The lab rules in classify.py are a separate closed-set
prototype built from the initial fixed trials. They use no training step.
Run `python3 -B -m unittest test_blind` for separation and alignment checks.

In scores.csv, exact fault accuracy counts unknowns and healthy predictions
as misses on injected cases. A false alarm is any fault label on a healthy
control. Report unknowns separately. The elapsed_us field measures all three
probes to completion, excluding injection, setup and offline scoring.
Labels describe configured conditions, so a short probe can miss partial
loss entirely. Random order does not establish accuracy on new fault
mechanisms, networks or kernels. Never use these guesses for remediation.
