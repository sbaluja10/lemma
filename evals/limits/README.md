# Resolution limits acceptance suite

[Requirements](../../specs/resolution-limits.md) · [Interface v1](../../specs/limits-interfaces.md)

Two independent authors supplied expected traces before implementation.
The runner checks their expectations against a separate event ledger.
It also introduces five model faults (free iterations, reset at child entry,
extra retry, free TCP fallback and late send). Each must change an outcome.

```sh
python3 evals/limits/run.py
python3 evals/limits/run.py /path/to/candidate-adapter
```

The first command checks only the suite. The second starts a fresh adapter
per case with a five-second timeout and compares stdout to frozen outcomes.
The adapter must call the candidate Rust components. It receives no expected
outcomes. It must never import the model. Exit nonzero on malformed input.

Run `sh evals/limits/check.sh` for the supplied Rust adapter. It compiles
the production component sources with the test clock. Child and resume
events mark scope only. Resolver integration is checked in the recursive
and hierarchy tests. Run `python3 evals/limits/mutate.py` to check five
faults in temporary Rust copies, leaving the original sources untouched.

## Adapter protocol

The first stdin line contains six decimal values in order, separated by spaces.
They are work, queries, retries, start, timeout and attempt. Parse before
narrowing. The test clock uses unsigned 64-bit milliseconds. Reject negative
inputs and overflow. Each subsequent line is one event. Write exactly one
outcome per event, one per line. End at EOF.

| Event | Meaning | Successful output |
| --- | --- | --- |
| init | Report configuration rejection in invalid cases | invalid |
| time N | Advance fake clock to absolute N | ok |
| step | Authorise one resolver iteration | ok |
| begin | Sample a new exchange window | until N |
| child / resume | Enter or leave nested scope with the same limits | ok |
| issue UDP example.org 1 192.0.2.1 | Reserve a permit for this transport, name, type and IP, class IN | ok |
| send | Consume the outstanding permit with a recording callback | ok |
| drop | Discard it without a refund | ok |
| wait | Check the active window before blocking | ok |

Denials are timeout, work, queries or retries. A send with no outstanding
permit reports spent. Use TCP in place of UDP for stream queries. A trace
can probe an exhausted component more than once. These are component
calls, not full resolver executions. In particular begin sets a time window,
and issue supplies a key. Multiple keys in one window exercise the ledger
directly. A production Attempt binds one immutable endpoint and question.

## Separate release checks

Requirement tags identify scenarios. They do not establish proof coverage.
Before crediting the production resolver, require the following evidence.

- Compile-fail checks for permit reuse, cloning, fabrication and escape past
  the attempt lifetime. Check that a failed send consumes its permit.
- Count messages at loopback UDP and TCP peers. Force truncation and EDNS
  fallback with one, two and three permits. Compare DNS frames to charges.
- Exercise real child and parent paths, warmed probes, coalesced waits and
  cyclic referrals. Instrument each driver iteration independently. Show
  the last paid step can finish and one extra iteration cannot start.
- Inject expiry during receive, TCP partial I/O and cache waits. Inspect
  the control flow for bypasses and document scheduling assumptions.
- Prove the invariants in the specification for arbitrary valid states.
  Review every driver back edge and distinguish bounded traces from an
  inductive argument. Repeat mutation checks on isolated production copies.
- Run existing debug and release tests, full Kani and resolver benchmarks.
  Report regressions and unproved boundaries separately.
