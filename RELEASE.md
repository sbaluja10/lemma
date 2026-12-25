# Lemma 1.0.0

This is a source release candidate for the blocking Rust library. It stays
unpublished (`publish = false`). No registry upload, Git tag, license choice,
daemon or deployment is part of this release.

## Contract

- The supported build uses Rust 1.100.1, edition 2021, on
  `aarch64-apple-darwin` (macOS 27.2.1) and `x86_64-unknown-linux-gnu`
  (Ubuntu 24.04). Run the same [library checks](scripts/check-library.sh)
  locally on macOS and in the Linux PR job. Earlier compilers and other
  targets have no support commitment.
- Use the [Cargo compatibility guidelines](https://doc.rust-lang.org/cargo/reference/semver.html)
  for the public Rust API, including the codec, transport traits, resolver,
  egress and diagnosis modules. Breaking changes require a new major
  version. Compatible additions use a minor version and compatible fixes
  a patch. Examples, benchmarks, proof harnesses and private modules are
  outside that contract.
- When migrating from older 0.1 snapshots, see [resolution limits](README.md#resolution-limits).
  The public API and defaults are unchanged from `d7a1a80`.
  A [regression](tests/recursive.rs) checks the default budgets, timeouts,
  port, cache size, policy switches and the resolver's Send + Sync bounds.
- [RFC 1034 §5.3.3](https://www.rfc-editor.org/rfc/rfc1034.html#section-5.3.3)
  describes the iterative search, caching, referrals and alias handling.
  The numerical [limits](specs/resolution-limits.md), support matrix
  and acceptance criteria here are local policy.
- The library uses blocking UDP and TCP. There is no DNSSEC validation,
  encrypted transport or listening service. EDNS and QNAME minimisation
  are opt-in. Custom transports must honour each issued permit and
  deadline. A work bound assumes each transition returns. No proof covers
  OS scheduling, all network I/O or enforcement outside the process.

## Candidate checklist

Use a clean revision, the checked-in lockfiles, Python 3.9+, Rust with
rustfmt, Clippy and llvm-tools-preview, Kani 0.69.0 and
[Verus 0.2026.12.20.7c69201](https://github.com/verus-lang/verus/releases/tag/release/0.2026.12.20.7c69201).
Run from the repository root.

1. Check version, public signatures, default behaviour and changes to
   both lockfiles against the last accepted revision. Inspect the resolved
   dependency tree, license declarations and applicable notices before
   considering any redistribution.

   ```sh
   rustc -vV
   cargo tree --locked
   cargo metadata --locked --format-version 1
   cargo metadata --locked --manifest-path benchmarks/Cargo.toml --format-version 1
   ```

   The only direct dependency is getrandom 0.3.4. On the two hosts it
   resolves with cfg-if 1.0.5 and libc 0.2.192. All three declare MIT OR
   Apache-2.0. The lock also contains r-efi 5.3.0, wasip2 1.0.4+wasi-0.2.12
   and wit-bindgen 0.57.1 for other targets. The separate benchmark
   graph has 161 third-party packages across all targets, each with
   license metadata. Lemma has no chosen license. This inventory provides no
   redistribution clearance.

2. Require locked debug and release tests, examples, rustdoc, formatting,
   lint, limits fixtures, mutation controls and the loopback smoke run
   on both systems.
   Any incorrect answer, failure or unexpected upstream message fails
   the run. No public DNS service is needed.

   ```sh
   sh scripts/check-library.sh
   ```

3. Validate the index and run the complete proof suite. Generate a new
   coverage report for this candidate. Save the report and logs with the
   exact revision. Check its fingerprint again after any revision change.
   The final command alone neither runs proofs nor authenticates a report.

   ```sh
   python3 scripts/evidence.py
   python3 scripts/verify_verus.py
   bash scripts/verify.sh
   python3 scripts/coverage.py
   python3 scripts/coverage.py --check
   ```

4. Run the [paired benchmark](benchmarks/v1.md) on one quiet host. Keep
   the raw rounds. Require zero observed header allocations and detection
   of the deliberate delay. Investigate regressions before claiming an
   improvement. Elapsed times are advisory.
5. Resolve review discussions and require a clean independent review of
   the final head, the Linux library job and the full Kani checks. A
   documentation-only skip cannot supply candidate proof evidence.

## Verification scope

The [1.0.0 coverage report](benchmarks/v1-coverage.json) records all 163
Kani harnesses passing on macOS with Kani 0.69.0 and CBMC 6.11.0.
Of 3,118 executable source lines in the instrumented build, the harnesses
reached 1,841 and integration tests reached 2,831. Their union reached
2,968. Check the saved inventory and input fingerprint at this revision
with `python3 scripts/coverage.py --check benchmarks/v1-coverage.json`.

The [evidence index](specs/evidence.md) lists each rule, assertion and
boundary. These grades describe the property checked.

| Grade | Rules | Boundary |
| --- | --- | --- |
| Direct (7) | HDR-R02, HDR-R03, HDR-R05, MSG-003, RES-06, ED-01, WRK-03 | Full domains at the stated header, cardinality, question type, query encoder or work-counter interface. |
| Partial (69) | Remaining indexed rules, including RES-05, QRY-05 and END-01 | Selected bounds, helper decisions or assumptions at call sites. The [shared budget audit](specs/resolution-limits.md#shared-query-accounting) describes the frozen clock, fixed stack and retry assumptions. |
| Open (6) | EGR-01, EGR-02, EGR-04, EGR-05, EGR-06, EGR-07 | Regression tests cover policy, replacement, dialing and diagnostic cases. No Kani proof is linked. |

Verus checks progress of the work loop separately. Kani harness totals and
executable lines reached cannot measure the fraction of DNS proved correct.
