# DNS header performance

The performance goals are zero heap allocations for fixed header operations
and no unexplained increases in time per operation. Kani remains the correctness
check. These measurements cover CPU work on cached inputs, excluding message
bodies, networking and recursive lookups.

## Reproduce

Run from this directory with Rust and Python 3.9 or newer.

```sh
python3 measure.py
```

The [runner](measure.py) builds both profiles before measuring, alternates
profiles and reverses benchmark order every other run. It saves Divan output
and a CSV summary in `target/measurements/`. Divan 0.1.21 is pinned by this
package's lockfile. For a single default-profile run, use
`cargo bench --locked --bench headers -- --sample-count 500 --sample-size 4096`.

## Decoder optimisation

On Apple M4, the original ThinLTO benchmark called `parse_header` once per
header, then loaded fields from a temporary result on the stack. Marking
the parser and flag decoder `#[inline]` and extracting flags from the two
individual octets let the optimised loop write the shared fields directly.
These hints allow inlining across crates. Compiler decisions can vary.

[Before and after](apple-m4-decode.csv) on the same machine and compiler
as the baseline below. The original binary (`orig`, ba75e63) and the revised
binary (`final`) ran in shuffled order across both profiles for seven rounds.
Numbers are medians of run medians in ns/header, using the same fixtures,
sample counts and batch sizes as the baseline.

| Workload | Default before | Default after | ThinLTO before | ThinLTO after |
| --- | ---: | ---: | ---: | ---: |
| Read shared fields | 3.01 | 0.99 | 2.97 | 0.99 |
| Return a native Header | 2.68 | 2.01 | 2.76 | 1.98 |

The shared-field benchmark lets the compiler eliminate intermediate values
and overlap work across eight inputs. Returning the full header to the caller
is a separate workload. Even the unchanged competitors shifted when the binary
was rebuilt. In the revised ThinLTO build, Lemma and domain both took about
1 ns/header for shared fields. Treat that as a tie on this workload.

## Original header decoding comparison

Local baseline for [a647ce5](https://github.com/sbaluja10/lemma/commit/a647ce565aee60327833e1367955be214a727694)
on Apple M4, arm64 macOS 27.4, rustc 1.100.1, one thread.
Values are nanoseconds per header. Lower is faster. Parentheses show the
minimum and maximum of five run medians. [Per-run results](apple-m4.csv)
are also available.

| Library | Cargo bench default | ThinLTO |
| --- | ---: | ---: |
| Lemma | 2.87 (2.78–2.94) | 2.88 (2.82–2.89) |
| domain 0.13.1 | 4.26 (4.23–4.34) | 1.50 (1.49–1.50) |
| dns-parser 0.8.0 | 5.21 (5.15–5.29) | 1.73 (1.73–1.77) |
| hickory-proto 0.26.4 | 8.13 (8.07–8.30) | 8.08 (8.06–8.24) |

ThinLTO permits optimisation across crates. The ranking changed with that
setting, so compare results within a column. These figures include the cost
of each public API and its adapter. They do not identify the cause of a gap.

The [benchmark](benches/headers.rs) uses eight fixed query and response
headers with Z clear. Each adapter reads the ID, opcode, base response code,
seven shared booleans and all four counts. This forces field access even
for borrowed views. The adapters must agree on every fixture before timing.
All inputs and decoded results pass through `black_box`. No library parses
resource records. The corpus excludes malformed input and unknown opcodes.

Each run uses 500 samples of 4,096 iterations. A comparison iteration processes
eight headers, so the runner divides the median batch time by eight. Divan's
item throughput already accounts for the batch size. These are throughput
measurements on a small, repeated corpus. They cannot predict cold-cache or
end-to-end latency.

## Lemma operations

| Operation | Default (ns/op) | ThinLTO (ns/op) |
| --- | ---: | ---: |
| Parse to native Header | 2.44 | 2.78 |
| Serialize to 12 bytes | 1.75 | 1.18 |
| Reject 11-byte input | 0.88 | 1.01 |
| Decode flags | 1.46 | 1.50 |
| Encode flags | 0.32 | 0.33 |

These single-operation benchmarks omit the comparison adapter and use one
input each. Very short timings are sensitive to compiler decisions and
measurement overhead. Divan's allocation profiler reported no allocations
in the timed operations. On this build, `Header` occupied 20 bytes and
`Flags` occupied 10 bytes in memory. The wire header always occupies 12 bytes.

## CI rollout plan

Performance checks are proposed. Only Kani currently runs in CI.

1. **Check the harness on every change.** In a separate read-only job, pin
   Rust and run `cargo bench --locked --bench headers -- --test` in this
   directory. Fail on build errors or adapter disagreement. Keep timing
   advisory on shared runners. Save the raw logs, CSV, commit, toolchain,
   CPU model and build flags as artifacts.
2. **Measure noise before gating.** On a dedicated, isolated runner, measure
   the same revision against itself at least 20 times. Use the same locked
   harness on base and candidate, alternate their order and compare each
   profile separately. Run untrusted changes only on disposable workers
   without secrets. Review harness or fixture changes separately.
3. **Enforce stable budgets.** Fail on new heap allocations in header
   operations after adding an explicit allocation counter check. Initially
   flag a slowdown above both 5% and the measured 99th percentile of
   same-revision noise. Require a second independent run to reproduce the
   slowdown before blocking. Keep noisy sub-nanosecond cases advisory.
   Compare Lemma with its own base commit, never a competing library.
4. **Watch cumulative drift.** Track main against an approved reference
   revision on the same hardware. Re-run both revisions after compiler or
   machine changes. Require a reviewed explanation to move a baseline.
   Keep verification mandatory for every optimisation.

## Domain names

Run `python3 measure.py names` from this directory. The output goes to
`target/measurements/names/`. The same sampling rules apply, with one
operation per iteration. Run `cargo bench --locked --bench names -- --test`
for the comparison and a single execution of each workload.

Before timing, the [name benchmark](benches/names.rs) compares the decoded
labels and the next field position with domain and Hickory. Inputs include
the root, binary names at every expanded length from 3 through 255, a
plain name, a compressed suffix and a nested compressed suffix.
Only Lemma is timed. This avoids comparing a borrowed view with an owned name.

[Apple M4 results](apple-m4-names.csv) on the same host and compiler as the
header baseline. Divan reported no allocations in the timed operations.
An owned `Name` occupies 256 bytes, independent of its content.

| Workload | Default (ns/op) | ThinLTO (ns/op) |
| --- | ---: | ---: |
| Decode www.example.com | 21.00 | 20.70 |
| Decode www plus a pointer to example.com | 22.51 | 22.41 |
| Encode three raw labels | 17.08 | 16.44 |
| Write a compressed name to a prepared buffer | 15.79 | 15.90 |
| Reject a pointer back to the current label | 5.44 | 5.31 |
