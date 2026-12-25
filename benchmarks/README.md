# DNS performance

See [full resolver comparisons](resolvers.md) for the current loopback
results with Hickory and Unbound. The [1.0.0 release measurements](v1.md)
compare two Lemma builds, including TCP fallback and cache-reader tails.
The codec measurements follow.

## DNS codec performance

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

The Linux library job checks adapter agreement and loopback correctness.
The remaining timing gates are proposals.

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

[Apple M4 results](apple-m4-names.csv) with rustc 1.100.1, domain 0.13.1
and hickory-proto 0.26.4. Each cell shows default / ThinLTO in ns/name,
using the median of five run medians. Both inputs decode to www.example.com.
The compressed input uses a pointer to example.com at offset 12.

| Workload | Lemma | domain | Hickory |
| --- | ---: | ---: | ---: |
| Expand plain | 14.55 / 14.56 | 16.78 / 15.60 | 37.60 / 34.37 |
| Expand compressed | 16.66 / 16.74 | 17.78 / 17.51 | 37.21 / 34.83 |
| Native plain | 20.68 / 20.68 | 5.38 / 4.89 | 24.88 / 19.42 |
| Native compressed | 21.93 / 21.60 | 6.14 / 6.42 | 26.00 / 24.15 |

- **Expand** writes identical uncompressed wire bytes to a reusable buffer
  and reports the next field offset. Lemma copies its wire slice. The other
  adapters iterate labels and write length prefixes. This workload favors
  Lemma's representation and includes adapter costs.
- **Native** returns each library's own result and consumed length. domain
  borrows the packet and can defer label traversal. Lemma and Hickory return
  owned names. Returning Lemma's 256-byte value can cost more than consuming
  it immediately in the expansion benchmark.

Divan reported no heap allocations for these inputs. The CSV also includes
Lemma's label construction, compressed writing and cycle rejection timings.

## DNS messages

Run `python3 measure.py messages`. The [benchmark](benches/messages.rs)
extracts the first IPv4 address from one 49-byte response for www.example.com
with a compressed answer owner. Before timing, Lemma re-encodes the packet
byte for byte and all three readers check the expected address.

[Apple M4 results](apple-m4-messages.csv) with rustc 1.100.1, in ns per
extraction. Each profile uses five runs of 500 samples × 4096 iterations.

| Library | Default | ThinLTO | Observed allocations per extraction |
| --- | ---: | ---: | ---: |
| domain 0.13.1 | 16.07 | 14.78 | 0 |
| Lemma | 42.55 | 41.80 | 0 |
| hickory-proto 0.26.4 | 161.20 | 151.70 | 2 (360 B) |

The output is identical but the work differs. domain stops at the first A
record using a lazy iterator. Lemma validates the entire packet before
reading the answer view. Hickory builds an owned message. Divan's allocation
profiler adds overhead to allocations. This is one cached packet, with no
network traffic or recursion.

## Recursive resolution

From this directory run `cargo bench --locked --bench recursion`. The
[workload](benches/recursion.rs) starts two UDP servers on ephemeral IPv4
loopback ports, one root and one delegated authority. Both recursors use
their own real UDP implementations. Test adapters map the two logical
server addresses to the same two local sockets and reject other destinations.
No public DNS queries, privileged ports or OS cache are involved.

[Apple M4 measurements](apple-m4-recursion.csv), Rust 1.100.1, release
bench profile. Each cell is the median of seven round medians after one
warm-up round. Order alternates. The CSV also includes per-round p95 and
server-observed datagram counts. Each lookup must return the expected
single IPv4 answer. All timed calls are sequential.

| Workload | Lemma | Hickory Recursor 0.26.4 | Requests per lookup (Lemma / Hickory) |
| --- | ---: | ---: | ---: |
| Cold, fresh resolver per name | 97.42 µs | 219.54 µs | 2 / 3 |
| Different names under a primed delegation | 48.29 µs | 151.08 µs | 1 / 2 |
| Same name, cached | 83 ns | 291 ns | 0 / 0 |

One round uses 128 cold lookups, 256 distinct same-zone names and 8192
hits. Exclude resolver construction, input preparation and one priming call
per group. Include resolution and address extraction. A current-thread Tokio
runtime drives Hickory. Lemma blocks on the calling thread. Both run with
their library defaults except the local routing, allow lists and root hints.
Hickory and Lemma perform different work, including query minimisation.
These numbers measure the observed defaults for a small unsigned hierarchy.
They cannot predict Internet latency, concurrent throughput, DNSSEC costs
or relative speed on other platforms. Nanosecond results include clock
overhead and quantization. Timing varied across rounds.

The [earlier run](apple-m4-recursion-baseline.csv) used the same benchmark
against Lemma 08f88bb. Lemma used two network exchanges for each new name
in a previously visited zone. Reusing a validated route removes one.
There were concurrent changes to transport and answer caching, so elapsed
time differences cannot be assigned to one change.

A [second invocation](apple-m4-recursion-repeat.csv) gave 106.04 µs vs
223.54 µs cold, 51.83 µs vs 150.13 µs for a new name in a primed zone,
and 83 ns vs 250 ns cached (Lemma first throughout).

### QNAME minimisation

The current benchmark rotates three participants across rounds, with
independent caches. [Run one](apple-m4-minimisation.csv) and
[run two](apple-m4-minimisation-repeat.csv) use Lemma 2698ed5 on the same
Apple M4. The table gives the median of seven round medians for each run.
All three participants received the same names and returned the same address.

| Workload | Lemma default | Lemma minimised | Hickory Recursor 0.26.4 |
| --- | ---: | ---: | ---: |
| Cold (µs) | 100.21 / 121.08 | 101.38 / 104.33 | 235.46 / 234.00 |
| Same zone (µs) | 56.25 / 59.46 | 55.13 / 56.83 | 156.58 / 151.63 |
| Cached (ns) | 83 / 83 | 83 / 83 | 292 / 291 |

For this two-label hierarchy the first minimised question asks for
`bench.` and gets the same delegation as the full question. Both Lemma
configurations sent two datagrams per cold lookup, one per same-zone lookup
and none on hits. Hickory sent three, two and zero respectively. These
differences affect elapsed time. The fixture cannot estimate the cost of
additional probes for deeper names or establish a consistent speed
difference between the two Lemma configurations.

## Resolver cache

Run `cargo bench --locked --bench cache -- --sample-count 300 --sample-size 1024`
here. The [fixture](benches/cache.rs) uses the public blocking API with a
single in-memory authority. Warm hits query A after populating either A
alone or A and AAAA. Replacement alternates two names at capacity one,
including the authority callback, parsing and eviction. No sockets or
competitor libraries are timed.

[Apple M4 results](apple-m4-cache.csv), Rust 1.100.1, default bench profile.
The same fixture was built against bfade20 and the inline pair layout.
Nine rounds rotated these binaries with an intermediate single-type
prototype. The CSV retains the baseline and shipped layout. Medians of
run medians in nanoseconds per call were as follows.

| Scenario | bfade20 | Inline pair |
| --- | ---: | ---: |
| One type cached | 74.69 | 71.43 |
| Two types cached | 83.17 | 71.71 |
| Replace one | 806.3 | 742.8 |

The replacement case used eight allocations per call, down from nine.
These results describe short, uncontended lookups. They exclude concurrent
waiters, larger type sets and network latency.

### Cache lookup and single-server resolution

[Paired measurements](apple-m4-cache-paths.csv) compare 026929a with the
batched name hash, inline first attempt and bounded answer allocation.
Apple M4, arm64 macOS 27.4, Rust 1.100.1, Divan 0.1.21, default bench
profile. Times are medians of 12 round medians in ns per lookup.

| Workload | Before | After |
| --- | ---: | ---: |
| Cached root A | 45.63 | 44.82 |
| Cached A | 71.35 | 48.65 |
| Cached A beside AAAA | 71.14 | 48.91 |
| Cached mixed-case name | 98.14 | 61.37 |
| Cached 255-byte name | 483.45 | 93.42 |
| No cache, one address | 399.75 | 280.50 |
| Replace with one address | 760.40 | 519.05 |
| Replace with four addresses | 837.45 | 642.15 |
| Replace with twelve addresses | 1390.50 | 1092.50 |

Run `python3 compare_cache.py 026929a` in this directory with the
baseline commit available locally. The [runner](compare_cache.py)
exports that revision's library into a temporary directory. Both builds
use the current benchmark source and locked dependencies. It builds both
before timing, discards a warm-up pair and balances binary and workload
order. Each round uses 300 samples of 1024 lookups per workload. Inspect
the raw logs and summary under `target/measurements/cache-comparison/`.
Use only trusted local revisions.

Sampling the mixed-case workload with macOS `sample` showed repeated
writes to the standard library hasher. The resolver now supplies the
length and folded name in one write. The map still uses Rust's default
randomised hashing. Root names use a two-byte buffer. A separate
[proof](../proofs/hash_input.rs) checks every input length.

A single exchange now keeps the first attempt inline. On a matching
record the classifier reserves at most 16 initial slots, then grows as
needed. The single-address replacement case dropped from eight to seven
allocations per call and avoided a shrink. These combined measurements
include synthetic packet construction on misses. Hits use pre-parsed names.
They exclude sockets, contention and time spent waiting for remote servers.
The sub-nanosecond difference on root hits is too small to generalise.
