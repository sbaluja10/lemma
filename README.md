![Lemma — A recursive DNS resolver in Rust](assets/lemma.png)

Lemma is a blocking recursive DNS resolver library in Rust. It follows
delegations from root hints, validates upstream responses, follows CNAMEs
and [DNAME redirects](specs/dname.md), and caches answers across callers.

## Resolve a name

```sh
cargo run --release --example resolve -- example.org A
```

```rust
use lemma::{Name, Resolver, Status};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let resolver = Resolver::default();
    let result = resolver.resolve(&Name::from_ascii("example.org")?, 1)?;
    if result.status == Status::Positive {
        for ip in result.addresses() {
            println!("{ip}");
        }
    }
    Ok(())
}
```

For [service locations](specs/dns-message.md#service-locations), query
type 33 or run `cargo run --release --example resolve -- _sip._tcp.example.org SRV`.
Each `Value::Srv` contains priority, weight, port and target.

Reuse one resolver across lookups. Share it with `Arc` across threads.
The default configuration needs direct outbound UDP and TCP port 53.
It uses the [iterative algorithm](specs/recursive-resolution.md),
[upstream transport](specs/dns-transport.md) and a [bounded cache](specs/dns-cache.md).
NXDOMAIN and NODATA are distinct outcomes. This library does not validate
DNSSEC or implement encrypted transport or a listening DNS service.
For [EDNS(0)](specs/edns.md), use
`Resolver::new(lemma::Config::default(), lemma::transport::EdnsTransport)`
or run `cargo run --release --example resolve -- --edns example.org A`.
Enable [bounded QNAME minimisation](specs/qname-minimisation.md) with
`Config::minimise_qname` or the example's `--minimise` option.
Use a separate network policy to limit reachable destinations.

[Special-use names](specs/special-use-names.md) including `localhost`,
`.onion`, `.invalid`, `.test` and private, shared and link-local reverse zones
are handled locally by default. Private DNS deployments can opt into forwarding `.test` and
all listed reverse zones to trusted private roots with `Config::forward_private_zones`.

The [message codec](specs/dns-message.md), [header](specs/dns-header.md)
and [name](specs/dns-names.md) APIs are also available separately.

## Resolution limits

Each lookup shares [limits](specs/resolution-limits.md) across aliases,
nameserver discovery and retries. Defaults are 256 work steps, 64 query
permits, two retries per question, IP and protocol, eight seconds overall
and 900 ms per exchange. TCP fallback and EDNS downgrade each spend another
permit within the same exchange deadline.

**API change.** Replace `Config::max_exchanges` with `max_queries` and
set `max_work` and `max_retries` as needed. Custom [transports](specs/dns-transport.md)
now take a mutable `Attempt`. They must obtain one permit for each send and
respect the deadline. External socket calls cannot be enforced by the library.
Run `sh evals/limits/check.sh` to exercise the component contract.

## DNS messages

```rust
use lemma::{parse_message, write_message, Header, MessageError, Name, Question};

fn query(out: &mut [u8], id: u16, host: &Name) -> Result<usize, MessageError> {
    let question = Question { name: host.into(), qtype: 1, qclass: 1 };
    write_message(out, Header::query(id), &[question], &[], &[], &[])
}

fn inspect(packet: &[u8]) -> Result<(), MessageError> {
    let message = parse_message(packet)?;
    for answer in message.answers() {
        println!("{:?}", answer.data);
    }
    Ok(())
}
```

Pass a complete DNS packet without its transport length prefix. The parser
validates all four sections before returning a view. Names, addresses, TXT
and opaque data borrow the packet. The writer derives counts and lengths,
clears the reserved header bit and compresses against the first name.
Discard partial output if writing fails.

## DNS headers

```rust
use lemma::{parse_header, Header};

fn inspect(message: &[u8]) -> Result<Header, lemma::HeaderError> {
    let header = parse_header(message)?;
    println!("ID {} • opcode {}", header.id, header.flags.opcode.value());
    Ok(header)
}
```

[`parse_header`](src/lib.rs) reads the first 12 bytes. Shorter inputs return
`HeaderError::HeaderTooShort { expected, actual }`. A successful parse says
nothing about whether the declared questions and records follow.

- `Header::query(id)` starts a single-question iterative query. The caller
  must append the question separately.
- `Header::response_to(&query)` starts a reply that echoes the question section.
- `header.to_bytes()` reproduces all 12 bytes, including the reserved Z bit.
- `header.to_outgoing_bytes()` clears Z for a new transmission.
- `header.flags.diagnostic()` reports a set Z bit in a response without
  rejecting the header.

## Domain names

```rust
use lemma::{parse_name, Name, NameError};

fn read_question_name(message: &[u8]) -> Result<(Name, usize), NameError> {
    let (name, used) = parse_name(message, 12)?;
    Ok((name, 12 + used))
}
```

Pass the complete DNS message and a known name offset. The second value
returned by `parse_name` is the number of bytes at that offset, including
a compression pointer if present. The example adds it to the initial offset
to find the next field.

Use `Name::from_ascii("www.example.com.")` for simple dotted names or
`Name::from_labels` for binary labels. `as_wire()` gives the expanded bytes.
`write_compressed` writes into a caller-provided packet using an earlier
suffix offset. See the [compression rules and limits](specs/dns-names.md#api-and-design-decisions).

## Verification-first development

Lemma prioritises formal verification over unit and integration testing.
For every property we can prove, we use a machine-checked proof and omit
unit and integration tests that duplicate it. We keep tests for behaviour
outside the scope or assumptions of our proofs.

[Kani](https://model-checking.github.io/kani/) checks every possible flags
word and both directions of header serialization. Header parser proofs cover inputs
from 0 to 65,535 bytes. See the [verification evidence](specs/dns-header.md#verification-evidence)
for the properties and scope of each proof.

[Verus](https://github.com/verus-lang/verus/releases/tag/release/0.2026.12.20.7c69201)
checks the [work loop](specs/resolution-limits.md#verus-evidence-for-wrk-02-and-end-01)
for every 16-bit budget. It assumes each DNS transition returns. With Verus
0.2026.12.20.7c69201 and Rust 1.100.1, run `python3 scripts/verify_verus.py`.
Set `VERUS` to the executable path if it is outside PATH. This local check
includes three deliberate faults and runs separately from Kani CI.

GitHub Actions distributes whole proof files across fifteen jobs on full runs.
Each job runs one file at a time. Within a file, CI uses Kani's `--jobs 2`
except for the memory-intensive suites in [`SERIAL`](scripts/verify.py).
The negative-response and query-wire proofs can run independently of the
other classifier and transport proofs. Local runs use one worker.
The **Kani proofs** check requires a complete successful run. Missing,
repeated or unexpected harnesses fail the check. A successful GitHub job
summarizes how many requirements have direct, partial or no linked evidence.
With Kani 0.69.0 installed, run the same suite locally with `bash scripts/verify.sh` from the repository root.

To reproduce the parallel response check locally, run
`kani proofs/response.rs --output-format terse --jobs 2`.

To run individual proofs, use the following commands.

- `kani proofs/opcode.rs` verifies the operation code with [Kani](https://model-checking.github.io/kani/).
- `kani proofs/base_rcode.rs` verifies the base response code.
- `kani proofs/flags.rs` verifies the bit layout, round trips and Z diagnostic.
- `kani proofs/header.rs` verifies [header decoding](specs/dns-header.md#header-parser)
  for messages up to 65,535 bytes.
- `kani proofs/name_limits.rs` verifies label sizes and pointer arithmetic.
- `kani proofs/name.rs` checks token decoding and [selected name shapes](specs/dns-names.md#verification-evidence).
- `kani proofs/message.rs` checks [message properties and bounds](specs/dns-message.md#verification-evidence).
- `kani proofs/resolution.rs` checks TTLs, response decisions and selected zone boundaries.
- The four [limits harness files](specs/evidence.md#resolution-limits) cover work, queries, retry accounting and time.
- `kani proofs/shared_work.rs` checks [query accounting across dependencies](specs/resolution-limits.md#shared-query-accounting).
- `kani proofs/iteration.rs` checks dependency limits, cycle detection, fallback, error lifetimes and cache scope.
- `kani proofs/machine.rs` checks [bounded resolver transitions](specs/recursive-resolution.md#resolver-state-machine), including parent fallback and dependency restoration.
- `kani proofs/routes.rs` checks candidate order and DS parent selection.
- `kani proofs/referral.rs` checks [nameserver address admission and deduplication](specs/recursive-resolution.md#selecting-servers).
- `kani proofs/response.rs` checks [classification of parsed sections](specs/recursive-resolution.md#classifying-parsed-sections).
- `kani proofs/negative.rs` checks [SOA authority and negative lifetimes](specs/recursive-resolution.md#classifying-parsed-sections).
- `kani proofs/minimise.rs` checks bounded suffix selection.
- `kani proofs/srv.rs` checks service fields, literal targets and retention.
- `kani proofs/dname.rs` checks literal targets and bounded DNAME substitution.
- `kani proofs/edns.rs` checks OPT fields, option lengths, extended response codes, wire admission and fallback.
- `kani proofs/special.rs` checks local name policy and private subnet boundaries.
- `kani proofs/answer.rs` checks that retained records preserve their type and data within [documented bounds](specs/recursive-resolution.md#retaining-records).
- `kani proofs/cache.rs` checks freshness, deadlines and capacity decisions.
- `kani proofs/cache_key.rs` checks key identity and single-type, paired and name-wide lookups.
- `kani proofs/query_wire.rs` checks [outgoing query bytes and echoed question matching](specs/dns-transport.md#verification-evidence).
- `kani proofs/transport.rs` checks [UDP receive decisions, TCP framing, EDNS retries and deadlines](specs/dns-transport.md#verification-evidence).

The resolver's network I/O, recursive traversal and concurrency are exercised
by tests. The Kani harnesses verify specific properties under the bounds in
each specification. Line coverage alone cannot establish RFC conformance.

### Measure requirement evidence and source coverage

[Requirement evidence](specs/evidence.md) maps each numbered rule to a
reviewed scope, its Kani assertions and any remaining gap. Run
`python3 scripts/evidence.py` for a fast check of the mapping. This
command runs no proofs. The same check precedes the CI proof run.

CI splits proof files across runners. Use `python3 scripts/verify.py --plan`
to list groups and `python3 scripts/verify.py --shard names` to repeat one.
Each group must verify its exact harness inventory. New files enter the
`other` group. When it becomes the slowest group, compare the timestamps
of `Verifying` and `Complete` in the job logs to rebalance `GROUPS`.
Use `bash scripts/verify.sh` for a complete local run.

The required check runs the index and offline tests on every change.
It can skip proofs for changes confined to Markdown, PR metadata, issue
claims, the Boat DNS benchmark scripts or `benchmarks/vm-fault-lab/`.
These tools are independent of the proof inputs. Keep the allowlist in
`.github/kani_paths.sh` in sync if a proof starts depending on them.
Changes to the Kani workflow, its selector or the Rust benchmark crate
run the full suite.

A complete local coverage run checks every harness against the index.
The JSON report lists direct, partial and open rules separately and
includes the verified harness names, Kani and Rust versions, and a fingerprint of
the measured inputs. A partial rule may have
a single fixture or only a helper proof. Proof counts and line reach
cannot tell us the percentage of DNS implemented correctly.

Run `python3 scripts/coverage.py` with Python 3.9+, Kani 0.69.0 and
`rustup component add llvm-tools-preview`. Set `KANI` to a Kani executable
or `LLVM_BIN` to the matching LLVM tools directory if needed.
The report in `target/coverage/summary.json` counts executable lines in
`src/` reached by successful Kani harnesses, integration tests or either.
The denominator comes from the instrumented integration build. It excludes
in-module tests and can omit code absent from those binaries. A line reached
by a proof may still have behavior outside that proof's assertions or bounds.

Run `python3 scripts/coverage.py --check` before quoting an existing
measurement. Supply a JSON path after `--check` to inspect a saved report.
This checks the current source fingerprint, completed harness inventory,
requirement mapping and line totals. It runs no proofs and cannot establish
the authenticity of an externally supplied report.

## Performance

The [Divan benchmarks](benchmarks/README.md) track CPU time and heap
allocations. Four Rust libraries are compared on header fields. Three are
compared on name decoding and IPv4 answer extraction. The benchmark package
keeps comparison libraries out of Lemma's dependency graph.

The [resolver benchmarks](benchmarks/resolvers.md) compare Lemma with
Hickory Recursor across one and three delegations. A separate loopback
suite adds libunbound for address, alias, negative and cached lookups.
Each run records latency and upstream query counts.

## Claiming an issue

Comment `claimed` on its own line with no other text. Capitalisation and
surrounding whitespace are ignored. Edit or delete your comment to release
the issue. It stays claimed while any matching comment remains. Labels
indicate interest and do not grant exclusive ownership or assign anyone.

## Sandbox egress decisions

Compile a policy once and install it for a trusted sandbox ID. A wildcard
covers the apex and all subdomains. Missing IDs deny by default.

```rust
use lemma::egress::{Egress, Policy};
use std::sync::Arc;

let table = Egress::default();
let policy = Policy::compile(&["*.example.org", "192.0.2.0/24"])?;
table.set(42, Arc::new(policy));
assert!(table.allows_domain(42, "api.example.org"));
table.remove(42);
assert!(!table.allows_domain(42, "api.example.org"));
# Ok::<(), lemma::egress::InvalidRule>(())
```

Call `set` again to replace a policy. The host must enforce decisions and
manage existing connections. See [policy semantics](specs/egress.md).
Run `cargo run --release --example egress_bench` for lookup and update timings.

### Enforcing a named TCP connection

Use `table.connect_tcp(id, host, endpoint, timeout)` in a trusted host dialer.
The host resolves the name, selects a permitted port and supplies a pinned
`SocketAddr`. Never trust a guest-provided name/IP pair. Both name and IP
must be allowed together. Bind TLS and HTTP to the same name and recheck
redirects. The host must prevent direct guest bypass and manage revocation.

Run `cargo run --release --example egress_http` for a loopback HTTP comparison.
For a VM, run the example with `--serve` on an isolated test network only
(it listens on all IPv4 interfaces on port 18080 and expects the exact test
request). Pass the VM's `IP:18080` to the client example. It prints CSV for
2,000 alternating-order pairs after 100 warmup pairs, with 100,000 policies.
There is a 2 ms pause before each pair. Each timing spans a fresh TCP dial through reading the full fixed response.
DNS, TLS, connection reuse and socket teardown are excluded.

### Attributing failures

Create an attempt per request in the trusted host. For an already resolved
endpoint call `attempt.connect(host, endpoint, timeout)`. Otherwise supply
a trusted resolver with its own deadline. The example below uses a fixed
answer and shows how to pass a parsed status from an HTTP client.

```rust,no_run
use lemma::egress::{Egress, Failure, UpstreamStage};
use std::{io::Write, time::Duration};
fn fetch(table: &Egress, id: u64, read_status: impl FnOnce(&mut std::net::TcpStream) -> std::io::Result<u16>) -> Result<(), Failure> {
    let attempt = table.attempt(id);
    let timeout = Duration::from_secs(2);
    let mut socket = attempt.resolve_and_connect("api.example.org", 80, timeout,
        |_| Ok([192, 0, 2, 1].into()))?;
    attempt.upstream(UpstreamStage::Configure, socket.set_write_timeout(Some(timeout)))?;
    attempt.upstream(UpstreamStage::Configure, socket.set_read_timeout(Some(timeout)))?;
    attempt.upstream(UpstreamStage::Write,
        socket.write_all(b"GET / HTTP/1.1\r\nHost: api.example.org\r\nConnection: close\r\n\r\n"))?;
    let status = attempt.upstream(UpstreamStage::Read, read_status(&mut socket))?;
    attempt.http_status(status)
}
```

The caller receives a typed failure with sandbox ID, cumulative elapsed time,
stage and optional OS code. No address, name, payload or error text is stored.
Keep sandbox IDs in access-controlled logs. Aggregate by failure kind for
metrics. Resolution errors describe the callback, and timeouts identify the
failed step without assigning a network root cause. The host supplies HTTP
status and TLS observations. Lemma does not decrypt traffic or export events.

### Diagnosing incidents

Use one `Diagnoser` per isolated fleet on a telemetry worker. Feed one final
outcome per attempt in arrival order, including successes. Assign stable
opaque IDs for hosts and destinations (same service, port and protocol).
Keep sandbox IDs unique throughout the window. Do not sample away successes.

```rust
use lemma::{diagnosis::Diagnoser, egress::Failure};
use std::time::Duration;
let mut monitor = Diagnoser::new(Duration::from_secs(10), 4096);
let mut observe = |host, destination, sandbox, outcome: Result<(), Failure>| {
    match outcome {
        Ok(()) => monitor.success(host, destination, sandbox),
        Err(failure) => {
            let report = monitor.diagnose(host, destination, failure);
            eprintln!("{:?} {}", report.finding, report.next_check());
        }
    }
};
observe(1, 2, 3, Ok(()));
```

Run `cargo run --example diagnose` to replay two local VM failures. The
10-second window and 4,096-event capacity are example settings. Size for
peak completion rate times window length. Failure analysis scans the retained
events. See [inference rules and limits](specs/egress.md#incident-correlation).
