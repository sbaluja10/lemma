![Lemma — A recursive DNS resolver in Rust](assets/lemma.png)

Lemma is a blocking, formally verified recursive DNS resolver library in Rust.
It resolves names iteratively from root hints, validates upstream responses,
follows CNAME and DNAME chains, shares a bounded cache across callers, and
includes per-sandbox egress policy and failure diagnosis helpers.

It does not implement DNSSEC validation, encrypted transports, or a listening
DNS server.

## Quick start

Run the CLI example (requires outbound UDP/TCP port 53):

```sh
cargo run --release --example resolve -- example.org A
cargo run --release --example resolve -- --edns --minimise _sip._tcp.example.org SRV
```

Or use `Resolver` directly:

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

Reuse one `Resolver` across lookups (share via `Arc` across threads).
Key options:

- **EDNS(0):** `Resolver::new(lemma::Config::default(), lemma::transport::EdnsTransport)`
- **QNAME minimisation:** `Config::minimise_qname`
- **Private zones:** `localhost`, `.onion`, `.invalid`, `.test`, and private/link-local reverse zones are handled locally by default; enable `Config::forward_private_zones` to forward `.test` and private reverse zones to private roots.
- **Standalone codec:** `parse_message`, `write_message`, `parse_header`, and `parse_name` are exported for direct packet decoding and encoding.

## Sandbox egress & diagnosis

Compile destination policies per sandbox ID (deny-by-default for unknown IDs)
and enforce them in a trusted host dialer:

```rust
use lemma::egress::{Egress, Policy};
use std::sync::Arc;

let table = Egress::default();
let policy = Policy::compile(&["*.example.org", "192.0.2.0/24"])?;
table.set(42, Arc::new(policy));
assert!(table.allows_domain(42, "api.example.org"));
```

Use `table.connect_tcp` to authorise name + pinned IP before dialling,
`table.attempt(id)` for stage-attributed failures, and
`lemma::diagnosis::Diagnoser` to correlate failures across a fleet.
See [specs/egress.md](specs/egress.md) and the `egress_bench`, `egress_http`,
and `diagnose` examples.

## Specifications

Design details, RFC rules, and limits live in `specs/`:

- **Resolution:** [iterative algorithm](specs/recursive-resolution.md), [bounded cache](specs/dns-cache.md), [UDP/TCP transport](specs/dns-transport.md), [resolution limits](specs/resolution-limits.md)
- **Extensions & policy:** [EDNS(0)](specs/edns.md), [QNAME minimisation](specs/qname-minimisation.md), [DNAME redirects](specs/dname.md), [special-use names](specs/special-use-names.md), [sandbox egress](specs/egress.md)
- **Wire codec:** [messages & SRV](specs/dns-message.md), [headers](specs/dns-header.md), [domain names](specs/dns-names.md)

## Verification

Lemma is developed verification-first: properties that can be proved are
machine-checked, while tests cover network I/O, recursive traversal, and
concurrency outside proof boundaries.

- **[Kani](https://model-checking.github.io/kani/)** (`proofs/*.rs`) verifies wire codecs, header/name bounds, state transitions, caching, transport matching, and resolution limits. See [specs/evidence.md](specs/evidence.md) for the full requirement-to-proof index.
- **[Verus](https://github.com/verus-lang/verus/releases/tag/release/0.2026.12.20.7c69201)** ([`verification/verus/work.rs`](verification/verus/work.rs)) checks work-loop termination across all 16-bit budgets.

```sh
cargo test                       # Unit and integration tests
bash scripts/verify.sh           # Kani proof suite (Kani 0.69.0)
python3 scripts/verify_verus.py  # Verus termination proofs (Verus 0.2026.12.20.7c69201)
python3 scripts/evidence.py      # Validate requirement-to-proof mapping
python3 scripts/coverage.py      # Proof + test source coverage (target/coverage/summary.json)
```

Run individual Kani suites with `kani proofs/<file>.rs`, or inspect CI shards
with `python3 scripts/verify.py --plan`.

## Benchmarks

- [Codec benchmarks](benchmarks/README.md) — Divan CPU and allocation comparisons for headers, names, and IPv4 extraction.
- [Resolver benchmarks](benchmarks/resolvers.md) — Latency and upstream query count comparisons against Hickory Recursor and libunbound.

## Contributing

To claim an issue, comment `claimed` on its own line (edit or delete the
comment to release it).
