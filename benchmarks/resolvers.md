# Recursive resolver latency on loopback

Apple M4, arm64 macOS 27.4, Rust 1.100.1 default bench profile,
Lemma 63b76ed, Hickory Recursor 0.26.4 and libunbound 1.26.3.
[Raw round results](apple-m4-resolvers/) include both passes, the
nearest-rank median and p95 in nanoseconds, and received UDP query counts.
Each cell below gives the median of round medians for each pass in **µs**.

## Delegations

[The hierarchy](benches/recursion.rs) serves a root, `bench.` and optionally
`child.bench.` and `site.child.bench.`. Each has a dedicated loopback socket.
Both clients map only fixture IPs to these sockets. Every cold lookup has
to visit every server. Both clients start with parsed names. Timings include
resolution and extracting the address, excluding resolver construction.

| Workload | Lemma | Lemma minimised | Hickory |
| --- | ---: | ---: | ---: |
| Cold, one referral | 105.58 / 137.29 | 108.54 / 123.83 | 238.83 / 278.54 |
| Cold, three referrals | 232.62 / 203.92 | 227.96 / 221.17 | 429.29 / 385.08 |
| New name after three referrals | 60.62 / 57.29 | 61.08 / 59.54 | 168.83 / 161.38 |
| Cached after three referrals | 0.084 / 0.084 | 0.084 / 0.084 | 0.292 / 0.292 |

Cold lookups with three referrals sent four queries for Lemma and five for
Hickory. A new name in that zone took one and two respectively. Minimising
works particularly well here because every intermediate label delegates.
Unbound expects ordinary referral glue on port 53. The fixture uses
unprivileged ephemeral ports, so Unbound participates only below.

## Single unsigned root authority

[The second suite](benches/resolvers.rs) starts with a C string for each
name under `lab.bench.`, including name conversion in the measured call.
All clients use real recursive APIs, with a locally configured root and
no forwarding. There are no delegations. The alias reply contains only a
CNAME, forcing a second lookup. The names and expected addresses vary on
misses. Negative answers include an SOA. All results are checked.

| Workload | Lemma | Lemma EDNS | Hickory | Unbound worker, full name |
| --- | ---: | ---: | ---: | ---: |
| Fresh resolver A | 176.54 / 68.54 | 66.58 / 60.71 | 345.25 / 429.04 | 432.88 / 418.21 |
| New A | 65.25 / 61.79 | 65.62 / 62.62 | 188.79 / 188.25 | 81.54 / 79.92 |
| New AAAA | 75.46 / 67.83 | 77.04 / 69.71 | 213.29 / 213.33 | 91.38 / 86.92 |
| CNAME to A | 164.83 / 154.54 | 139.29 / 153.33 | 386.46 / 399.33 | 179.83 / 189.04 |
| NXDOMAIN | 68.58 / 76.17 | 67.04 / 74.17 | 102.00 / 98.38 | 81.29 / 101.58 |
| NODATA | 75.88 / 65.96 | 73.33 / 69.46 | 214.25 / 191.58 | 92.46 / 78.83 |
| Cached A | 0.125 / 0.125 | 0.125 / 0.125 | 0.416 / 0.417 | 9.459 / 9.417 |
| Cached NXDOMAIN | 0.125 / 0.125 | 0.125 / 0.125 | 1.625 / 1.750 | 9.541 / 9.708 |

For a new A, Lemma EDNS and Unbound worker with minimisation disabled
both sent one EDNS query. Hickory sent two queries. With minimisation on,
Lemma sent three queries (203.46 / 183.21 µs), while the Unbound worker
sent one after warm-up (84.83 / 80.13 µs). The synchronous Unbound API
took 171.29 / 168.50 µs. The CSV includes all seven configurations.
`with_opt` counts a subset of packets. The Unbound adapter disables
validation, confines traffic to IPv4 loopback and either uses synchronous
calls or waits for one callback from a persistent worker. The latter
includes crossing threads even on hits. All AAAA queries use IPv4 transport.

Cold timings include lazy first-use costs. The separate startup columns
add the cost of constructing the client. Fresh A varied considerably
between passes. The data cannot isolate EDNS overhead. Differences in
runtime, scheduling, packet counts and policy all affect latency.

## Reusing minimisation probes

The preceding results predate the [progress cache](../specs/qname-minimisation.md).
[Ten further runs per revision](apple-m4-resolvers/probe-reuse.csv) repeated
the new-A workload with minimisation enabled. Each revision used five
forward/reverse pairs on the same Mac. In each pass, seven rounds of 256
new names followed an unmeasured lookup under the same authority.

| Build | Lemma median (µs) | Lemma queries per lookup | Unbound worker median (µs) |
| --- | ---: | ---: | ---: |
| 1296a2e | 204.77 | 3 | 82.38 |
| 026929a | 64.88 | 1 | 82.21 |

The first lookup still probes both intermediate suffixes. While those
hints are live, the next name needs just its final query. Unbound sent
one query in both warm runs. These are medians of run medians.
The two revision batches ran sequentially. Timing changes can include
system noise, while the packet reduction held across every measured round.
The comparison assumes a single server and warm, positive intermediates.

## Reproduce

From this directory, run `cargo bench --locked --bench recursion` for
one delegation or prefix it with `LEMMA_DEEP=1` for three. Neither needs
Unbound. The complete run requires Python 3.9+, a C compiler and a local
libunbound prefix with headers and a shared library. On the measured Mac
with OpenSSL 3 installed, the following builds a private copy.

```sh
set -e
u=$(mktemp -d)
export UNBOUND_PREFIX="$u/install"
(
  cd "$u"
  curl -fsSLO https://www.nlnetlabs.nl/downloads/unbound/unbound-1.26.3.tar.gz
  echo '9a5d920d9bfbfda561a9e14fad286f3d76906d037c5a152c75c895539da5df04  unbound-1.26.3.tar.gz' | shasum -a 256 -c -
  tar xzf unbound-1.26.3.tar.gz
  cd unbound-1.26.3
  CFLAGS=-O3 ./configure --prefix="$UNBOUND_PREFIX" --with-libunbound-only \
    --with-ssl=/opt/homebrew/opt/openssl@3 --with-libexpat="$(xcrun --show-sdk-path)/usr" \
    --disable-flto --disable-static
  make -j 4
  make install
)
python3 compare_resolvers.py
```

The [runner](compare_resolvers.py) builds first, reverses suite and client
order in pass two, and saves validated CSVs in `target/resolver-results/`.
Each suite rotates clients over nine hierarchy or seven direct rounds
after one warm-up round. Each client gets an independent cache per workload
and an unmeasured first lookup. Fresh samples then recreate the client.
Hits repeat one name and must generate zero packets. All misses must use
the network. One lookup runs at a time, with no injected delay or loss.
These workloads exclude DNSSEC, public networks, throughput under load,
and TCP fallback. Avoid extrapolating them to Internet performance.

## Shared cache throughput

Run `LEMMA_READERS=1 cargo bench --locked --bench recursion` in this
directory. [Run one](apple-m4-resolvers/readers.csv) and
[run two](apple-m4-resolvers/readers-repeat.csv) used Lemma 0599c9c,
Hickory Recursor 0.26.4 and the same Apple M4 and Rust toolchain as above.
Values are median **million lookups per second** across 24 measured rounds.
Higher is faster.

| Callers | Names | Lemma | Hickory |
| ---: | --- | ---: | ---: |
| 1 | One | 15.85 | 3.32 |
| 2 | Shared | 8.87 | 4.67 |
| 2 | Distinct | 8.98 | 5.55 |
| 4 | Shared | 5.48 | 7.24 |
| 4 | Distinct | 5.60 | 9.62 |
| 8 | Shared | 3.88 | 4.92 |
| 8 | Distinct | 4.67 | 6.00 |

The [fixture](benches/support/readers.rs) primes a shared resolver for each
library from the one-referral hierarchy. Each worker makes 131,072 serial
A lookups of one pre-parsed name. All workers either ask the same question
or use a different name each. Both APIs must return the expected single
address on every lookup. Any upstream datagram during measurement fails
the run. Hickory takes an owned query, so the timed call includes cloning
the parsed question. Lemma borrows a name. Each thread runs inside its
own current-thread Tokio runtime for both libraries.

Elapsed time starts at barrier release and ends when the last worker
finishes. Divide total calls by that duration. Each invocation excludes
one warm-up round, then balances workload and library order across 12
rounds. Lemma led at one and two callers. Hickory led at four and eight,
including when each worker used a distinct name. Lemma's ready cache has
a shared mutex. The figures include scheduling and reference counting,
so they cannot attribute the entire difference to locking. These are
saturated hits with no work between calls. They do not predict throughput
for mixed cache misses and network traffic.
