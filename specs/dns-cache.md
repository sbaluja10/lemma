# DNS lookup cache

[Cache](../src/cache.rs) stores complete top-level IN lookup results. The
resolver supplies a validated value and its absolute monotonic expiry. It
must resolve dependencies outside this cache so a leader never waits for
its own flight or for capacity it holds.

## DNS requirements

| ID | Rule | Reference |
| --- | --- | --- |
| CAC-R01 | Match QNAME and QTYPE within class IN. Use Name equality and hashing, which fold only ASCII letters. | [RFC 1035 §4.1.2](https://www.rfc-editor.org/rfc/rfc1035#section-4.1.2), [RFC 4343 §3](https://www.rfc-editor.org/rfc/rfc4343#section-3) |
| CAC-R02 | Reuse only before expiry. A zero TTL permits use in the originating transaction only. Hits leave the original expiry unchanged. | [RFC 1035 §3.2.1](https://www.rfc-editor.org/rfc/rfc1035#section-3.2.1), [RFC 2181 §8](https://www.rfc-editor.org/rfc/rfc2181#section-8) |
| CAC-R03 | Combine outstanding requests for the same question. | [RFC 9520 §1.2](https://www.rfc-editor.org/rfc/rfc9520#section-1.2) |

The caller computes expiry across all required records and handles TTL
aging on output. Cacheable negative answers must be values with an expiry
derived under [RFC 2308 §5](https://www.rfc-editor.org/rfc/rfc2308#section-5).
This layer shares an error only with callers already waiting on that flight.
It does not implement the separate resolution failure caching required by
[RFC 9520](https://www.rfc-editor.org/rfc/rfc9520).

## Concurrency and limits

- A hit takes one mutex and one hash lookup. Value cloning, eviction
  destructors and resolution run outside the mutex.
- Ready entries and active resolutions share one entry limit. An expired
  match is replaced on demand. At capacity, a miss evicts an arbitrary
  ready entry or waits if every slot is active. A zero limit disables
  storage and coalescing. The limit counts entries, excluding value sizes,
  caller threads and completed results still held by returning callers.
- A leader publishes its outcome and releases its slot under the same
  mutex. Followers recheck their own deadline and expiry after waking.
  A panic, late completion or expired result lets followers compete to
  retry. Resolver panics propagate to the leader after notification.
- Deadlines are absolute. A waiting caller can time out independently.
  The synchronous resolver must enforce its own I/O deadline. The cache
  discards late completions and cannot interrupt a blocked closure.

## Verification

Run `kani proofs/cache.rs` for the production [policy](../src/cache_policy.rs).
The harnesses check strict time comparisons over arbitrary integer ticks
and one admission step over all valid entry counts, including overflow
boundaries. They assume an ordered clock and consistent counts.

Run `cargo test --lib cache::` for key matching, expiry, capacity, independent
leaders, coalescing, error sharing, panic recovery and timeouts. These tests
exercise real threads. Kani does not model scheduling, locks or DNS I/O.
