# DNS lookup cache

[Cache](../src/cache.rs) stores complete IN lookup results. The resolver
supplies a validated value and its absolute monotonic expiry. Only
top-level calls wait for capacity or join a pending lookup.

## DNS requirements

| ID | Rule | Reference |
| --- | --- | --- |
| CAC-R01 | Match QNAME and QTYPE within class IN, except for direct NXDOMAIN. Use Name equality and hashing, which fold only ASCII letters. | [RFC 1035 §4.1.2](https://www.rfc-editor.org/rfc/rfc1035#section-4.1.2), [RFC 4343 §3](https://www.rfc-editor.org/rfc/rfc4343#section-3) |
| CAC-R02 | Reuse only before expiry. A zero TTL permits use in the originating transaction only. Hits leave the original expiry unchanged. | [RFC 1035 §3.2.1](https://www.rfc-editor.org/rfc/rfc1035#section-3.2.1), [RFC 2181 §8](https://www.rfc-editor.org/rfc/rfc2181#section-8) |
| CAC-R03 | With nonzero capacity, join matching outstanding top-level lookups on a cache miss. | Local policy informed by [RFC 9520 §1.2](https://www.rfc-editor.org/rfc/rfc9520#section-1.2) |
| CAC-R04 | Cache direct NXDOMAIN by QNAME within IN. Keep NODATA and results reached via aliases specific to the original question. | [RFC 2308 §5](https://www.rfc-editor.org/rfc/rfc2308#section-5) |
| CAC-R05 | Suppress repeated queries for a cached resolution failure. Cache by question for one second, with a hard upper bound of five minutes. | [RFC 9520 §3.2](https://www.rfc-editor.org/rfc/rfc9520#section-3.2) |
| CAC-R06 | Suppress ancestor retries for a complete unresponsive delegation for one second. Keep fresh, more specific hints and parent-side DS lookups eligible. | [RFC 9520 §3.3](https://www.rfc-editor.org/rfc/rfc9520#section-3.3) and local policy |
| CAC-R07 | Never exceed the configured combined count of cached entries and active leaders. Zero disables storage and coalescing. | Local capacity policy |

The caller computes expiry across all required records and handles TTL
aging on output. Negative answers require an SOA and use the lesser of
its TTL and MINIMUM. The resolver identifies direct NXDOMAIN. An alias
owner exists even if the target does not.

The failure policy supplies a duration from resolution completion. Zero
shares an on-time error only with callers already waiting on that flight.
A leader whose deadline has elapsed receives a timeout. Discard late DNS
answers, but retain a still-live cacheable resolution failure even when the
last exchange consumed the entire deadline. Waiting for another leader or
a free slot cannot publish a failure. The resolver uses a fixed one-second lifetime
for selected failures, without backoff. Durations above five minutes are
clamped. Hits never extend a failure. This top-level cache does not
control retries at individual servers or ancestor zones.

## Concurrency and limits

- A hit takes one mutex and looks up the name, then the type for typed
  entries. The ready map and followers share the flight allocation.
  Resolution, policy callbacks, result cloning and evicted value
  destructors run outside the mutex.
- Different types may resolve concurrently. Under the mutex, a direct
  NXDOMAIN retires every ready entry for the name. A later typed DNS
  result retires a conflicting NXDOMAIN, even for zero TTL. A failure
  cannot displace a fresh NXDOMAIN at publication. Neither publication
  cancels existing flights. Joined callers retain the outcome of their
  own generation, subject to its expiry and their deadline.
- Ready answers, failures and active resolutions share one entry limit.
  An expired match is replaced on demand. At capacity, a miss evicts an
  arbitrary ready entry (including an unexpired failure) or waits if every
  slot is active. A zero limit disables storage and coalescing. The
  limit counts entries, excluding value sizes,
  caller threads and completed results still held by returning callers.
- A leader publishes its outcome and releases its slot under the same
  mutex. Followers recheck their own deadline and expiry after waking.
  A panic, late DNS answer or expired result lets followers compete to
  retry. Resolver panics propagate to the leader after notification.
- Deadlines are absolute. A waiting caller can time out independently.
  The synchronous resolver must enforce its own I/O deadline. The cache
  cannot interrupt a blocked closure.

## Alias and nameserver dependencies

A nested lookup checks for a completed entry, including a name-wide
NXDOMAIN or a cached error. It never joins another flight or waits for a
free slot. Two active leaders can depend on each other, and a single
leader may hold the only available slot. Independent nested lookups may
therefore duplicate work. They share the initiating caller's budget.

A fresh nested DNS result may use an empty slot or replace one expired
match. It cannot evict live data, override a different typed entry with
NXDOMAIN or replace an active lookup for the same key. Failed nested
attempts are not independently published. Their deadlines, cycle status
and remaining work can differ from a direct lookup. Successful target
answers retain their original expiry when the alias owner receives a
shorter TTL. An alias used as a nameserver address remains ineligible
even if a client has already followed it.

## Verification

[Hash input](../proofs/hash_input.rs) checks the production `Name` hash
for all expanded lengths 1–255, including arbitrary bytes after the
active name. Exactly the length octet followed by the active bytes
enters the hasher. Only ASCII A–Z are folded. Valid label lengths are
below 64, so they cannot change during folding. This proof assumes
only the storage length and includes byte strings outside the DNS grammar.

[Key identity](../proofs/cache_key.rs) checks every pair of one-byte
labels and 16-bit types. Equality and the bytes supplied to the hasher
agree with ASCII folding and exact type matching. This does not prove
hash collision freedom or the behavior of the map.

The [bucket](../src/cache_bucket.rs) holds one or two distinct question
types inline. A third type promotes it to a map. Kani checks matching for
all type pairs, name-wide reuse and removal of either member of a pair.
A test covers insertion, promotion, retrieval and eviction through the
cache, including the entry count. Map operations remain outside the proof.

Run `kani proofs/cache.rs` for the production [policy](../src/cache_policy.rs).
The harnesses check strict time comparisons over arbitrary integer ticks
and bounded admission and publication over valid counts, including
overflow boundaries. They also check publication conflicts and the
five-minute failure limit. For all combinations of scope, timeliness,
freshness and live NXDOMAIN presence, a late completion is shareable
only for fresh failures and cannot displace a live NXDOMAIN. The dependency admission harness verifies
the post-insertion capacity bound, exclusion of failures, and protection
of active and conflicting entries over arbitrary consistent counts.
On a miss, an existing matching leader takes precedence over eviction,
waiting and insertion, including when an expired entry is present.
For a joined request, every combination of leader outcome, expiry,
current tick and follower deadline yields exactly one of timeout, reuse
or retry. An uncached error can reach followers only when a leader
completed and the follower still has time. These checks assume an
ordered clock and consistent counts.

For CAC-R03, `followers_share_success_or_error_and_retry_after_panic_or_zero_ttl`
exercises `Cache::get_or_resolve` with one slot and four followers on one
IN question. Each leader waits until the map, leader and all expected
followers hold the flight under the cache mutex. The test counts one
resolution for success, cached failure or uncached error. After panic or
zero TTL, exactly one follower retries and the other three join it.
A subsequent lookup checks reuse or a fresh attempt after an uncached error.
The test observes resolver callbacks, excluding network exchanges and
other possible schedules. RFC 9520 §1.2 discusses joining as related work.
Section 3.2 separately specifies failure caching (CAC-R05).

[Resolver policy](../proofs/iteration.rs) checks direct NXDOMAIN scope
for all statuses and alias flags, and the selected failure lifetime for
every error variant. This excludes determining whether an upstream
answer or an error was classified correctly.

Run `cargo test --lib cache::` for key matching, expiry, capacity, independent
leaders, coalescing, failure caching, NXDOMAIN races, panic recovery and
timeouts. These tests exercise real threads. Kani does not model scheduling,
locks or DNS I/O.

## Unresponsive delegations

[Section 3.3 of RFC 9520](https://www.rfc-editor.org/rfc/rfc9520#section-3.3)
requires limiting traffic to the ancestors of a non-responsive zone.
The [route table](../src/routes.rs) stores a one-second failure for a
fresh delegation when every retained destination times out or refuses
the connection. Resolution stops at that point. A different uncached
question below that cut returns `ZoneUnavailable` without querying
ancestors during that second. Reuse neither extends the outage nor
creates a per-question negative answer. Existing fresh answers, more
specific working routes and parent-side DS queries remain usable.

A single cached endpoint cannot establish an outage. Each NS must be
in the child and have glue, with no untried, filtered or excess addresses
or targets. A reply, including SERVFAIL, disqualifies the set.
A matching truncated UDP response or EDNS downgrade response counts even
if the follow-up fails. Custom transports call `Attempt::record_reply`
before fallback. Local expiry alone cannot establish unresponsiveness. Failed
publication cannot overwrite a fresh successful hint. Concurrent callers
already in flight may still finish. Zero capacity disables suppression,
and capacity pressure can evict failures. Outages involving external NS
names or incomplete referrals remain outside this mechanism.

The [route publication proof](../proofs/routes.rs) checks all consistent
occupancies and arbitrary ordered ticks. At the locked freshness check an
expired candidate cannot evict any route. An outage cannot replace a live
entry or extend a current outage. The proof excludes map mutation.

The [reachability proof](../proofs/resolution.rs) checks all 32 possible
candidate observations and one more for arbitrary initial counts and
completeness. Only the last failure of a complete unresponsive set can
trigger an outage, at most once. It assumes
one observation per distinct endpoint. A scripted integration test checks
expiry, cross-question reuse, incomplete glue, DS and sibling isolation.
