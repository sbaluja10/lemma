# Iterative resolution for IN questions

The library performs recursion on behalf of a caller. It starts with root
hints, sends iterative questions and follows referrals (RFC 1034 §5.3.3).
The transport owns transaction matching. The resolver owns DNS semantics.

- RES-01 — Follow a cut only when it is strictly below the current zone and
  is an ancestor of the question, including the question itself. Compare
  whole labels with ASCII case folding (RFC 4343 §3).
- RES-02 — Only use address glue for an exact NS target within the responding
  parent zone. Sibling glue can break cycles between delegations (RFC 9471
  §2.3). Resolve targets outside the parent independently. Additional data never becomes a
  final answer by itself (RFC 2181 §5.4.1, RFC 9471 §2).
- RES-03 — Require authoritative IN answers matching the requested name
  and type. For other types, follow a CNAME from the requested owner by
  restarting the search. Discard unrelated answers. Retry another server on
  unusable responses (RFC 1034 §§3.6.2, 5.3.3).
- RES-04 — Distinguish NXDOMAIN from NODATA. Use a relevant authority SOA
  to bound negative lifetimes by both its TTL and MINIMUM (RFC 2308 §§3–5).
  A missing SOA cannot establish a negative cache lifetime. Treat TTLs
  with bit 31 set as zero (RFC 2181 §8).
- RES-05 — Charge every attempted exchange, including those to find name
  server addresses, to the same work budget and total deadline. Reject
  circular dependencies and bound nesting (RFC 1035 §7.2).

## Design

Use one blocking lookup per caller, with shared cache and coalescing.
The interface returns immutable answer sets. TTLs use monotonic time.
Only final answers enter the answer cache. An alias chain cannot extend the
lifetime of the terminal record set. Referrals and glue are scoped to the
current resolution. DNSSEC validation and authoritative service are outside
this interface.

## Scope and limits

The default [configuration](../src/resolver.rs) allows 64 exchanges over
eight seconds, 900 ms per attempt, 16 active dependencies and up to 32
candidate addresses per referral. A matched truncated reply and TCP retry
share an attempt. The resolver rotates through the published [root hints](../src/roots.rs).
Explicit root addresses are trusted. Learned addresses pass a basic filter
for private and special-use ranges unless explicitly enabled. This filter
is not an egress firewall. The caller controls the destination port.

The resolver follows CNAMEs via independent lookups. It requires an SOA
for NODATA and accepts an authoritative NXDOMAIN without an SOA for one
transaction. NXDOMAIN caching is conservative and scoped to QTYPE.
No delegation cache, DNSSEC, EDNS, DNAME processing or zone transfers.
A nonresponsive child can exhaust the lookup before a different parent
is consulted. The transport and cache specifications describe their own
limits. Running a public recursive service requires additional protections.

## Verification evidence

[Resolution harnesses](../proofs/resolution.rs) check the following.

- RES-01 — For single-octet labels in a three-label query, a two-label
  candidate and one-label current zone, a closer cut matches exactly
  the query's last two labels after ASCII folding. A separate binary-label
  case rejects a false suffix starting inside label data.
- RES-03 — Every combination of base response code, authority, matching
  data, alias and SOA presence selects the specified action. The proof
  assumes correct candidate filtering.
- RES-04 — Every pair of 32-bit TTL and minimum values yields the lower
  bound after high-bit handling.
- RES-05 — Every nonzero 16-bit budget admits exactly one decrement per
  charge. Zero refuses further charges without wrapping.

[Scripted hierarchies](../tests/recursive.rs) exercise exchanges across
multiple servers, including RES-02 sibling glue and outside-zone targets.
They do not prove the full traversal or arbitrary response safety.
