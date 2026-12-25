# Iterative resolution for IN questions

The library performs recursion on behalf of a caller. It starts with root
hints, sends iterative questions and follows referrals (RFC 1034 §5.3.3).
The transport owns transaction matching. The resolver owns DNS semantics.

- RES-01 — Follow a cut only when it is strictly below the current zone and
  is an ancestor of the question, including the question itself. Compare
  whole labels with ASCII case folding (RFC 4343 §3). For DS (type 43),
  skip the exact child zone in both the route cache and incoming referrals.
  Only the parent side holds its DS RRset ([RFC 4035 §3.1.4.1](https://www.rfc-editor.org/rfc/rfc4035#section-3.1.4.1)).
  DS payloads remain opaque. This selection rule provides no authentication.
- RES-02 — Only use address glue for an exact NS target within the responding
  parent zone. Sibling glue can break cycles between delegations (RFC 9471
  §2.3). Resolve targets outside the parent independently. Additional data never becomes a
  final answer by itself (RFC 2181 §5.4.1, RFC 9471 §2). An NS target
  cannot be an alias ([RFC 2181 §10.3](https://www.rfc-editor.org/rfc/rfc2181#section-10.3)).
  If independent address discovery returns a CNAME, discard that candidate
  without following the alias or requesting its other address family.
  Local name restrictions also apply to [nameserver targets](special-use-names.md).
- RES-03 — Require authoritative IN answers matching the requested name
  and type. For other types, follow a CNAME from the requested owner by
  restarting the search. Discard unrelated answers. Retry another server on
  unusable responses (RFC 1034 §§3.6.2, 5.3.3). Reject ordinary IN data
  at the alias owner, including unrequested types and synthesized aliases.
  Permit SIG, KEY, NXT, RRSIG and NSEC as companions without validating them
  ([RFC 2181 §10.1](https://www.rfc-editor.org/rfc/rfc2181#section-10.1),
  [RFC 4035 §2.5](https://www.rfc-editor.org/rfc/rfc4035#section-2.5)).
  Ordinary answer data at the exact owner also contradicts NXDOMAIN
  ([RFC 1035 §4.1.1](https://www.rfc-editor.org/rfc/rfc1035#section-4.1.1)).
  Retry instead of caching a name-wide denial.
- RES-04 — Distinguish NXDOMAIN from NODATA. Use a relevant authority SOA
  to bound negative lifetimes by both its TTL and MINIMUM (RFC 2308 §§3–5).
  A missing SOA cannot establish a negative cache lifetime. Treat TTLs
  with bit 31 set as zero (RFC 2181 §8).
  As a local consistency check, retry if NXDOMAIN denies the very apex named
  by its SOA. For non-root DS questions also retry NODATA with an SOA at
  the question name. A child-only server can legitimately return that reply
  under RFC 4035 §3.1.4.1 even when the parent holds a DS record. An SOA
  from an enclosing parent remains eligible. This check cannot authenticate
  an answer or identify the zone of a reply without an SOA.
- RES-05 — Share work, query and retry limits and one deadline across the
  lookup, including nameserver address discovery. Reject
  circular dependencies and bound nesting (RFC 1035 §§7.1–7.2).
  Local policy caps the first exchange on each new delegation (including
  roots) at 300 ms when a distinct untried address is queued and at least
  two query permits remain. The configured timeout and overall deadline
  still apply. Fallback may consume additional permits. RFC 1035 §7.2
  leaves the specific timeout to the resolver.
  See [resolution limits](resolution-limits.md) for the accounting rules.

- RES-06 — Reject types 0 and 65535, obsolete mailbox questions (3, 4,
  7–9, 14), OPT (41) and meta-queries (249–255) before any exchange.
  This is a library policy. Other types may return opaque records.

- RES-07 — Return each distinct RDATA value once in an accepted terminal
  RRset. For authoritative data, take the minimum effective TTL across all
  matching records, including duplicates ([RFC 2181 §§5–5.2](https://www.rfc-editor.org/rfc/rfc2181#section-5)).
  Preserving first occurrence order and spelling is local policy.
  Embedded names use ASCII case-insensitive comparison. Opaque RDATA
  uses byte equality. The [DNAME ambiguity rule](dname.md) applies
  during classification, before publication.

## Design

Use one blocking lookup per caller, with shared cache and coalescing.
The interface returns immutable answer sets. TTLs use monotonic time.
An alias chain cannot extend the lifetime of the terminal record set.
[Routes](../src/routes.rs) store a separate hint per delegated zone after
an endpoint supplied a usable response. The hint inherits the minimum
of the delegation and address TTLs, including any address dependency.
It never supplies an answer, and hits do not extend its lifetime.
A failed exchange or unusable reply retires only the route instance tried
by that caller. A newer publication for the same zone survives.
The route table has its own limit equal to the configured answer capacity.
The same table holds [short zone outages](dns-cache.md#unresponsive-delegations).
Minimisation adds a separate [probe hint table](qname-minimisation.md)
with the same bound. All caches are disabled when capacity is zero. DNSSEC validation and
authoritative service are outside this interface.

## Scope and limits

The default [configuration](../src/resolver.rs) allows 256 work steps and 64 outbound queries over
eight seconds, 900 ms per attempt, 16 active dependencies and up to 32
candidate addresses per referral. A matched truncated reply and TCP retry
share an attempt deadline and use two query permits. The resolver rotates through the published [root hints](../src/roots.rs).
Explicit root addresses are trusted. Learned addresses pass a basic filter
for private and special-use ranges unless explicitly enabled. This filter
is not an egress firewall. The caller controls the destination port.

For learned IPv6 destinations the default filter admits only 2000::/3
and excludes 2001::/23, 2002::/16 and both documentation blocks,
2001:db8::/32 and 3fff::/20 ([RFC 9637 §§4–6](https://www.rfc-editor.org/rfc/rfc9637#section-4)).
The IPv4 exclusions include the former 6to4 relay block 192.88.99.0/24.
Rejecting the entire relay block and 2002::/16 is a conservative local
choice. [RFC 7526 §4](https://www.rfc-editor.org/rfc/rfc7526#section-4)
deprecates the anycast mechanism and leaves unicast 6to4 in place.

The resolver follows CNAMEs via independent lookups. Only direct NXDOMAIN
applies across query types. A negative answer behind a CNAME stays typed.
Authoritative NXDOMAIN without an SOA and empty authoritative NOERROR
without NS or SOA last one transaction. Selected resolution failures are suppressed
for one second, including exhaustion of the overall lookup deadline.
A caller timing out while waiting for another lookup does not publish
a failure. See [cache policy](dns-cache.md).

The resolver tries a cached route before the roots, falls back to remaining
parent candidates, and keeps AAAA discovery available if IPv4 fails.
A complete delegated address set that fails to respond stops ancestor
retries and returns `ZoneUnavailable`. Within
one resolution a destination is tried once per name and type. The
first attempted question and endpoint stay inline for the lifetime of
the resolution. Distinct subsequent attempts use a map. A failed
attempt occupies its key even when there is no replayable value. The shared
budget can still run out before all alternatives are reached. The library
supports optional [EDNS(0)](edns.md) and [QNAME minimisation](qname-minimisation.md).
[DNAME substitutions](dname.md) share the CNAME work and lifetime limits.
DNSSEC validation and zone transfers remain outside its scope.
Running a public recursive service requires additional protections.

## Verification evidence

[Resolution harnesses](../proofs/resolution.rs) check the following.

- RES-05 — `first_attempt_limit` checks the cap given candidate availability.
  `first_attempt_backoff` tests activation, duplicate addresses and limits.
  `shared_dependency_budget` and `exhausted_dependency_budget` check parent,
  child and resumed parent reservations on one ledger at budgets 0–3
  and 65535. The Rust test `every_dependency_budget` exercises all 16-bit
  budgets for these keys. Both exclude driver wiring and I/O. `glueless_dependency_spends_the_parent_budget` tests the actual
  exchange history for budgets one through three.
- RES-05 — [Shared query accounting](resolution-limits.md#shared-query-accounting)
  covers production dispatch, replay and parent restoration. The offline
  regression `alias_and_external_ns_share_query_budget` in
  [recursive.rs](../tests/recursive.rs) disables caches and checks every
  prefix of the four-message alias, referral, NS address and answer path.
  A failed NS A query followed by AAAA takes five messages. Each path
  succeeds on its last paid step (10 or 15), fails one step earlier even
  after all sends, and returns Budget for each insufficient query limit.
- RES-05 — [Dispatch](../proofs/limits_query.rs) checks an arbitrary
  16-bit query budget and representable attempt and remaining durations.
  Zero attempt duration is invalid. Zero lifetime or zero permits prevent
  dispatch. A successful permit costs one query even on send failure.
  See [resolution limits](resolution-limits.md) for the driver argument.
- RES-05 — The first-attempt proof checks two abstract keys and arbitrary
  optional replay tokens. A repeated first key returns the original token
  or a recorded failure without consulting the map. A distinct key
  consults the map exactly once and cannot overwrite the first slot.
  This assumes key equality and map operations. A scripted lookup
  checks repeated failed endpoints with a three-exchange budget.
- RES-01 — For single-octet labels in a three-label query, a two-label
  candidate and one-label current zone, a closer cut matches exactly
  the query's last two labels after ASCII folding. A separate binary-label
  case rejects a false suffix starting inside label data. For every type
  and pair of lengths, the DS eligibility check admits only a strictly
  shorter candidate for DS and allows equal length for other types. This
  check assumes the candidate already passed the suffix comparison.
- RES-02 — For a one-label parent and two-label NS and owner, each label
  one arbitrary octet, glue selection requires both the parent suffix and
  the exact NS owner under ASCII folding. Separate checks cover every IPv4
  and IPv6 address against the defined filter. They do not establish
  routability or the authenticity of a referral.
- RES-03 — Every combination of base response code, authority, matching
  data, alias, empty answer, NS and SOA presence selects the specified action. The proof
  assumes correct candidate filtering.
- RES-04 — Every pair of 32-bit TTL and minimum values yields the lower
  bound after high-bit handling.
- RES-05 — Every nonzero 16-bit budget admits exactly one decrement per
  charge. Zero refuses further charges without wrapping.

[Scripted hierarchies](../tests/recursive.rs) exercise exchanges across
multiple servers, including RES-02 sibling glue and outside-zone targets.
A loopback hierarchy rejects mixed delegation owners, a suffix beginning
inside a binary label, unrelated additional records, loopback, link-local
and IPv4-mapped IPv6 glue. The test verifies the exact destination trace
and reuse of the accepted answer after two more authorities send
contradictory CNAME and NXDOMAIN responses. These scenarios do not prove full
traversal or arbitrary response safety.

The [four-server loopback test](../tests/hierarchy.rs) uses the real EDNS
transport with a root, a parent and two child zones. Sixteen callers share
an AAAA lookup. The first child requires a plain retry after FORMERR and
returns a cross-zone CNAME. The second child requires TCP. The same
resolver then reuses the target, queries the parent for DS and shares a
direct NXDOMAIN across three types. The fixture expects eight UDP queries
and one TCP query. Run it with `cargo test --locked --test hierarchy`.

### Resolver state machine

[Walk and Path](../src/machine.rs) implement the iterative search in
[RFC 1034 §5.3.3](https://www.rfc-editor.org/rfc/rfc1034#section-5.3.3).
The two stacks are a local design choice. A walk saves a delegation only
when it has untried servers or nameserver questions. Exhaustion therefore
needs at most one pop. A path saves the caller and either the alias expiry
or the walk that needs an address. The [driver](../src/resolver.rs) keeps
one deadline and work budget across nested lookups (RFC 1035 §7.1).

The [Kani harnesses](../proofs/machine.rs) use integer ticks, preselected
delegations and classified actions. They check the following bounded cases.

- Two roots rotated by three places, arbitrary deadlines, one cached hint
  or outage, and a single child cut with one saved parent. A timeout at
  polling leaves the candidate available. Backtracking restores probe progress.
- One learned IPv4 candidate with both filter settings and arbitrary expiry
  ticks, plus exhaustion after an unsuccessful AAAA dependency.
- Terminal, redirect and synthesis actions with opaque answer IDs or
  one-byte labels. One alias frame and a nested address frame check
  last-in-first-out restoration and cycle detection against an older caller.

These bounds do not cover all event sequences. The driver samples time,
classifies packets, publishes answers and performs I/O outside these proofs.
The [depth integration test](../tests/recursive.rs) follows 16 questions,
checks an intermediate alias lifetime and rejects a seventeenth exchange
even with budget remaining.

### Active dependencies

The [iteration harnesses](../proofs/iteration.rs) check RES-05 on every
path length through 16. Names are represented by equality classes.
There are at most 17 names including the candidate, so byte identities
can represent every partition. All question types vary independently.
An existing pair reports a cycle, otherwise only the full path refuses
entry. A separate one-entry check compares real names with one arbitrary
octet each and independent case folding. This does not prove equality
for arbitrary expanded names or proper stack updates by every caller.

The same harnesses check the RES-06 type partition and the IPv6 fallback
decision for all types, statuses and error variants. Only an A dependency
can schedule AAAA. An aliased NS target or NXDOMAIN prevents that retry.

### Selecting servers

The [route proofs](../proofs/routes.rs) check the first eligible suffix
for every question type and buffer length from 1 to 255 with sufficient
space for the examined label lengths. Label contents are arbitrary.
A two-label fixture checks the entire sequence, DS exclusion and root
termination. These checks exclude clock access and concurrent map updates.

The [referral proofs](../proofs/referral.rs) check insertion after
owner matching. An arbitrary IPv4 address tried twice with either private
address setting is stored exactly once if eligible, and otherwise omitted.
With an arbitrary IPv6 address already present, an eligible IPv4 address
is appended without changing the prior entry. These checks use the
[IP policy](../src/policy.rs), whose exclusions are tested independently
in the resolution harnesses. A fixed full list of 32 IPv4 addresses admits
an existing address and rejects any other last octet without changing
the list.

Two separate checks exercise the authority and address selection stages
for a root referral to a one-byte apex that names itself as its NS.
The first varies the query type, NS class and TTL. The second supplies
that target and one IPv4 record with arbitrary owner octet, class, TTL
and address. It checks exact owner matching, filtering, lifetime and the
first failure observation with either initial completeness flag. These
checks do not cover arbitrary sections or prove the caller passes the
correct result between stages.

### Classifying parsed sections

The [response classifier](../src/response.rs) consumes parsed sections and
returns a completed answer, alias, referral candidate or retry. It supplies
relative lifetimes. The resolver attaches a monotonic expiry and handles
the next exchange. The [response](../proofs/response.rs) and
[negative answer](../proofs/negative.rs) harnesses exercise the production
classifier with these section shapes.

- RES-03. One root A answer with arbitrary IPv4 bytes, TTL, record class,
  echoed type and class, and header flags restricted to NOERROR. Acceptance
  requires an authoritative, untruncated standard response and IN A match.
  A separate one-byte label case varies the requested, echoed and owner
  names independently to check ASCII case folding.
- RES-03. A single authoritative CNAME for a root A question redirects
  only on NOERROR or NXDOMAIN. Preserve the arbitrary one-byte target label
  and apply the TTL high-bit rule.
- RES-04. For the root or a one-byte label below it, vary all query types,
  TTLs and MINIMUM values, with an SOA at the root or exact owner.
  Three proofs share one classifier check. For a root query both owner
  choices name the root. For a child query the SOA comes from either the
  root or the child itself, checked separately. All use unwind 3. Check
  retry for contradictory apex NXDOMAIN and child-side DS NODATA, and
  the status and lifetime of accepted empty NOERROR or NXDOMAIN replies.
  A separate UDP integration test follows a referral to two authorities,
  retries both kinds of unusable denial and reuses the accepted answer.
- RES-01. With one authority NS and no answers, only a non-authoritative
  NOERROR with an IN NS reaches referral processing. The candidate still
  requires a closer cut before any server can be used.
- RES-03–04. Two authoritative CNAMEs for the same root owner must agree
  under ASCII folding. Each target has one arbitrary one-byte label. Reject
  conflicts and take the smaller effective TTL for matching targets. A
  zero-lifetime SOA for the alias target cannot override that lifetime.
- RES-03. For A and CNAME questions with a root CNAME and same-owner AAAA,
  reject exactly the IN conflict across all AAAA classes and both orders.
- RES-04. For a root A query with only an AAAA answer, reject NXDOMAIN
  with either SOA owner below. On NOERROR, an SOA at the
  root yields NODATA with the SOA-derived lifetime. An SOA one label below
  the root is rejected. This fixture uses a 90-second TTL and MINIMUM of 60.

These fixtures assume validated, consistent sections. They do not prove
arbitrary record combinations, referral traversal or behavior under packet loss.

### Retaining records

For RES-07 the [classifier proof](../proofs/response.rs) varies both
IPv4 addresses and both TTLs of a two-record authoritative answer.
The [compaction proof](../proofs/answer.rs) checks all input lengths
through eight and all equality patterns represented by byte values.
It verifies that the output prefix contains exactly the first occurrences
in order. This assumes a consistent equality relation. Larger sets use
a hash table of borrowed values. [Integration tests](../tests/recursive.rs)
cover that path with nonadjacent repeats, including a zero TTL, and
check the short path with case variants of nameserver targets.

An answer must remain usable after its DNS packet is dropped. Preserve the
record type and value, including the spelling of name labels, when moving
from borrowed wire data to owned values. See [RFC 1035 §3.3](https://www.rfc-editor.org/rfc/rfc1035#section-3.3)
and [RFC 3597 §4](https://www.rfc-editor.org/rfc/rfc3597#section-4).

The [answer harnesses](../proofs/answer.rs) check the conversion used in
RES-03 for all IPv4 and IPv6 octets, raw TXT and opaque payloads up to eight
bytes, and arbitrary MX preferences and SOA numeric fields. NS, CNAME, PTR
and MX names have one two-byte label. Each SOA name has one one-byte label.
These checks start with constructed RDATA and
[byte-checked name fixtures](dns-message.md#checked-name-fixtures).

The loopback test in [recursive.rs](../tests/recursive.rs) follows a root
referral, retries a truncated UDP answer over TCP and checks that a second
lookup with different capitalization shares the first result. Logical
server addresses map to local ephemeral ports. No public DNS is required.
