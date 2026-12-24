# Bounded QNAME minimisation

Set `Config::minimise_qname` to reduce the name information sent to
upstream servers. It is disabled by default. The option works with
classic DNS and EDNS(0). The example accepts `--minimise`.

## Resolution rules

- QM-01. Begin with the closest eligible cached delegation. For DS, omit
  the exact child cut. For intermediate questions send only a whole-label
  suffix with type A, independent of the requested type. See
  [RFC 9156 §§2.1–2.2](https://www.rfc-editor.org/rfc/rfc9156#section-2.1).
- QM-02. Expose one additional label per step for the first four steps.
  Then divide the hidden labels across the remaining steps, putting any
  larger groups last. A forward path reaches the requested name in at
  most ten steps when each delegation advances as far as the probe.
  After nine successful probes use the original question. Every actual
  request, including fallback and dependencies, consumes the shared
  exchange budget. See [RFC 9156 §2.3](https://www.rfc-editor.org/rfc/rfc9156#section-2.3).
- QM-03. Check referrals against the probe's name and current authority.
  On an authoritative non-referral, advance within the same zone. Do not
  follow intermediate CNAMEs or infer descendant NXDOMAIN. An alternate
  parent starts at its own prior disclosure level. See
  [RFC 9156 §3](https://www.rfc-editor.org/rfc/rfc9156#section-3).
- QM-04. Within one resolution, reuse a successful probe only for its
  name, type, destination and authority. Preserve the original absolute
  expiry. Do not publish probe answers to the shared answer cache.
- QM-05. Across resolutions, a live authoritative positive or NODATA
  response to an intermediate A probe permits one disclosure step for
  that exact suffix, zone and server address. This is a local variation
  of [RFC 9156 §3 steps 5 and 6c](https://www.rfc-editor.org/rfc/rfc9156#section-3).
  Store only progress metadata. Never answer an actual client question
  from this hint or refresh its expiry on use. NXDOMAIN, aliases,
  referrals and failures do not create these hints.

The original type can differ between lookups because the intermediate
question is always A. For example, after probing `lab.example. A`
during an A lookup, the same server may skip that probe on a sibling
AAAA lookup. A direct query for `lab.example. A` still requires an
ordinary answer. The separate hint table holds at most `cache_capacity`
suffixes and is absent when capacity is zero or minimisation is off.
A different endpoint or zone must probe again. Changing delegations can
leave hints stale until their TTL expires, as with other cached DNS data.

For an AAAA lookup of `secret.branch.child.example.`, the root can see
`example. A`, the next parent `child.example. A`, and the child
`branch.child.example. A` before the original question. Actual progress
depends on returned delegations and cache hits.

This is a bounded variation of the RFC algorithm. When the next suffix
is the full name, Lemma immediately sends the original type. A parent
may therefore see the original question for a child apex. Lemma does
not issue a separate full-name A probe to hide the type or reuse arbitrary
cached intermediate RRsets. [DNAME redirects](dname.md) restore the hidden
prefix before restarting resolution. Minimisation
does not authenticate or encrypt queries.

## Evidence

[Minimisation harnesses](../proofs/minimise.rs) check that label counts
advance without overflow, that a ten-step schedule reaches the full
name for all DNS label counts, and that a binary two-byte label remains
intact in a three-label fixture. For all 0–127 label counts, valid
zone and disclosure depths and rounds 0–9, a separate check verifies
the exact grouping by quotient bounds. A child resets its zone-local
count and inherits the advanced round only for a probe. The parent value
remains unchanged. Selection uses the probe name and type A or the
original name and type, for every 16-bit type. These proofs assume
valid names and exclude the resolver's stack of pending alternatives.

[Iteration proofs](../proofs/iteration.rs) check the action after a
classified answer, CNAME, referral or overflow. A shorter probe can only
advance on an answer or CNAME. A final nameserver dependency rejects
a CNAME. A second check varies two one-octet authority labels, probe
status and an optional expiry token. Only a successful probe can be
saved. A replay under the same case-insensitive authority returns the
original token unchanged. The enclosing transaction map is assumed to
supply the right question and server.

The QM-05 proof checks the hit predicate for all pairs of IPv4 and IPv6
addresses, all pairs of 64-bit clock ticks and two one-octet zone labels.
It assumes the correct suffix lookup and a valid hint. Hashing, publication
and real time are outside this proof.

[Scripted tests](../tests/recursive.rs) check the actual upstream trace,
including an intermediate alias, reuse of a matching probe, restoration
of the parent's disclosure level after failure, live and zero-TTL hints,
endpoint changes, disabled storage, and a maximum-length
name with budgets immediately below and at the ten-step bound.
