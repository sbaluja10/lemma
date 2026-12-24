# Sandbox destination policy

These are local authorization choices. The engine performs no DNS lookups
and does not alter DNS protocol behavior. ASCII folding follows RFC 4343 §3.
Wildcard matching here is independent of authoritative DNS wildcards.

| ID | Requirement | Tests in tests/egress.rs |
| --- | --- | --- |
| EGR-01 | Deny unknown IDs, empty policies and unmatched destinations. Reject an invalid policy as a unit. | live_updates, invalid_rules |
| EGR-02 | Fold ASCII case, allow one trailing dot and match exact hosts or a leading wildcard at label boundaries including the apex. | names, invalid_rules |
| EGR-03 | Match IPs and CIDRs within their address family. Normalize mapped IPv6 literals to IPv4 and reject mapped CIDR rules. | networks |
| EGR-04 | Replace or remove a policy atomically for one ID. Checks begun after return see the new state or a later update. | live_updates |
| EGR-05 | Authorize the name and pinned IP together before opening TCP. | tcp_requires_both_permissions_before_dial |
| EGR-06 | Attribute failures by sandbox and stage. Check names before host resolution and reauthorize the pinned endpoint. | attributed_policy_and_resolution, attributed_tcp_and_http |
| EGR-07 | Bound diagnostic history and suppress scope guesses on incomplete evidence. | scope_controls, distinct_causes, expiry_and_capacity (src/diagnosis.rs) |

[Implementation](../src/egress.rs) and [verification scope](evidence.md).
Accept ASCII letters, digits and interior hyphens in labels of 1–63 bytes,
up to 253 bytes without the root dot. Supply international names as A-labels.
Reject decimal and hexadecimal numeric final labels. Use typed addresses for
IP checks. CIDRs mask host bits and accept decimal prefix lengths.

The host binds each ID to a trusted sandbox lifetime, serializes updates
in the intended order and removes the binding before reuse. A read lock
covers a single decision. Checks already in progress may use the old policy.
The host must enforce the result, verify that a permitted name matches the
actual connection, and handle already-open connections. A name decision and
an IP decision are independent and can observe different versions.

## Host TCP connector

EGR-05 requires both the name and address permissions in the same policy
version before dialing the supplied socket address. The regression test
`tcp_requires_both_permissions_before_dial` checks accepted connections,
denial before dialing, revocation and replacement between disjoint rules.
The check ends before blocking I/O. Replacement cannot cancel an authorized
dial or revoke a connected stream. This API does not resolve names, check
ports, authenticate peers or mediate sockets opened outside it.

## Incident correlation

[Diagnoser](../src/diagnosis.rs) uses local arrival time and the most recent
bounded window of outcomes. A route is a host and destination pair. Compare
only exact failure kinds, starting with the oldest retained matching failure
on that route. A peer is a different sandbox on the same route.

- Repeated failure with a successful peer suggests sandbox scope.
- A failing peer indicates a shared symptom. Also failing on another
  destination while another host succeeds on the original suggests host scope.
- Failure on another host and success on another destination from the
  original host suggest destination scope.
- Contradictory comparisons can yield mixed evidence. Early eviction
  suppresses inference until the missing events age out. Policy denials and
  HTTP responses are direct observations regardless of window contents.

These are local triage rules. Outcomes may reflect correlated workloads,
retries, or transient congestion. Never change enforcement based on a guess.
