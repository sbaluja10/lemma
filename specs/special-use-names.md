# Local answers for special-use DNS names

Use the last complete labels of an absolute name with ASCII case folding.
Apply the policy to supported IN questions before walking a delegation,
including CNAME targets. Exclude locally handled NS names from both glue
selection and address discovery. An application can query a loopback
address, but the resolver must never treat that synthesized address as a
learned nameserver endpoint.

| ID | Name and all descendants | Default answer | Basis |
| --- | --- | --- | --- |
| LOC-01 | `localhost.` | A returns 127.0.0.1, AAAA returns ::1, other supported types yield NODATA | [RFC 6761 §6.3](https://www.rfc-editor.org/rfc/rfc6761#section-6.3) |
| LOC-02 | `invalid.` | NXDOMAIN | [RFC 6761 §6.4](https://www.rfc-editor.org/rfc/rfc6761#section-6.4) |
| LOC-03 | `onion.` | NXDOMAIN | [RFC 7686 §2](https://www.rfc-editor.org/rfc/rfc7686#section-2) |
| LOC-04 | `test.` | NXDOMAIN | [RFC 6761 §6.2](https://www.rfc-editor.org/rfc/rfc6761#section-6.2) |
| LOC-05 | Local reverse zones | See below | [RFC 6303 §§3–4](https://www.rfc-editor.org/rfc/rfc6303#section-3), [RFC 6598 §4](https://www.rfc-editor.org/rfc/rfc6598#section-4) |

## Local reverse zones

An exact zone name has NS and SOA records. Other supported questions at
that name return NODATA. Descendants return NXDOMAIN. NS points to the
zone itself. SOA uses the zone for MNAME, `nobody.invalid.` for RNAME and
a zero negative lifetime. These are library results without a server AA
bit. Localhost PTR mappings are outside this empty-zone policy.

- IPv4 includes the RFC 1918 blocks, 0/8, 127/8, 169.254/16, all three
  TEST-NET blocks, the limited broadcast address and shared 100.64/10.
- IPv6 includes the unspecified and loopback addresses, fd00::/8,
  fe80::/10, 2001:db8::/32 and 3fff::/20. Match whole nibble labels in
  reverse order. Serving an empty zone at `0.f.f.f.3.ip6.arpa.` is a local
  policy for the [RFC 9637 §6](https://www.rfc-editor.org/rfc/rfc9637#section-6)
  documentation prefix.

Set `Config::forward_private_zones` only with trusted private roots that
handle these questions locally. This single switch delegates all listed
reverse zones and `test.` to those roots. Per-zone overrides and custom
SOA settings are not implemented. The separate `allow_private` switch
controls learned destination addresses.

Local policy uses zero TTL, so synthesized results do not outlive their
lookup. This is a library decision. RFC 6761 allows immediate negative
responses for private reverse names and does not prescribe this lifetime.
Example domains follow normal resolution per RFC 6761 §6.5. This list
does not cover all special-use registrations or multicast DNS.

## Evidence

[Kani harnesses](../proofs/special.rs) exercise the production policy.

- For every 0–63 byte final label, type and forwarding flag, the classifier
  either returns the specified local result, delegates to the reverse
  handler for ARPA, or declines to answer. This assumes the caller supplied
  the final label. The empty slice stands for root.
- For every type, forwarding flag, two-byte prefix label and ASCII casing
  of localhost, the selected result matches the type table.
- With arbitrary two-byte prefix labels, types and forwarding flags, fixed
  mixed-case onion, invalid and test suffixes obey the override rules.
- The subnet predicate accepts exactly decimal 16–31 for an arbitrary
  two-byte subnet under 172, and only 168 among three-byte subnets under
  192. Three-byte subnets under 10 are unconstrained.
- The shared subnet check accepts exactly decimal 64–127 for arbitrary
  two- and three-byte labels without leading zeroes.
- For three single-octet labels in network order, the IPv6 check recognizes
  the local and link-local prefixes in either ASCII case. A separate
  five-label check accepts the documentation prefix 3fff0 exactly.
- For every type and apex flag the empty-zone answer follows the table
  above. This assumes correct selection of the zone.

The forward-name fixtures assert that no reverse lookup is invoked. Tests
cover the connection from full reverse names to the individual predicates,
including both 32-nibble IPv6 names and adjacent public ranges.

[Integration tests](../tests/recursive.rs) check that aliases, private
reverse queries, binary labels and supplied glue obey the network boundary.
The proofs do not establish the absence of every possible network call.
