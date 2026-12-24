# Local answers for special-use DNS names

Use the last complete labels of an absolute name with ASCII case folding.
Apply the policy to supported IN questions before walking a delegation,
including CNAME targets. Exclude locally handled NS names from both glue
selection and address discovery. An application can query a loopback
address, but the resolver must never treat that synthesized address as a
learned nameserver endpoint.

| Name and all descendants | Default answer | Basis |
| --- | --- | --- |
| `localhost.` | A returns 127.0.0.1, AAAA returns ::1, other supported types yield NODATA | [RFC 6761 §6.3](https://www.rfc-editor.org/rfc/rfc6761#section-6.3) |
| `invalid.` | NXDOMAIN | [RFC 6761 §6.4](https://www.rfc-editor.org/rfc/rfc6761#section-6.4) |
| `onion.` | NXDOMAIN | [RFC 7686 §2](https://www.rfc-editor.org/rfc/rfc7686#section-2) |
| `test.` | NXDOMAIN | [RFC 6761 §6.2](https://www.rfc-editor.org/rfc/rfc6761#section-6.2) |
| RFC 1918 IPv4 reverse zones | NXDOMAIN | [RFC 6761 §6.1](https://www.rfc-editor.org/rfc/rfc6761#section-6.1) |

The reverse zones under `in-addr.arpa.` are `10`, `168.192` and
`16.172` through `31.172` inclusive. Set `Config::forward_private_zones`
only with roots that serve the intended private namespace. It enables
upstream resolution for these zones and `test.` only. The separate
`allow_private` switch controls learned destination addresses.

Local policy uses zero TTL, so synthesized results do not outlive their
lookup. This is a library decision. RFC 6761 allows immediate negative
responses for private reverse names and does not prescribe this lifetime.
Example domains follow normal resolution per RFC 6761 §6.5. This list
does not cover all special-use registrations or multicast DNS.

## Evidence

[Three Kani harnesses](../proofs/special.rs) exercise the production policy.

- For every type, forwarding flag, two-byte prefix label and ASCII casing
  of localhost, the selected result matches the type table.
- With arbitrary two-byte prefix labels, types and forwarding flags, fixed
  mixed-case onion, invalid and test suffixes obey the override rules.
- The subnet predicate accepts exactly decimal 16–31 for an arbitrary
  two-byte subnet under 172, and only 168 among three-byte subnets under
  192. Three-byte subnets under 10 are unconstrained.

[Integration tests](../tests/recursive.rs) check that aliases, private
reverse queries, binary labels and supplied glue obey the network boundary.
The proofs do not establish the absence of every possible network call.
