# DNAME substitution

[The codec](dns-message.md) represents type 39 as `Rdata::Dname`.
[The resolver](recursive-resolution.md) returns an owned `Value::Dname`
for an exact DNAME question. The example accepts `DNAME`.

| Rule | Behavior | Basis |
| --- | --- | --- |
| DN-01 | Parse exactly one absolute, uncompressed target. Write the target literally even if a suffix occurs earlier. | [RFC 6672 §§2.1, 2.5](https://www.rfc-editor.org/rfc/rfc6672#section-2.5) |
| DN-02 | Replace only a strict, whole-label ancestor, comparing ASCII letters case-insensitively. Preserve prefix octets and target spelling. The owner itself is unchanged. | [RFC 6672 §§2.2–2.3](https://www.rfc-editor.org/rfc/rfc6672#section-2.2) |
| DN-03 | For an authoritative redirect within the current zone, synthesize a CNAME. Reject disagreeing targets. Bound the result by both applicable TTLs, including zero. | [RFC 6672 §3.1](https://www.rfc-editor.org/rfc/rfc6672#section-3.1) |
| DN-04 | Return the synthesized record to CNAME callers. For other questions restart at the substituted name under the same deadline, cycle detection and work budget. Report `NameTooLong` before sending a name over 255 bytes. | [RFC 6672 §3.4.1](https://www.rfc-editor.org/rfc/rfc6672#section-3.4.1) |
| DN-05 | If an intermediate probe triggers substitution, restore the still-hidden prefix and follow the resulting name. | [RFC 9156 §3 step 6b](https://www.rfc-editor.org/rfc/rfc9156#section-3) |

Lemma does not validate DNSSEC. It gives an exact DNAME answer zero
cache lifetime and never stores a reusable subtree rewrite. Completed
lookups are cached only for their specific questions. Multiple applicable
DNAMEs in one answer are rejected as ambiguous. An NS address dependency
may not redirect. These are local policies.

## Evidence

[Three Kani harnesses](../proofs/dname.rs) exercise DN-01 and DN-02.
Every two-octet RDATA value in a fixed DNAME message is rejected, including
a compression pointer to an earlier root. For a two-byte prefix label,
one-byte owner and one-byte target, every payload combination preserves the
prefix and replaces exactly a matching ancestor. A binary-label fixture
excludes a false suffix starting inside label data.

The [decision proof](../proofs/response.rs) checks DN-03 after substitution.
For every base response code, authority bit, effective TTL and pair of
one-octet target labels, accept only authoritative NOERROR or NXDOMAIN
with an absent or matching CNAME. Compare letters without case and preserve
the substituted spelling. For overflow, accept only authoritative NOERROR
or YXDOMAIN with no CNAME. Selecting the DNAME owner is outside this proof.

The [iteration proofs](../proofs/iteration.rs) check DN-04 and DN-05
after a probe. For arbitrary one-byte prefix, suffix and replacement
labels, every type and expiry, a client gets a synthesized CNAME for
type 5 and follows the target for other types. A nameserver lookup
rejects this redirect. A second fixture restores a two-byte wire prefix
to targets of 252–255 bytes. Exactly the results over 255 bytes return
`NameTooLong`. Overlong rewrites cannot publish a new route hint.
These checks begin with a classified step and stop before any next query.

[Integration tests](../tests/recursive.rs) exercise literal output,
a matching or inconsistent supplied CNAME, zero TTL, direct owner
queries, overflow and a rewrite discovered during minimisation. They do
not establish arbitrary chain correctness or DNSSEC authenticity.
