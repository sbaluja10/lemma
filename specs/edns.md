# EDNS(0) upstream transactions

Use `Resolver::new(Config::default(), EdnsTransport)` to opt in. The
[ordinary transport](dns-transport.md) continues to send a classic query.
Both implementations use the same transaction matching, random ID and
port selection, TCP framing and absolute deadline.

| Rule | Required behavior | Basis |
| --- | --- | --- |
| ED-01 | Add exactly one root OPT (type 41) in the additional section. Advertise UDP 1232, version 0, DO clear, no flags or options. | [RFC 6891 §§6.1–6.2](https://www.rfc-editor.org/rfc/rfc6891#section-6.1), [RFC 9715 §3](https://www.rfc-editor.org/rfc/rfc9715#section-3) |
| ED-02 | Require a root owner and at most one OPT, only in the additional section. Reject truncated option headers and lengths exceeding remaining data. Skip unknown well-framed options. | [RFC 6891 §6.1.2](https://www.rfc-editor.org/rfc/rfc6891#section-6.1.2) |
| ED-03 | Combine the high TTL octet of OPT with the header's four RCODE bits. Retry another server on unsupported extended errors, even when the base code alone looks successful. Never cache the OPT record. | [RFC 6891 §6.1.3](https://www.rfc-editor.org/rfc/rfc6891#section-6.1.3), local retry policy |
| ED-04 | A matching FORMERR without OPT triggers at most one new classic transaction under the original deadline. Disallow unsolicited OPT on classic replies. | [RFC 6891 §§6.2.2, 7](https://www.rfc-editor.org/rfc/rfc6891#section-7), local fallback policy |

The 1232-byte choice leaves space for a 40-byte IPv6 header and an
eight-byte UDP header at the IPv6 minimum MTU. Oversized untruncated EDNS
datagrams are ignored. Matched TC retries use the same question and OPT
over TCP, where the UDP size limit does not apply. One call to `Exchange`
counts as one resolver attempt. Including both TCP retries, ED-04 costs
at most four DNS requests per attempt. Timeouts do not trigger downgrade.
A valid classic success without OPT is accepted for interoperability.

The base [wire codec](dns-message.md) keeps opaque OPT bytes. The resolver
and both built-in transports apply the additional checks while parsing.
No DNSSEC validation, EDNS Client Subnet, cookies or option-specific
interpretation is provided.

## Verification evidence

[The query harness](../proofs/query_wire.rs) checks every byte of the query
for arbitrary name bytes of lengths 1–255, with and without OPT. A
[callback model](../proofs/transport.rs)
checks the EDNS attempt sequence, including both error paths. Only a
successful legacy indication permits a second call. It must disable
EDNS and pass the same deadline. The model excludes actual socket I/O.

[Three Kani harnesses](../proofs/edns.rs) check every base code and OPT TTL, section placement, duplicate handling, the fallback
decision and rejection of a single arbitrary one-byte owner label. For
all byte strings through length eight, the option scanner accepts exactly
the empty sequence, a complete single option or two zero-length options.

The fourth [Kani harness](../proofs/edns.rs) checks ED-03 at the resolver's
wire input. In a fixture with a root IN A question, a single root A answer
and an empty OPT, vary every header flag word, extended code octet, address
and TTL. Any nonzero extended code rejects the packet before classification.
For a zero extended code the parser returns the original packet slice
and preserves all header flags. The [A record proof](../proofs/records.rs)
checks address and TTL decoding separately. Ordinary base errors remain
the classifier's responsibility. These proofs exclude retry scheduling
and cache mutation.

[Loopback tests](../tests/edns.rs) exercise actual UDP and TCP exchanges,
including a legacy retry, response sizes above 512, malformed options,
a BADVERS response containing an A answer and preservation of OPT on TCP
retry. The proofs exclude socket behavior and arbitrary message traversal.
