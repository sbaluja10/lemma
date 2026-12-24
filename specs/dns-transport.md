# Blocking upstream DNS transport

`DnsTransport` implements `Exchange`. One call addresses one server and returns
the complete DNS wire message, without a TCP length prefix. The caller handles
server selection, retries after failure, and interpretation of the records.

[EDNS(0)](edns.md) is available through `EdnsTransport`. Its OPT and
legacy retry rules extend the classic exchange contract below. The
classic transport rejects unsolicited OPT on complete replies.

## Exchange contract

| ID | Requirement | Basis |
| --- | --- | --- |
| TR-R01 | Send a standard query with a fresh random 16-bit ID, RD clear, one question for the supplied absolute name and type, class IN, and no other sections. | [RFC 1035 §4.1](https://www.rfc-editor.org/rfc/rfc1035#section-4.1), [RFC 5452 §9.2](https://www.rfc-editor.org/rfc/rfc5452#section-9.2) |
| TR-R02 | Bind a fresh IPv4 or IPv6 UDP socket to a freshly randomized source port independent of the ID and connect it to the supplied address and port. Ignore unrelated datagrams. | [RFC 5452 §§9.1–9.2](https://www.rfc-editor.org/rfc/rfc5452#section-9.1) |
| TR-R03 | Require QR set, matching ID, opcode, RD and CD, and exactly one matching question. Compare the name with ASCII case folding and compare type and class exactly. | [RFC 4343 §3](https://www.rfc-editor.org/rfc/rfc4343#section-3), [DNS header](dns-header.md), RFC 5452 §9.1 |
| TR-R04 | Only a matching UDP response with TC set triggers a single TCP retry to the same endpoint. The question must be complete even if later sections are missing. Resend the same query with a two-octet big-endian length. | [RFC 1035 §4.2](https://www.rfc-editor.org/rfc/rfc1035#section-4.2), [RFC 7766 §6.2.1](https://www.rfc-editor.org/rfc/rfc7766#section-6.2.1) |
| TR-R05 | Return only matching, non-truncated replies accepted by the [message codec](dns-message.md). Preserve the original bytes and all response codes. Ignore malformed UDP data. Reject a mismatched, truncated or malformed complete TCP frame with `InvalidData` and a prematurely closed frame with `UnexpectedEof`. | Local policy |
| TR-R06 | Share one absolute monotonic deadline across UDP, TCP connect and every partial read and write. An already expired deadline sends nothing. Expiry returns `TimedOut`. Other socket errors propagate. | Local policy |

Each bind attempt uses one fresh 32-bit draw from `getrandom`. The low 16 bits
supply the ID and the high 14 select uniformly from the IANA dynamic/private
range (49152–65535). Retry only `AddrInUse`, up to 16 attempts total under the
same deadline. Return the last error on exhaustion. Entropy and other bind
errors propagate immediately. There is no fixed or automatic port fallback.

Explicit binds do not consult the host's automatic allocation range or its
exclusions. Deployments should permit this range for outbound DNS and account
for local reservations. NAT can change the externally visible port.

UDP receive buffers have one byte beyond the active limit, 512 octets
for classic DNS ([RFC 1035 §4.2.1](https://www.rfc-editor.org/rfc/rfc1035#section-4.2.1))
and 1232 for EDNS. Discard datagrams exceeding that limit before checking
TC or accepting a valid-looking prefix. Socket errors, including an OS
report of an oversized datagram, propagate to the caller. TCP uses the
independent two-octet frame length.

The OS determines timeout granularity. Scheduling
and syscall overhead can delay a timed-out return. Matching a reply does not
authenticate its contents or establish authority for any records.

## Verification evidence

The [Kani harnesses](../proofs/transport.rs) cover three properties.

- TR-R01–02. For every 32-bit draw, the low 16 bits select the ID and
  the high 14 bits select the port offset. Uniformity depends on the OS
  random source. Socket binding and NAT behavior are outside this proof.
- TR-R03. For every byte string up to 17 bytes, matching a root question
  agrees with an independent wire predicate for arbitrary IDs and types.
- TR-R03–04. For questions with a single one-byte label and replies up
  to 20 bytes, UDP ignores exactly the mismatches and requests TCP exactly
  for matching replies with TC set. This decision precedes body validation.

[Loopback tests](../tests/transport.rs) exercise socket behavior, framing,
malformed responses and deadlines. They do not prove TR-R05 or TR-R06.
