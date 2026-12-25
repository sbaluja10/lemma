# Blocking upstream DNS transport

`DnsTransport` implements `Exchange`. One call addresses one server and returns
the complete DNS wire message, without a TCP length prefix. The caller handles
server selection, retries after failure, and interpretation of the records.

[EDNS(0)](edns.md) is available through `EdnsTransport`. Its OPT and
legacy retry rules extend the classic exchange contract below. The
classic transport rejects unsolicited OPT on complete replies.

Each [attempt](limits-interfaces.md) binds a question, destination and deadline.
Call `attempt.issue(Protocol::Udp)?` or `attempt.issue(Protocol::Tcp)?` for
each outbound query and consume the permit with `send`. A failed UDP send
ends that attempt. Partial writes of the same TCP frame share a permit.
The default endpoint hook preserves the server address. A transport that
routes through another endpoint must supply it before permit issuance.
The resolver counts attempts against the resulting IP, independent of port.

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

The [query and question harnesses](../proofs/query_wire.rs) and
[transport harnesses](../proofs/transport.rs) cover the following properties.

- TR-R01, TR-R04. For all 1–255 byte strings as the expanded name, every
  ID and type, with or without EDNS, the entire outbound frame matches,
  including the TCP length and optional root OPT. The encoder assumes
  the input is already a validated name. UDP skips the prefix.
- TR-R04–05. For a matching root A response header and question with zero
  padding, all receive lengths through the spare byte respect the classic
  and EDNS limits. Oversize input is ignored even when TC is set.

- TR-R01–02. For every 32-bit draw, the low 16 bits select the ID and
  the high 14 bits select the port offset. Uniformity depends on the OS
  random source. Socket binding and NAT behavior are outside this proof.
- TR-R03. For every byte string up to 17 bytes, matching a root question
  agrees with an independent wire predicate for arbitrary IDs and types.
- TR-R03. For every expanded name length from 1 to 255 and arbitrary
  packets through 271 bytes, the field check requires the exact ID,
  header flags covered by the contract, question count, type, class and
  sufficient bytes. It returns the exact candidate name slice and TC bit.
  A separate check varies every octet of two 63-byte labels and compares
  matching with an independent ASCII fold. These checks leave arbitrary
  multi-label case comparisons outside the proof.
- TR-R04–05. For two root A datagrams followed by timeout, vary ID match,
  TC, validation success and the legacy retry signal for each UDP reply
  and a possible TCP reply. The first matching TC triggers one TCP attempt
  even if the datagram body would fail validation. An earlier accepted
  answer ends the transaction. The proof checks the resulting bytes,
  timeout, TCP EOF, rejection of invalid TCP data and receive buffer size.
  It assumes the socket and body-validation callbacks supply these outcomes.
- TR-R03–04. For questions with a single one-byte label and replies up
  to 20 bytes, UDP ignores exactly the mismatches and requests TCP exactly
  for matching replies with TC set. This decision precedes body validation.

- TR-R02. For any 16 draws and 0–16 initial port collisions, retry each
  collision until success, exhaustion, a draw timeout or a permission
  error. Each attempt uses the corresponding port and any success returns
  the matching ID. This assumes the callbacks report their outcome correctly.
- TR-R04. For a six-byte outbound frame, every combination of partial
  writes offers exactly the unsent suffix. A zero write returns WriteZero.
- TR-R04–05. For every two-byte prefix, the reader requests exactly the
  declared body size. With an immediate EOF after the prefix, only zero
  length completes framing. An empty body still fails DNS validation.
  For bodies up to four bytes, all splits of a seven-byte stream and all
  early EOF positions preserve the body or report UnexpectedEof. No byte
  from the following frame is consumed.
- TR-R06. For a simulated countdown of 0–3 ticks and 0–255 transient
  failures, each attempt receives the remaining time. A success or
  permission error at expiry becomes TimedOut. Retries can independently
  return Interrupted, WouldBlock or TimedOut.

[Loopback tests](../tests/transport.rs) exercise real sockets, framing,
malformed responses and deadlines. The proofs assume conforming I/O
callbacks. They exclude kernel behavior, wall-clock scheduling, complete
message validation and arbitrary-length sequences of partial reads.
