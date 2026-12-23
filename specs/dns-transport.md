# Blocking upstream DNS transport

`DnsTransport` implements `Exchange`. One call addresses one server and returns
the complete DNS wire message, without a TCP length prefix. The caller handles
server selection, retries after failure, and interpretation of the records.

## Exchange contract

| ID | Requirement | Basis |
| --- | --- | --- |
| TR-R01 | Send a standard query with a fresh random 16-bit ID, RD clear, one question for the supplied absolute name and type, class IN, and no other sections. | [RFC 1035 §4.1](https://www.rfc-editor.org/rfc/rfc1035#section-4.1), [RFC 5452 §9.2](https://www.rfc-editor.org/rfc/rfc5452#section-9.2) |
| TR-R02 | Bind a fresh IPv4 or IPv6 UDP socket to an OS-selected ephemeral port and connect it to the supplied address and port. Ignore unrelated datagrams. | [RFC 5452 §9.1](https://www.rfc-editor.org/rfc/rfc5452#section-9.1) |
| TR-R03 | Require QR set, matching ID, opcode, RD and CD, and exactly one matching question. Compare the name with ASCII case folding and compare type and class exactly. | [RFC 4343 §3](https://www.rfc-editor.org/rfc/rfc4343#section-3), [DNS header](dns-header.md), RFC 5452 §9.1 |
| TR-R04 | Only a matching UDP response with TC set triggers a single TCP retry to the same endpoint. The question must be complete even if later sections are missing. Resend the same query with a two-octet big-endian length. | [RFC 1035 §4.2](https://www.rfc-editor.org/rfc/rfc1035#section-4.2), [RFC 7766 §6.2.1](https://www.rfc-editor.org/rfc/rfc7766#section-6.2.1) |
| TR-R05 | Return only matching, non-truncated replies accepted by the [message codec](dns-message.md). Preserve the original bytes and all response codes. Ignore malformed UDP data. Reject a mismatched, truncated or malformed complete TCP frame with `InvalidData` and a prematurely closed frame with `UnexpectedEof`. | Local policy |
| TR-R06 | Share one absolute monotonic deadline across UDP, TCP connect and every partial read and write. An already expired deadline sends nothing. Expiry returns `TimedOut`. Other socket errors propagate. | Local policy |

The OS chooses the ephemeral port and determines timeout granularity. Scheduling
and syscall overhead can delay a timed-out return. Matching a reply does not
authenticate its contents or establish authority for any records.
