# DNS header

This specification defines the contract for decoding and encoding the fixed
DNS header. The [README](../README.md) describes the implemented API.

## Wire format

| ID | Requirement | Source |
| --- | --- | --- |
| HDR-R01 | Each DNS message starts with a header. The six 16-bit words occupy 12 octets. | [RFC 1035 §4.1](https://www.rfc-editor.org/rfc/rfc1035#section-4.1) and [§4.1.1](https://www.rfc-editor.org/rfc/rfc1035#section-4.1.1) |
| HDR-R02 | The most significant octet of each numeric field comes first. | [RFC 1035 §2.3.2](https://www.rfc-editor.org/rfc/rfc1035#section-2.3.2) |
| HDR-R03 | The fields occupy the positions below. | [RFC 1035 §4.1.1](https://www.rfc-editor.org/rfc/rfc1035#section-4.1.1) and the [IANA DNS Header Flags registry](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#dns-parameters-12) |
| HDR-R04 | Senders clear the remaining reserved bit. Servers ignore unassigned query flags and do not copy them into replies. | [RFC 1035 §4.1.1](https://www.rfc-editor.org/rfc/rfc1035#section-4.1.1), [RFC 8906 §3.1.3](https://www.rfc-editor.org/rfc/rfc8906#section-3.1.3) and [§4](https://www.rfc-editor.org/rfc/rfc8906#section-4) |
| HDR-R05 | A reply copies the query ID, OPCODE and RD. A security-aware server also copies CD. | [RFC 1035 §4.1.1](https://www.rfc-editor.org/rfc/rfc1035#section-4.1.1) and [RFC 4035 §3.2.2](https://www.rfc-editor.org/rfc/rfc4035#section-3.2.2) |

Offsets start at the first octet of the DNS message.

| Octets | Field | Meaning |
| --- | --- | --- |
| 0–1 | ID | Transaction identifier |
| 2–3 | Flags and codes | Operation, status and control bits |
| 4–5 | QDCOUNT | Question entries |
| 6–7 | ANCOUNT | Answer records |
| 8–9 | NSCOUNT | Authority records |
| 10–11 | ARCOUNT | Additional records |

In the flags word, bit 0 is the most significant bit.

| Bits | Field | Meaning |
| --- | --- | --- |
| 0 | QR | Query (0) or response (1) |
| 1–4 | OPCODE | Operation code |
| 5 | AA | Authoritative answer |
| 6 | TC | Truncated message |
| 7 | RD | Recursion desired |
| 8 | RA | Recursion available |
| 9 | Z | Reserved |
| 10 | AD | Authentic data |
| 11 | CD | Checking disabled |
| 12–15 | RCODE | Low four bits of the response code |

## Codec contract

These are Lemma's API and validation decisions.

- **HDR-D01** — Decode the first 12 octets independently of the body.
  Checking whether the declared entries exist belongs to the message parser.
- **HDR-D11** — The return type of `parse_header` is `Result<Header, HeaderError>`.
  For inputs shorter than 12 octets, return the `HeaderTooShort` variant of
  `HeaderError` with `expected` equal to 12 and `actual` equal to the input length.
  Otherwise, return the decoded header.
- **HDR-D02–D03** — Preserve every opcode. The resolver decides which operations
  it supports.
- **HDR-D04–D06** — Group decoded fields in `Flags`. Use booleans for single bits
  and distinct `Opcode` and `BaseRcode` types for the two four-bit values. Reject
  integers outside 0–15 to prevent silent truncation. `BaseRcode` excludes the
  eight bits carried in the EDNS OPT record ([RFC 6891 §6.1.3](https://www.rfc-editor.org/rfc/rfc6891#section-6.1.3)).
- **HDR-D07–D10** — Preserve Z when decoding and re-encoding an existing header.
  Clear Z when constructing a new message. Ignore Z in incoming queries.
  For an incoming response with Z set, report a non-fatal diagnostic and
  continue validation. This diagnostic is Lemma policy.
- **HDR-D12** — `Header::query(id)` starts a standard query with one question
  and RD clear. `Header::response_to` assumes a query whose questions will
  be echoed. It sets QR, copies ID, QDCOUNT, OPCODE, RD and CD, and clears
  other flags and record counts. The caller fills in the result and sections.
  Neither constructor validates the operation or constructs the body.

## Acceptance criteria

These criteria describe expected behaviour. They do not assert proof coverage.

| Properties | Basis | Evaluation |
| --- | --- | --- |
| HDR-P01 | HDR-R01, HDR-D11 | For each length from 0 through 11, require `HeaderTooShort` with `expected` equal to 12 and `actual` equal to that length. |
| HDR-P02 | HDR-R01, HDR-D01 | Every input of at least 12 octets must decode successfully. |
| HDR-P03 | HDR-D01, HDR-D11 | Parsing must never panic, regardless of input length or contents. |
| HDR-P04 | HDR-D01 | Keep the first 12 octets fixed and vary the suffix. The decoded header must stay identical. |
| HDR-P05–P06 | HDR-R02–R03, HDR-D02–D03 | Compare decoded fields with independently specified wire examples, including unassigned opcodes and asymmetric byte pairs. |
| HDR-P07–P09 | HDR-D06 | Check all 256 byte values for each type. Accept and preserve 0–15 exactly. Reject 16–255. Every constructed value must fit in four bits. |
| HDR-P10–P12 | HDR-R03, HDR-D04–D06 | Check both round-trip directions across all 65,536 flag combinations. Check each bit position independently so matching encoder and decoder errors cannot cancel out. |
| HDR-P13–P14 | HDR-R04, HDR-D07–D10 | Check both Z values on replay and require zero on new messages. Check query and response handling separately. |
| HDR-P15–P16 | HDR-R01–R03, HDR-D10 | Encoding any representable header must produce exactly 12 octets. Decoding them must recover every original field. |
| HDR-P17 | HDR-R05, HDR-D12 | Verify the query defaults and the exact set of fields transferred into a reply. |

## Verification evidence

### Header parser

Run `kani proofs/header.rs` to check the [parser](../src/lib.rs) with the
[header harnesses](../proofs/header.rs).

| Harness | Scope |
| --- | --- |
| `rejects_short_headers` | Every input of length 0–11 returns `HeaderTooShort` with the correct expected and actual lengths (HDR-P01). |
| `reads_six_fields_in_network_order` | For all 12-byte headers, each raw word equals 256 times its first byte plus its second byte. Re-encoding reproduces the entire header (HDR-P05–P06, HDR-P13). |
| `ignores_bytes_after_the_header` | For every message of length 12–65,535, parsing gives the same result as parsing its first 12 bytes (HDR-P04). |
| `serializes_exactly_twelve_bytes` | Every independently constructed header encodes to 12 bytes and decodes to its original fields (HDR-P15–P16). |
| `outgoing_clears_only_z` | Outgoing bytes equal lossless bytes with only Z cleared for both queries and responses (HDR-P14). |
| `creates_standard_iterative_query` | Every ID produces a one-question query with zero flags and record counts (HDR-P17). |
| `reply_echoes_query_fields` | For any query header, the reply sets QR, copies only the specified fields and resets record counts (HDR-P14, HDR-P17). |

Together these cover successful decoding and panic safety (HDR-P02–P03)
within the stated bounds. The upper bound comes from the two-octet TCP
length field ([RFC 1035 §4.2.2](https://www.rfc-editor.org/rfc/rfc1035#section-4.2.2)).
Longer Rust slices remain outside this proof.

### Flags

Run `kani proofs/flags.rs` to check the [flags codec](../src/flags.rs)
with the [flags harnesses](../proofs/flags.rs).

| Harness | Scope |
| --- | --- |
| `preserves_every_wire_word` | All 65,536 input words survive decoding and encoding (HDR-P10, HDR-P13). |
| `preserves_every_field_combination` | All independently generated field combinations survive encoding and decoding (HDR-P11). |
| `matches_wire_positions` | Check each field against arithmetic on the two input octets independently of the encoder (HDR-P06, HDR-P12–P13). |
| `reports_z_only_on_responses` | A diagnostic is present exactly when both QR and Z are set (HDR-D08, HDR-P13). |

### Four-bit codes

Both harnesses check HDR-P07–P09 for the public constructor and accessor
with an unrestricted `u8` input. They also check that the error reports the
rejected byte. Run each harness from the repository root with Kani 0.69.0.

| Implementation | Proof harness | Command |
| --- | --- | --- |
| [Opcode](../src/opcode.rs) | [opcode_constructor](../proofs/opcode.rs) | `kani proofs/opcode.rs` |
| [BaseRcode](../src/base_rcode.rs) | [base_rcode_constructor](../proofs/base_rcode.rs) | `kani proofs/base_rcode.rs` |
