# Lemma

Lemma is a Rust library for recursive DNS resolution. It currently supports
DNS header parsing. Network lookups are not yet supported.

## DNS header parsing

[`parse_header`](src/lib.rs) reads the first 12 bytes of a DNS message.
The [codec contract](specs/dns-header.md#codec-contract) requires a
`HeaderTooShort` error for shorter inputs. For example, an 8-byte input
must report 12 bytes expected and 8 received.

The current implementation still returns `None` for short inputs and
`Some(Header)` on success. It stores the flags as a raw 16-bit word.

The parser does not inspect the rest of the message. A successful parse does
not guarantee that the declared questions or records are present.

## Verification-first development

Lemma prioritises formal verification over unit and integration testing.
For every property we can prove, we use a machine-checked proof and omit
unit and integration tests that duplicate it. We keep tests for behaviour
outside the scope or assumptions of our proofs.

The [Opcode proof](proofs/opcode.rs) checks every possible byte input against
[HDR-P07–P09](specs/dns-header.md#acceptance-criteria). It verifies that the
constructor preserves values from 0 through 15 and rejects all larger bytes.

Run these checks from the repository root.

- `kani proofs/opcode.rs` runs the proof with [Kani](https://model-checking.github.io/kani/).
- `kani proofs/header.rs` verifies [header decoding](specs/dns-header.md#header-parser)
  for messages up to 65,535 bytes.
