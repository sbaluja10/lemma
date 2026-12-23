![Lemma — A recursive DNS resolver in Rust](assets/lemma.png)

Lemma currently supports DNS header parsing. Network lookups are not yet supported.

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

The [Opcode](proofs/opcode.rs) and [BaseRcode](proofs/base_rcode.rs) proofs
check every possible byte input against [HDR-P07–P09](specs/dns-header.md#acceptance-criteria).
Both constructors preserve values from 0 through 15 and reject all larger bytes.

GitHub Actions runs every `proofs/*.rs` file on pushes and pull requests.
The **Kani proofs** check fails if any proof fails or no proof files are found.
Run the same suite locally with `bash scripts/verify.sh` from the repository root.

To run individual proofs, use the following commands.

- `kani proofs/opcode.rs` verifies the operation code with [Kani](https://model-checking.github.io/kani/).
- `kani proofs/base_rcode.rs` verifies the base response code.
- `kani proofs/header.rs` verifies [header decoding](specs/dns-header.md#header-parser)
  for messages up to 65,535 bytes.
