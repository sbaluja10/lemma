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

## Tests

Run `cargo test` from the repository root.
