# DNS in Rust

Building a DNS resolver one small step at a time while learning Rust, DNS and formal verification.

## Day 1 — Read a DNS header

Every DNS message begins with 12 bytes. Read them in pairs, starting at byte zero.

| Bytes | Field | Meaning |
| --- | --- | --- |
| 0–1 | ID | Helps match a reply to a query |
| 2–3 | Flags | Bits that describe the message, including whether it’s a query or reply |
| 4–5 | QDCOUNT | Number of questions |
| 6–7 | ANCOUNT | Number of answer records |
| 8–9 | NSCOUNT | Number of authority records, which can point to responsible name servers |
| 10–11 | ARCOUNT | Number of additional records, such as addresses for those servers |

DNS sends the most significant byte first. For example, the bytes `0x12 0x34` mean
`0x1234` (18 × 256 + 52 = 4660). Rust’s `u16::from_be_bytes` does that conversion.
A `u16` is an unsigned 16-bit integer.

In [the parser](src/lib.rs), `&[u8]` borrows a sequence of bytes without copying it.
The length check comes before any indexing. `Option<Header>` gives us two outcomes,
`None` for a short input and `Some(header)` for a complete header. We keep the
flags as one number and don’t check whether the promised records follow.

Run `cargo test` to try the examples.

### Property to prove later

For every byte slice of length less than 12, `parse_header` returns `None` without panicking.

The test checks all 12 short lengths using prefixes of one example. A proof must
cover every possible byte value at each length. The key observation is that the
early return depends only on length. No formal verifier has been run yet.

[DNS header specification — RFC 1035 §4.1.1](https://www.rfc-editor.org/rfc/rfc1035#section-4.1.1)
