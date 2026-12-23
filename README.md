![Lemma — A recursive DNS resolver in Rust](assets/lemma.png)

Lemma is a DNS codec in Rust with borrowed [message views](specs/dns-message.md),
[headers](specs/dns-header.md) and [domain names](specs/dns-names.md).
Network lookups are not yet supported.

## DNS messages

```rust
use lemma::{parse_message, write_message, Header, MessageError, Name, Question};

fn query(out: &mut [u8], id: u16, host: &Name) -> Result<usize, MessageError> {
    let question = Question { name: host.into(), qtype: 1, qclass: 1 };
    write_message(out, Header::query(id), &[question], &[], &[], &[])
}

fn inspect(packet: &[u8]) -> Result<(), MessageError> {
    let message = parse_message(packet)?;
    for answer in message.answers() {
        println!("{:?}", answer.data);
    }
    Ok(())
}
```

Pass a complete DNS packet without its transport length prefix. The parser
validates all four sections before returning a view. Names, addresses, TXT
and opaque data borrow the packet. The writer derives counts and lengths,
clears the reserved header bit and compresses against the first name.
Discard partial output if writing fails.

## DNS headers

```rust
use lemma::{parse_header, Header};

fn inspect(message: &[u8]) -> Result<Header, lemma::HeaderError> {
    let header = parse_header(message)?;
    println!("ID {} • opcode {}", header.id, header.flags.opcode.value());
    Ok(header)
}
```

[`parse_header`](src/lib.rs) reads the first 12 bytes. Shorter inputs return
`HeaderError::HeaderTooShort { expected, actual }`. A successful parse says
nothing about whether the declared questions and records follow.

- `Header::query(id)` starts a single-question iterative query. The caller
  must append the question separately.
- `Header::response_to(&query)` starts a reply that echoes the question section.
- `header.to_bytes()` reproduces all 12 bytes, including the reserved Z bit.
- `header.to_outgoing_bytes()` clears Z for a new transmission.
- `header.flags.diagnostic()` reports a set Z bit in a response without
  rejecting the header.

## Domain names

```rust
use lemma::{parse_name, Name, NameError};

fn read_question_name(message: &[u8]) -> Result<(Name, usize), NameError> {
    let (name, used) = parse_name(message, 12)?;
    Ok((name, 12 + used))
}
```

Pass the complete DNS message and a known name offset. The second value
returned by `parse_name` is the number of bytes at that offset, including
a compression pointer if present. The example adds it to the initial offset
to find the next field.

Use `Name::from_ascii("www.example.com.")` for simple dotted names or
`Name::from_labels` for binary labels. `as_wire()` gives the expanded bytes.
`write_compressed` writes into a caller-provided packet using an earlier
suffix offset. See the [compression rules and limits](specs/dns-names.md#api-and-design-decisions).

## Verification-first development

Lemma prioritises formal verification over unit and integration testing.
For every property we can prove, we use a machine-checked proof and omit
unit and integration tests that duplicate it. We keep tests for behaviour
outside the scope or assumptions of our proofs.

[Kani](https://model-checking.github.io/kani/) checks every possible flags
word and both directions of header serialization. Header parser proofs cover inputs
from 0 to 65,535 bytes. See the [verification evidence](specs/dns-header.md#verification-evidence)
for the properties and scope of each proof.

GitHub Actions runs every `proofs/*.rs` file on pushes and pull requests.
The **Kani proofs** check fails if any proof fails or no proof files are found.
With Kani 0.69.0 installed, run the same suite locally with `bash scripts/verify.sh` from the repository root.

To run individual proofs, use the following commands.

- `kani proofs/opcode.rs` verifies the operation code with [Kani](https://model-checking.github.io/kani/).
- `kani proofs/base_rcode.rs` verifies the base response code.
- `kani proofs/flags.rs` verifies the bit layout, round trips and Z diagnostic.
- `kani proofs/header.rs` verifies [header decoding](specs/dns-header.md#header-parser)
  for messages up to 65,535 bytes.
- `kani proofs/name_limits.rs` verifies label sizes and pointer arithmetic.
- `kani proofs/name.rs` checks token decoding and [selected name shapes](specs/dns-names.md#verification-evidence).
- `kani proofs/message.rs` checks [message properties and bounds](specs/dns-message.md#verification-evidence).

## Performance

The [Divan benchmarks](benchmarks/README.md) track CPU time and heap
allocations. Four Rust libraries are compared on header fields. Three are
compared on name decoding and IPv4 answer extraction. The benchmark package
keeps comparison libraries out of Lemma's dependency graph.
