![Lemma — A recursive DNS resolver in Rust](assets/lemma.png)

Lemma encodes and decodes [DNS headers](specs/dns-header.md) in Rust.
It does not yet parse the message body or perform network lookups.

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

## Verification-first development

Lemma prioritises formal verification over unit and integration testing.
For every property we can prove, we use a machine-checked proof and omit
unit and integration tests that duplicate it. We keep tests for behaviour
outside the scope or assumptions of our proofs.

[Kani](https://model-checking.github.io/kani/) checks every possible flags
word and both directions of header serialization. Parser proofs cover inputs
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

## Performance

We track header speed and heap allocations alongside correctness. The
[Divan benchmarks](benchmarks/README.md) compare the same decoded fields
across four Rust libraries under two compiler profiles. The benchmark package
keeps comparison libraries out of Lemma's dependency graph.
