# DNS domain names

[Name](../src/name.rs) encodes and decodes absolute DNS names. The codec
operates on octets. It does not enforce hostname syntax, perform IDNA
conversion, search relative domains or interpret resource records.

## Requirements

| ID | Wire requirement | Reference |
| --- | --- | --- |
| NAM-R01 | Each ordinary label starts with a length byte. The zero-length root terminates the name. | [RFC 1035 §3.1](https://www.rfc-editor.org/rfc/rfc1035#section-3.1) |
| NAM-R02 | Each label is at most 63 octets. The expanded name, including lengths and root, is at most 255 octets. | [RFC 1035 §2.3.4](https://www.rfc-editor.org/rfc/rfc1035#section-2.3.4) |
| NAM-R03 | Preserve binary labels. Compare ASCII A–Z and a–z as equal, leaving other bytes unchanged. | [RFC 2181 §11](https://www.rfc-editor.org/rfc/rfc2181#section-11), [RFC 4343 §§3–4](https://www.rfc-editor.org/rfc/rfc4343#section-3) |
| NAM-R04 | A two-byte pointer begins with 11 in binary. The low 14 bits give a prior suffix offset from the first DNS header byte. It replaces the rest of the name. | [RFC 1035 §4.1.4](https://www.rfc-editor.org/rfc/rfc1035#section-4.1.4) |
| NAM-R05 | Measure a compressed field by the bytes present at the original position. | [RFC 1035 §4.1.4](https://www.rfc-editor.org/rfc/rfc1035#section-4.1.4) |

## API and design decisions

- **NAM-D01** — Store an expanded name in a fixed buffer with a one-byte
  length. The root occupies one octet from the start. Appending a label
  replaces the old root with the label length and retains a zero at the end.
  Construction and decoding need no heap allocation.
- **NAM-D02** — `Name::ROOT` represents the root. `Name::from_labels` takes
  nonempty binary labels without length octets. An empty sequence denotes
  the root. `Name::from_ascii` accepts simple dotted ASCII, with an optional
  trailing dot. Use "." for the root. Empty input, empty interior labels,
  backslashes and non-ASCII text are errors. Use raw labels for literal dots
  and arbitrary bytes. `labels()` excludes the root. `as_wire()` includes it.
- **NAM-D03** — `parse_name(message, offset)` returns the name and the original
  field width. The next field starts at `offset + used`. For a bounded field,
  pass the message from its beginning up to the field end. Exclude transport
  framing. A slice starting at zero can also hold an uncompressed name.
- **NAM-D04** — Reject unsupported tags 01 and 10, missing bytes, pointers
  into the 12-byte header, and pointers at or beyond the current segment's
  start. Each jump limits subsequent reads to the earlier prefix. Nested
  backward pointers are accepted, including a pointer to an earlier root.
  This is Lemma's compatibility policy. [RFC 9267 §2](https://www.rfc-editor.org/rfc/rfc9267#section-2)
  discusses stricter target checks and the hazards of pointer loops.
- **NAM-D05** — For new names, append `as_wire()` or call
  `write_compressed(buffer, position, target)` with a known earlier suffix.
  The writer verifies an exact, case-preserving suffix at a label boundary
  and checks capacity before writing. It returns the encoded byte count.
  A mismatch, root-only suffix, invalid target or insufficient space leaves
  the buffer unchanged. Automatic selection of prior suffixes and determining
  which record fields permit compression belong to the message writer.
- **NAM-D06** — Equality and hashing fold ASCII letters. Length octets are
  at most 63 and cannot be ASCII letters. Compare `as_wire()` for exact
  byte equality, including case.

A name decoder can check the structure at a target. It cannot determine
whether that offset was a real name boundary in a previous record from
bytes alone. The caller supplies known field boundaries. Full message
validation remains outside this contract.

## Verification evidence

The [length and pointer harnesses](../proofs/name_limits.rs) use symbolic
lengths and offsets. The [codec harnesses](../proofs/name.rs) check individual
tokens and specific multi-step shapes. Run both with Kani 0.69.0.

| Property | Basis | Kani harness and scope |
| --- | --- | --- |
| NAM-P01 | NAM-R01–R02 | `label_and_name_limits` checks every nonzero starting length and every machine-sized label length, including overflow. |
| NAM-P02 | NAM-R04, NAM-D04 | `pointer_targets_strictly_decrease` checks every pointer word and segment start. Every accepted offset is at least 12 and strictly earlier. |
| NAM-P03 | NAM-R04 | `pointer_encoding_is_lossless` checks every target and position, rejection outside the 14-bit range, and recovery of accepted targets. |
| NAM-P04 | NAM-R01, NAM-R04 | `every_name_token` checks all input prefixes of 0–64 bytes, covering every token width, label contents, tag, truncation and pointer classification. |
| NAM-P05 | NAM-R01–R03 | `encodes_maximum_label` and `decodes_maximum_label` independently check every possible single 63-byte label and byte position. |
| NAM-P06 | NAM-R04–R05 | `expands_binary_suffix` checks two arbitrary one-byte labels, one in a prior suffix. The encoded field consumes four bytes and expands to five. |
| NAM-P07 | NAM-D04 | `rejects_a_label_pointer_cycle` checks a pointer back to the start of its own one-byte label for every possible payload. |
| NAM-P08 | NAM-R04–R05, NAM-D05 | `compresses_an_entire_name` checks a two-byte pointer to a previous single-byte label for every possible payload. |
| NAM-P09 | NAM-R04, NAM-D04 | `nested_pointers_terminate` follows 18 → 16 → 14 in `parse_name`. Of all 14-bit targets at 14, only the root at 12 succeeds. At 13 the pointer straddles the segment boundary. |

**Termination argument.** A label consumes at least two bytes from the
current window. A pointer strictly reduces the segment start and restricts
the next window to the preceding bytes. The pair (segment start, remaining
bytes) therefore decreases lexicographically. A root or error ends the loop.
Kani checks local progress conditions. The argument for arbitrary chains
is by inspection, not a machine-checked proof of every possible message.

The [independent comparison](../benchmarks/benches/names.rs) checks exact
label contents and consumed lengths against two other DNS libraries across
257 fixtures. It supplements the proofs for longer and nested names.
Text handling, hashing and arbitrary sequences of compressed writes are
outside the current formal coverage.
