# DNS message codec

## Wire requirements

- MSG-001 — RFC 1035 §§2.3.2 and 4.1.1–4.1.3. Read network-order fields,
  then exactly QDCOUNT questions and ANCOUNT, NSCOUNT and ARCOUNT records
  in that order. A question has a name and two 16-bit values. A record has
  an owner, type, class, TTL, RDLENGTH and exactly that many RDATA octets.
- MSG-002 — RFC 1035 §4.1.4. A compressed field consumes its encoded length.
  Pointers are relative to the header. Expanded names obey the
  [name limits](dns-names.md). A pointer may leave RDATA for an earlier name.
- MSG-003 — RFC 9619 §3. Reject QUERY with QDCOUNT above one. Allow zero.
  Generating a FORMERR reply belongs to the network service.
- MSG-004 — RFC 1035 §§3.3, 3.4.1 and RFC 3596 §2.2. Decode IN A and
  AAAA at exactly 4 and 16 octets. Interpret name-bearing RFC 1035 data
  and TXT strings within their declared bounds.
- MSG-005 — RFC 3597 §§3–4. Preserve unknown data byte for byte. Never
  infer pointers from opaque bytes. Compress only eligible name fields.

## API decisions

Borrow the packet for names and variable-length data. Validate before
exposing sections. Use a caller buffer for output. Derive counts and lengths
from actual entries. Reject trailing bytes and require an unframed DNS packet.
Keep TTL bits intact for inspection. Cache policy must treat a TTL with the
high bit set as zero (RFC 2181 §8), except where the field has other semantics.

The validation pass records four section positions (the first is always
12) and uses a temporary 2 KiB bitset for the 14-bit pointer space. A
pointer must target a previously visited name token. Every jump reduces
the available prefix. The pass checks expanded lengths even when callers
never inspect the labels. Iterators read fields again from the immutable
packet, skipping already validated suffixes until labels are requested.
No section array or expanded name is allocated. Repeated traversal of long
pointer chains still costs CPU time.

The writer replaces the supplied counts, clears Z, encodes each record,
and fills in its actual RDLENGTH. Only the first literal name is used as a
compression dictionary. It chooses the longest non-root suffix matching
exact bytes at a label boundary. This keeps state bounded and preserves case.
A failed write can leave a partial packet. Discard it. For byte-exact
forwarding use `Message::as_wire()` instead of re-encoding.

### Scope

The codec targets ordinary DNS queries and responses. It interprets IN A,
AAAA and SRV records, plus NS, CNAME, [DNAME](dname.md), PTR, SOA, MX, TXT
and the RFC 1035 mailbox name formats. Other RDATA is opaque. TXT retains length prefixes. An empty TXT
string is valid, an empty list is invalid. No EDNS, DNSSEC, dynamic update
or per-opcode semantics beyond MSG-003 are checked. Legacy compression
inside opaque records (RFC 3597 §4) is unsupported. Do not relocate opaque
data containing legacy pointers. Pointers into names inside opaque fields
are rejected because their boundaries cannot be established.

## Verification evidence

[Message harnesses](../proofs/message.rs) check field bounds over arbitrary
machine offsets and 16-bit lengths, count conversion for every machine
size, and question cardinality for all opcode/count pairs. The root query
round trip varies ID, QTYPE and QCLASS over all 16-bit values.

[Integration fixtures](../tests/messages.rs) exercise mixed sections,
case-sensitive compression, opaque bytes, truncated packets and output
buffers, and invalid pointer targets. These examples do not prove arbitrary
message round trips, panic freedom or resource bounds.

The address harness checks the production field-end and address conversion
helpers for every 16-bit RDLENGTH and arbitrary 17-byte backing data. Only
lengths 4 and 16 respectively succeed for IPv4 and IPv6, preserving each
address byte. This proof excludes the enclosing record and compression
path. The [IPv4 benchmark fixture](../benchmarks/benches/messages.rs)
checks a compressed response against two independent decoders.

### Record and compression proofs

The following Kani checks use specific packet layouts. Each symbolic field
ranges over every value of its type unless a narrower range is listed.

| Requirement | Harness | Property and scope |
| --- | --- | --- |
| MSG-001, MSG-004 | [address_answer](../proofs/records.rs) | A complete response with one root-owned IN A record and four available data bytes parses exactly when RDLENGTH is 4. The answer iterator preserves the TTL and all address bytes. |
| MSG-004 | [txt_partitions](../proofs/records.rs) | For every payload of 0–3 bytes, TXT validation agrees with an independent enumeration of valid string partitions. |
| MSG-002 | [only_previous_boundaries](../proofs/compression.rs) | For every 14-bit target after a one-byte label and root, only the length and root offsets work. The label payload is arbitrary. |
| MSG-002 | [pointer_after_literal_target](../proofs/compression.rs) | After a root-owned DNAME with one arbitrary one-byte label as its target, a following owner pointer can reference only the original root or the target's label and root. All 14-bit pointer offsets are checked. |
| MSG-002 | [nested_replay_matches_validation](../proofs/compression.rs) | For a pointer to a compressed two-label name, validation and replay consume two bytes and return the same two arbitrary one-byte labels. The layout crosses a 64-bit boundary in the pointer map. |
| MSG-001, MSG-002 | [cname_respects_encoded_length](../proofs/compression.rs) | A CNAME pointing to its root owner succeeds exactly at RDLENGTH 2 for every declared length and following byte. The cursor stops before that byte. |
| MSG-005 | [opaque_record_is_not_interpreted_as_a_name](../proofs/compression.rs) | The record reader preserves type, class and 0–4 arbitrary bytes for types 29–65535 except DNAME (39) and IN SRV (33), consuming only the declared data. |
| MSG-005 | [literal_dname_record](../proofs/compression.rs) | For type 39, every class and all 0–4 octet inputs, accept exactly a single uncompressed absolute name and preserve its labels and class. |
| MSG-002 | [owner_compression_is_byte_exact](../proofs/encoding.rs) | For every pair of single-octet labels, a matching owner becomes a pointer to the question. A different owner remains literal. The IPv4 payload is preserved. |
| MSG-001, MSG-005 | [section_counts_and_opaque_bytes](../proofs/encoding.rs) | For arbitrary input counts, a fixed layout with one answer, one authority and one additional record writes counts 0/1/1/1, clears Z and preserves the opaque answer's TTL and three payload bytes. |
| MSG-001, MSG-004 | [short_output_never_succeeds](../proofs/encoding.rs) | A root-owned AAAA record needs 39 bytes with its header. For capacities 0–40 the writer rejects every short buffer, preserves the address on success and leaves the next byte unchanged. |

The cursor harnesses include the production reader source in a private
module to check intermediate offsets. The writer harnesses compare bytes
against explicit layouts independently of the reader. These bounds leave
arbitrary pointer chains, larger section combinations and unrestricted
message round trips open.

### Checked name fixtures

The owner, suffix, MX, SOA and SRV writer proofs and the name retention
proofs build names with the production constructors. Before substituting
a shorter backing array, [the Kani helper](../src/message.rs) checks the
borrowed packet's start offset, length and every octet, including case.
The supported fixtures are the root, one label of one or two octets, or
two one-octet labels. Each proof retains its original choice of layout.
This check makes no assumption about arbitrary packets or pointer chains.

### Mail exchange, start of authority and suffix selection

The [record reader](../proofs/rdata.rs) and [record writer](../proofs/rdata_writer.rs)
harnesses check the two directions independently against RFC 1035 §§3.3.9,
3.3.13 and 4.1.3 (MSG-001, MSG-002 and MSG-004). The owner at offset 12
has one arbitrary one-octet label. The reader varies all 65,536 RDLENGTH
values and the byte after the record. Success requires the exact encoded
length and leaves the cursor immediately before that byte.

The MX and SOA writer proofs use [checked name fixtures](#checked-name-fixtures)
of one or three bytes. The writer compresses the names, sets RDLENGTH and
writes all fields into the same 49-byte output buffer.

- **MX** — `compressed_mx` and `mx_wire_order` check every 16-bit preference
  in network order followed by an exchange pointer to the owner. The
  resulting RDATA is four bytes.
- **SOA** — `compressed_soa` and `soa_wire_order` check MNAME pointing to the
  owner, a literal root RNAME and five independent 32-bit fields in order
  (serial, refresh, retry, expire, minimum). The resulting RDATA is 23 bytes.

[longest_exact_suffix](../proofs/suffix.rs) checks the writer's compression
policy (MSG-002, RFC 1035 §4.1.4). With a literal name at offset 12, both
names consist of two arbitrary one-octet labels. Across all four input
octets the writer must emit a pointer to 12 for equal names, a literal
prefix and pointer to 14 for a shared final label alone, or a fully
literal name if the final labels differ. The comparison preserves case.
Choosing the longest match is Lemma's policy. The RFC permits compression
without requiring that choice. These checks leave other label layouts open.

## Service locations

[SRV-01 — SRV wire format](https://www.rfc-editor.org/rfc/rfc2782#page-2).
For IN type 33, decode priority, weight and port as unsigned 16-bit network
order values followed by exactly one uncompressed domain name. Reject
compressed targets even if a pointer would lead to a valid name. Write
the target literally, including suffixes shared with earlier names.
Type 33 in other classes stays opaque.

[RFC 3597 §4](https://www.rfc-editor.org/rfc/rfc3597#section-4) recommends
accepting legacy compressed SRV targets. Lemma deliberately uses the
stricter RFC 2782 format to keep one target encoding on input and output.
The restriction applies inside the target. A later record owner can still
refer to an earlier literal SRV or DNAME target under RFC 1035 §4.1.4.
The parser records each label boundary, including the root, at its original
packet offset. An [additional address fixture](../tests/messages.rs)
exercises the complete SRV message and iterator path.

[SRV-02 — Target semantics](https://www.rfc-editor.org/rfc/rfc2782#page-3).
Preserve a root target, which signals that the service is unavailable.
The resolver returns the RRset without contacting any service or looking
up target addresses. A service client handles priority, weighted ordering
and verifying that the target has address records and is not an alias.

The [SRV harnesses](../proofs/srv.rs) check every RDLENGTH and every
nine-byte RDATA buffer in a root-owner fixture. A successful parse requires
six numeric bytes followed by a root or a one-octet label and root within
the declared length. Check all six bytes against independent arithmetic.
For a one-octet label followed by any 14-bit pointer, the literal target
decoder rejects the compressed suffix.
With arbitrary numeric values and a single one-byte target label, check
retention and the writer's exact offsets when the target equals the owner.
The [recursive test](../tests/recursive.rs) checks multiple targets, mixed
case, literal shared suffixes, cache reuse and absence of extra queries.
