use divan::{black_box, counter::ItemsCount, AllocProfiler};
use domain::base::HeaderSection;
use hickory_proto::{
    op::{Header, MessageType},
    serialize::binary::{BinDecodable, BinDecoder},
};

#[global_allocator]
static ALLOC: AllocProfiler = AllocProfiler::system();

#[path = "support/headers.rs"]
mod fixtures;
use fixtures::HEADERS;

// Materialize every shared field. Z is clear in all inputs and isn't
// exposed by every library. Keep the result layout identical for all four.
#[derive(Debug, PartialEq)]
struct Fields {
    id: u16,
    opcode: u8,
    rcode: u8,
    // QR, AA, TC, RD, RA, AD, CD
    flags: [bool; 7],
    counts: [u16; 4],
}

fn read_lemma(bytes: &[u8]) -> Fields {
    let h = lemma::parse_header(bytes).unwrap();
    let f = h.flags;
    Fields {
        id: h.id,
        opcode: f.opcode.value(),
        rcode: f.response_code.value(),
        flags: [
            f.is_response,
            f.authoritative,
            f.truncated,
            f.recursion_desired,
            f.recursion_available,
            f.authentic_data,
            f.checking_disabled,
        ],
        counts: [h.questions, h.answers, h.authorities, h.additionals],
    }
}

fn read_domain(bytes: &[u8]) -> Fields {
    let section = HeaderSection::for_message_slice(bytes);
    let h = section.header();
    let c = section.counts();
    Fields {
        id: h.id(),
        opcode: h.opcode().to_int(),
        rcode: h.rcode().to_int(),
        flags: [h.qr(), h.aa(), h.tc(), h.rd(), h.ra(), h.ad(), h.cd()],
        counts: [c.qdcount(), c.ancount(), c.nscount(), c.arcount()],
    }
}

fn read_hickory(bytes: &[u8]) -> Fields {
    let h = Header::read(&mut BinDecoder::new(bytes)).unwrap();
    let m = h.metadata;
    let c = h.counts;
    Fields {
        id: m.id,
        opcode: m.op_code.into(),
        rcode: u16::from(m.response_code) as u8,
        flags: [
            m.message_type == MessageType::Response,
            m.authoritative,
            m.truncation,
            m.recursion_desired,
            m.recursion_available,
            m.authentic_data,
            m.checking_disabled,
        ],
        counts: [c.queries, c.answers, c.authorities, c.additionals],
    }
}

fn read_dns_parser(bytes: &[u8]) -> Fields {
    let h = dns_parser::Header::parse(bytes).unwrap();
    Fields {
        id: h.id,
        opcode: Into::<u16>::into(h.opcode) as u8,
        rcode: h.response_code.into(),
        flags: [
            !h.query,
            h.authoritative,
            h.truncated,
            h.recursion_desired,
            h.recursion_available,
            h.authenticated_data,
            h.checking_disabled,
        ],
        counts: [h.questions, h.answers, h.nameservers, h.additional],
    }
}

fn main() {
    println!("Headers per batch: {}", HEADERS.len());
    for b in &HEADERS {
        let expected = read_lemma(b);
        assert_eq!(read_domain(b), expected);
        assert_eq!(read_dns_parser(b), expected);
        assert_eq!(read_hickory(b), expected);
    }
    println!(
        "Lemma sizes: Header {} B, Flags {} B",
        size_of::<lemma::Header>(),
        size_of::<lemma::Flags>()
    );
    divan::main();
}

#[divan::bench_group(counter = ItemsCount::new(HEADERS.len()))]
mod decode {
    use super::*;

    #[inline(always)]
    fn batch(read: impl Fn(&[u8]) -> Fields) {
        for bytes in &HEADERS {
            black_box(read(black_box(bytes.as_slice())));
        }
    }

    #[divan::bench]
    fn lemma() {
        batch(read_lemma);
    }
    #[divan::bench]
    fn domain() {
        batch(read_domain);
    }
    #[divan::bench]
    fn dns_parser() {
        batch(read_dns_parser);
    }
    #[divan::bench]
    fn hickory_proto() {
        batch(read_hickory);
    }
}

#[divan::bench_group(counter = ItemsCount::new(1usize))]
mod baseline {
    use super::*;
    use lemma::Flags;

    #[divan::bench]
    fn parse() -> lemma::Header {
        lemma::parse_header(black_box(&HEADERS[7][..])).unwrap()
    }

    #[divan::bench]
    fn serialize(b: divan::Bencher) {
        let h = lemma::parse_header(&HEADERS[7]).unwrap();
        b.bench(|| black_box(&h).to_bytes());
    }

    #[divan::bench]
    fn decode_flags() -> Flags {
        Flags::from_bits(black_box(0x81b0))
    }

    #[divan::bench]
    fn encode_flags(b: divan::Bencher) {
        let flags = Flags::from_bits(0x81b0);
        b.bench(|| black_box(&flags).to_bits());
    }

    #[divan::bench]
    fn short_header() -> lemma::HeaderError {
        lemma::parse_header(black_box(&HEADERS[0][..11])).unwrap_err()
    }
}
