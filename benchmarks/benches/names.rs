use divan::{black_box, AllocProfiler, Bencher};
use domain::{base::ParsedName, dep::octseq::Parser};
use hickory_proto::{
    rr::Name as HickoryName,
    serialize::binary::{BinDecodable, BinDecoder},
};
use lemma::{parse_name, Name};

#[global_allocator]
static ALLOC: AllocProfiler = AllocProfiler::system();

const PLAIN: &[u8] = b"\x03www\x07example\x03com\x00";
const PACKET: &[u8] = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\x03www\xc0\x0c";
const OFFSET: usize = 29;

// Compare the exact label bytes and the position of the next field.
// Setup and independent parsers run outside the timed section.
fn compare(packet: &[u8], offset: usize, expected: &[u8]) {
    let (name, used) = parse_name(packet, offset).unwrap();
    assert_eq!(name.as_wire(), expected);
    for expand in [expand_lemma as Expand, expand_domain, expand_hickory] {
        let mut out = [0xff; 255];
        let (len, next) = expand(packet, offset, &mut out);
        assert_eq!(&out[..len], expected);
        assert_eq!(next, offset + used);
    }
    let mut parser = Parser::from_ref(packet);
    parser.advance(offset).unwrap();
    let parsed = ParsedName::parse(&mut parser).unwrap();
    assert!(name
        .labels()
        .eq(parsed.iter().filter(|l| !l.is_root()).map(|l| l.as_slice())));
    assert_eq!(parser.pos(), offset + used);
    let mut decoder = BinDecoder::new(packet).clone(offset as u16);
    let hickory = HickoryName::read(&mut decoder).unwrap();
    assert!(name.labels().eq(hickory.iter()));
    assert_eq!(decoder.index(), offset + used);
}

fn main() {
    compare(PLAIN, 0, PLAIN);
    compare(PACKET, OFFSET, PLAIN);
    compare(&[0], 0, &[0]);
    // Exercise every expanded length from 3 through 255 with binary labels.
    for size in 3..=255 {
        let mut wire = Vec::new();
        let mut remaining = size - 1;
        while remaining > 0 {
            let width = if remaining == 65 {
                63
            } else {
                remaining.min(64)
            };
            wire.push((width - 1) as u8);
            wire.extend((1..width).map(|i| (size + i * 31) as u8));
            remaining -= width;
        }
        wire.push(0);
        compare(&wire, 0, &wire);
    }

    // A third name shares a suffix with an already compressed name.
    let mut nested = PACKET.to_vec();
    let start = nested.len();
    nested.resize(start + 7, 0);
    let name = Name::from_ascii("Mail.www.example.com.").unwrap();
    assert_eq!(name.write_compressed(&mut nested, start, OFFSET), Ok(7));
    compare(&nested, start, b"\x04Mail\x03www\x07example\x03com\x00");

    println!("Name size: {} B", size_of::<Name>());
    divan::main();
}

#[divan::bench]
fn native_plain_lemma() -> (Name, usize) {
    parse_name(black_box(PLAIN), 0).unwrap()
}

#[divan::bench]
fn native_compressed_lemma() -> (Name, usize) {
    parse_name(black_box(PACKET), black_box(OFFSET)).unwrap()
}

#[divan::bench]
fn encode_labels() -> Name {
    let labels: [&[u8]; 3] = [b"www", b"example", b"com"];
    Name::from_labels(black_box(labels)).unwrap()
}

#[divan::bench]
fn write_compressed(b: Bencher) {
    let name = Name::from_ascii("www.example.com").unwrap();
    b.with_inputs(|| {
        let mut packet = [0u8; 35];
        packet[..OFFSET].copy_from_slice(&PACKET[..OFFSET]);
        packet
    })
    .bench_refs(|packet| {
        let size = name.write_compressed(packet, OFFSET, 12).unwrap();
        black_box(&packet[OFFSET..OFFSET + size]);
    });
}

#[divan::bench]
fn reject_cycle() -> lemma::NameError {
    let mut packet = [0u8; 16];
    packet[12..].copy_from_slice(&[1, b'x', 192, 12]);
    parse_name(black_box(&packet), 12).unwrap_err()
}

// Common output: expanded wire name in caller storage and next field offset.
type Expand = fn(&[u8], usize, &mut [u8; 255]) -> (usize, usize);

fn copy_labels<'a>(labels: impl Iterator<Item = &'a [u8]>, out: &mut [u8; 255]) -> usize {
    let mut pos = 0;
    for label in labels {
        out[pos] = label.len() as u8;
        pos += 1;
        out[pos..pos + label.len()].copy_from_slice(label);
        pos += label.len();
    }
    out[pos] = 0;
    pos + 1
}

fn expand_lemma(packet: &[u8], offset: usize, out: &mut [u8; 255]) -> (usize, usize) {
    let (name, used) = parse_name(packet, offset).unwrap();
    let wire = name.as_wire();
    out[..wire.len()].copy_from_slice(wire);
    (wire.len(), offset + used)
}

fn expand_domain(packet: &[u8], offset: usize, out: &mut [u8; 255]) -> (usize, usize) {
    let mut parser = Parser::from_ref(packet);
    parser.advance(offset).unwrap();
    let name = ParsedName::parse(&mut parser).unwrap();
    let labels = name
        .iter()
        .take_while(|l| !l.is_root())
        .map(|l| l.as_slice());
    (copy_labels(labels, out), parser.pos())
}

fn expand_hickory(packet: &[u8], offset: usize, out: &mut [u8; 255]) -> (usize, usize) {
    let mut decoder = BinDecoder::new(packet).clone(offset.try_into().unwrap());
    let name = HickoryName::read(&mut decoder).unwrap();
    (copy_labels(name.iter(), out), decoder.index())
}

macro_rules! benchmark_expand {
    ($case:ident, $expand:ident, $packet:expr, $offset:expr) => {
        #[divan::bench]
        fn $case(b: Bencher) {
            let mut out = [0; 255];
            b.bench_local(|| {
                let (len, next) = $expand(black_box($packet), black_box($offset), &mut out);
                black_box((&out[..len], next));
            });
        }
    };
}

benchmark_expand!(plain_lemma, expand_lemma, PLAIN, 0);
benchmark_expand!(plain_domain, expand_domain, PLAIN, 0);
benchmark_expand!(plain_hickory, expand_hickory, PLAIN, 0);
benchmark_expand!(compressed_lemma, expand_lemma, PACKET, OFFSET);
benchmark_expand!(compressed_domain, expand_domain, PACKET, OFFSET);
benchmark_expand!(compressed_hickory, expand_hickory, PACKET, OFFSET);

fn native_domain(packet: &'static [u8], offset: usize) -> (ParsedName<&'static [u8]>, usize) {
    let mut parser = Parser::from_ref(packet);
    parser.advance(offset).unwrap();
    let name = ParsedName::parse(&mut parser).unwrap();
    (name, parser.pos() - offset)
}

fn native_hickory(packet: &[u8], offset: usize) -> (HickoryName, usize) {
    let mut decoder = BinDecoder::new(packet).clone(offset.try_into().unwrap());
    let name = HickoryName::read(&mut decoder).unwrap();
    (name, decoder.index() - offset)
}

#[divan::bench]
fn native_plain_domain() -> (ParsedName<&'static [u8]>, usize) {
    native_domain(black_box(PLAIN), 0)
}

#[divan::bench]
fn native_compressed_domain() -> (ParsedName<&'static [u8]>, usize) {
    native_domain(black_box(PACKET), black_box(OFFSET))
}

#[divan::bench]
fn native_plain_hickory() -> (HickoryName, usize) {
    native_hickory(black_box(PLAIN), 0)
}

#[divan::bench]
fn native_compressed_hickory() -> (HickoryName, usize) {
    native_hickory(black_box(PACKET), black_box(OFFSET))
}
