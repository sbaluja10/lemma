use divan::{black_box, AllocProfiler};
use domain::{base::Message as Domain, rdata::A};
use hickory_proto::op::Message as Hickory;
use lemma::{parse_message, write_message, Rdata};

#[global_allocator]
static ALLOC: AllocProfiler = AllocProfiler::system();

const RESPONSE: &[u8] = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x03www\x07example\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01";

fn read_lemma(packet: &[u8]) -> [u8; 4] {
    let message = parse_message(packet).unwrap();
    let answer = message.answers().next().unwrap();
    let Rdata::A(address) = answer.data else {
        panic!()
    };
    *address
}

fn read_domain(packet: &[u8]) -> [u8; 4] {
    let message = Domain::from_octets(packet).unwrap();
    let answer = message
        .answer()
        .unwrap()
        .limit_to::<A>()
        .next()
        .unwrap()
        .unwrap();
    answer.data().addr().octets()
}

fn read_hickory(packet: &[u8]) -> [u8; 4] {
    let message = Hickory::from_vec(packet).unwrap();
    let hickory_proto::rr::RData::A(ip) = &message.answers[0].data else {
        panic!()
    };
    ip.0.octets()
}

fn main() {
    let msg = parse_message(RESPONSE).unwrap();
    let mut buf = [0; 512];
    let len = write_message(
        &mut buf,
        msg.header(),
        &[msg.questions().next().unwrap()],
        &[msg.answers().next().unwrap()],
        &[],
        &[],
    )
    .unwrap();
    assert_eq!(&buf[..len], RESPONSE);
    for read in [read_lemma, read_domain, read_hickory] {
        assert_eq!(read(&buf[..len]), [192, 0, 2, 1]);
    }
    divan::main();
}

#[divan::bench]
fn first_a_lemma() -> [u8; 4] {
    read_lemma(black_box(RESPONSE))
}

#[divan::bench]
fn first_a_domain() -> [u8; 4] {
    read_domain(black_box(RESPONSE))
}

#[divan::bench]
fn first_a_hickory() -> [u8; 4] {
    read_hickory(black_box(RESPONSE))
}
