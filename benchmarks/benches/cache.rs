//! Public resolver API with an in-memory authoritative A/AAAA response.
use divan::{black_box, AllocProfiler, Bencher};
use lemma::{transport::Exchange, Config, Name, Resolver, Status};
use std::{io, net::SocketAddr, time::Instant};

#[global_allocator]
static ALLOC: AllocProfiler = AllocProfiler::system();

struct Authority;

impl Exchange for Authority {
    fn exchange(&self, _: SocketAddr, name: &Name, ty: u16, _: Instant) -> io::Result<Vec<u8>> {
        let mut packet = Vec::with_capacity(80);
        packet.extend_from_slice(&[0, 0, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0]);
        packet.extend_from_slice(name.as_wire());
        packet.extend_from_slice(&[0, ty as u8, 0, 1, 192, 12, 0, ty as u8, 0, 1, 0, 0, 14, 16]);
        let len = if ty == 1 { 4 } else { 16 };
        packet.extend_from_slice(&[0, len]);
        packet.resize(packet.len() + usize::from(len), 1);
        Ok(packet)
    }
}

fn resolver(capacity: usize) -> Resolver<Authority> {
    Resolver::new(
        Config {
            roots: vec!["127.0.0.1".parse().unwrap()],
            cache_capacity: capacity,
            ..Config::default()
        },
        Authority,
    )
}

fn hits(b: Bencher, second: u16) {
    let r = resolver(2);
    let name = Name::from_ascii("www.example.org.").unwrap();
    for ty in [1, second] {
        assert_eq!(r.resolve(&name, ty).unwrap().status, Status::Positive);
    }
    b.bench_local(|| r.resolve(black_box(&name), black_box(1)).unwrap());
}

#[divan::bench]
fn one_type_hit(b: Bencher) {
    hits(b, 1)
}

#[divan::bench]
fn two_type_hit(b: Bencher) {
    hits(b, 28)
}

#[divan::bench]
fn replace_one(b: Bencher) {
    let r = resolver(1);
    let names = ["one.example.org.", "two.example.org."].map(|s| Name::from_ascii(s).unwrap());
    let mut i = 0;
    b.bench_local(|| {
        i ^= 1;
        r.resolve(black_box(&names[i]), 1).unwrap()
    });
}

fn main() {
    divan::main();
}
