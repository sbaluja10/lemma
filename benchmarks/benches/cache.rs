//! Public resolver API with an in-memory authoritative A/AAAA response.
use divan::{black_box, AllocProfiler, Bencher};
use lemma::{transport::Exchange, Config, Name, Resolver, Status};

#[global_allocator]
static ALLOC: AllocProfiler = AllocProfiler::system();

struct Authority(u8);

impl Exchange for Authority {
    fn exchange(
        &self,
        attempt: &mut lemma::transport::Attempt<'_>,
    ) -> Result<Vec<u8>, lemma::transport::ExchangeError> {
        attempt
            .issue(lemma::transport::Protocol::Udp)?
            .send(|_, name, ty, _, _| {
                let len: u8 = if ty == 1 { 4 } else { 16 };
                let size =
                    16 + name.as_wire().len() + usize::from(self.0) * (12 + usize::from(len));
                let mut packet = Vec::with_capacity(size);
                packet.extend_from_slice(&[0, 0, 0x84, 0, 0, 1, 0, self.0, 0, 0, 0, 0]);
                packet.extend_from_slice(name.as_wire());
                packet.extend_from_slice(&[0, ty as u8, 0, 1]);
                for i in 1..=self.0 {
                    packet.extend_from_slice(&[192, 12, 0, ty as u8, 0, 1, 0, 0, 14, 16, 0, len]);
                    packet.resize(packet.len() + usize::from(len), i);
                }
                Ok(packet)
            })
    }
}

fn resolver(capacity: usize, records: u8) -> Resolver<Authority> {
    Resolver::new(
        Config {
            roots: vec!["127.0.0.1".parse().unwrap()],
            cache_capacity: capacity,
            ..Config::default()
        },
        Authority(records),
    )
}

fn hits(b: Bencher, second: u16, name: Name) {
    let r = resolver(2, 1);
    for ty in [1, second] {
        assert_eq!(r.resolve(&name, ty).unwrap().status, Status::Positive);
    }
    b.bench_local(|| r.resolve(black_box(&name), black_box(1)).unwrap());
}

#[divan::bench]
fn one_type_hit(b: Bencher) {
    hits(b, 1, Name::from_ascii("www.example.org.").unwrap())
}

#[divan::bench]
fn two_type_hit(b: Bencher) {
    hits(b, 28, Name::from_ascii("www.example.org.").unwrap())
}

#[divan::bench]
fn replace_one(b: Bencher) {
    replacement(b, 1, 1);
}

#[divan::bench]
fn replace_four(b: Bencher) {
    replacement(b, 1, 4);
}

#[divan::bench]
fn replace_twelve(b: Bencher) {
    replacement(b, 1, 12);
}

#[divan::bench]
fn uncached_one(b: Bencher) {
    replacement(b, 0, 1);
}

fn replacement(b: Bencher, capacity: usize, records: u8) {
    let r = resolver(capacity, records);
    let names = ["one.example.org.", "two.example.org."].map(|s| Name::from_ascii(s).unwrap());
    for name in &names {
        let answer = r.resolve(name, 1).unwrap();
        assert_eq!(answer.addresses().count(), usize::from(records));
    }
    let mut i = 0;
    b.bench_local(|| {
        i ^= 1;
        r.resolve(black_box(&names[i]), 1).unwrap()
    });
}

#[divan::bench]
fn mixed_case_hit(b: Bencher) {
    hits(
        b,
        1,
        Name::from_ascii("Api.Eu-West.Customer.Example.Org.").unwrap(),
    )
}

#[divan::bench]
fn root_hit(b: Bencher) {
    hits(b, 1, Name::ROOT)
}

#[divan::bench]
fn maximum_hit(b: Bencher) {
    let labels: [&[u8]; 4] = [&[b'A'; 63], &[b'b'; 63], &[0xff; 63], &[b'Z'; 61]];
    hits(b, 1, Name::from_labels(labels).unwrap())
}

fn main() {
    divan::main();
}
