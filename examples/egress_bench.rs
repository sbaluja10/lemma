//! Run with cargo run --release --example egress_bench.
use lemma::egress::{Egress, Policy};
use std::{
    hint::black_box,
    net::IpAddr,
    sync::{Arc, Barrier},
    time::Instant,
};
fn check(table: &Egress, id: u64, i: usize) -> bool {
    match i % 6 {
        0 => table.allows_domain(id, "api.example.com"),
        1 => table.allows_domain(id, "sub.cdn.example.com"),
        2 => table.allows_domain(id, "badcdn.example.com"),
        3 => table.allows_ip(id, IpAddr::from([192, 0, 2, 25])),
        4 => table.allows_ip(id, IpAddr::from([198, 51, 100, 1])),
        _ => table.allows_ip(id, IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1])),
    }
}
fn ids(n: u64, seed: u64) -> impl Iterator<Item = u64> {
    let mut x = seed;
    std::iter::from_fn(move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        Some(x % n)
    })
}
fn measure(count: usize, mut action: impl FnMut(usize)) -> (u128, u128) {
    let mut samples = Vec::with_capacity(count);
    for i in 0..count {
        let t = Instant::now();
        action(i);
        samples.push(t.elapsed().as_nanos());
    }
    samples.sort_unstable();
    (samples[count / 2], samples[count * 99 / 100])
}
fn main() {
    println!(
        "identities,lookup_p50_ns,lookup_p99_ns,one_mqps,eight_mqps,update_p50_ns,update_p99_ns"
    );
    for n in [1000, 10000, 100000] {
        let table = Egress::default();
        let rules = [
            "api.example.com",
            "*.cdn.example.com",
            "192.0.2.0/24",
            "2001:db8::/32",
        ];
        for id in 0..n {
            let mut entries = rules.to_vec();
            let unique = format!("vm-{id}.example.org");
            entries.push(&unique);
            table.set(id, Arc::new(Policy::compile(&entries).unwrap()));
        }
        let mut updates = ids(n, 123)
            .take(10_000)
            .enumerate()
            .map(|(i, id)| {
                let label = format!("revision-{i}.example.org");
                let mut entries = rules.to_vec();
                entries.push(&label);
                (id, Arc::new(Policy::compile(&entries).unwrap()))
            })
            .collect::<Vec<_>>()
            .into_iter();
        let queries: Vec<_> = ids(n, 71).take(960_000).collect();
        for (i, &id) in queries.iter().take(6000).enumerate() {
            assert_eq!(check(&table, id, i), !matches!(i % 6, 2 | 4));
        }
        let (p50, p99) = measure(120_000, |i| {
            black_box(check(&table, queries[i], i));
        });
        let t = Instant::now();
        for (i, &id) in queries.iter().enumerate() {
            black_box(check(&table, id, i));
        }
        let one = 0.96 / t.elapsed().as_secs_f64();
        let barrier = Barrier::new(9);
        let (eight, (up50, up99)) = std::thread::scope(|s| {
            let mut threads = Vec::new();
            for k in 0..8 {
                let table = &table;
                let barrier = &barrier;
                let queries = &queries;
                threads.push(s.spawn(move || {
                    barrier.wait();
                    for (i, &id) in queries[k * 120_000..k * 120_000 + 120_000]
                        .iter()
                        .enumerate()
                    {
                        black_box(check(table, id, i));
                    }
                }));
            }
            let t = Instant::now();
            barrier.wait();
            let updates = measure(10000, |_| {
                let (id, policy) = updates.next().unwrap();
                table.set(id, policy);
            });
            for thread in threads {
                thread.join().unwrap();
            }
            (0.96 / t.elapsed().as_secs_f64(), updates)
        });
        println!("{n},{p50},{p99},{one:.2},{eight:.2},{up50},{up99}");
    }
}
