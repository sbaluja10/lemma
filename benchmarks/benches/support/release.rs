//! One paired-run sample for the library release checklist.
#[path = "headers.rs"]
mod fixtures;
#[path = "../../../tests/support/mod.rs"]
mod support;

use super::*;
use std::{
    hint::black_box,
    io::{Read, Write},
    sync::Barrier,
    time::Duration,
};

fn report(workload: &str, mut ns: Vec<u128>, batch: usize, udp: usize, tcp: usize) {
    ns.sort_unstable();
    let quantile = |p: usize| ns[(ns.len() * p).div_ceil(100) - 1] as f64 / batch as f64;
    println!(
        "{workload},{},{udp},{tcp},{:.3},{:.3},{:.3}",
        ns.len() * batch,
        quantile(50),
        quantile(95),
        quantile(99)
    );
}

fn headers() {
    for b in fixtures::HEADERS {
        assert_eq!(lemma::parse_header(&b).unwrap().to_bytes(), b);
    }
    let mut ns = Vec::with_capacity(500);
    for i in 0..=500 {
        let start = Instant::now();
        for _ in 0..512 {
            for b in &fixtures::HEADERS {
                black_box(lemma::parse_header(black_box(b)).unwrap());
            }
        }
        if i != 0 {
            ns.push(start.elapsed().as_nanos());
        }
    }
    report("header", ns, 512 * fixtures::HEADERS.len(), 0, 0);
}

const IP: [u8; 4] = [93, 184, 0, 1];

fn lookup<T: Exchange>(resolver: &Resolver<T>, host: &Name, delay: bool) -> u128 {
    let start = Instant::now();
    if delay {
        thread::sleep(Duration::from_millis(1));
    }
    let answer = resolver.resolve(host, 1).unwrap();
    let addr = answer.addresses().next();
    let elapsed = start.elapsed().as_nanos();
    assert_eq!(answer.status, lemma::Status::Positive);
    assert_eq!(&answer.canonical_name, host);
    assert_eq!(answer.records.len(), 1);
    assert_eq!(addr, Some(IP.into()));
    elapsed
}

fn cold<T: Exchange>(
    name: &str,
    new: impl Fn() -> Resolver<T>,
    counters: impl Fn() -> [usize; 2],
    fallback: bool,
    delay: bool,
) {
    let host = Name::from_ascii("host1.bench.").unwrap();
    lookup(&new(), &host, delay);
    let mut ns = Vec::with_capacity(128);
    let initial = counters();
    for _ in 0..128 {
        let before = counters();
        ns.push(lookup(&new(), &host, delay));
        assert_eq!(counters(), before.map(|count| count + 1));
    }
    let [a, b] = counters();
    let (a, b) = (a - initial[0], b - initial[1]);
    let (udp, tcp) = if fallback { (a, b) } else { (a + b, 0) };
    report(name, ns, 1, udp, tcp);
}

// A matched, truncated UDP answer requires a new query over real TCP.
fn fallback() {
    let (listener, socket) = support::loopback_pair();
    let local = listener.local_addr().unwrap();
    let counts = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
    let observed = counts.clone();
    thread::spawn(move || loop {
        let mut packet = [0; 512];
        let (n, peer) = socket.recv_from(&mut packet).unwrap();
        observed[0].fetch_add(1, Ordering::Relaxed);
        let query = parse_message(&packet[..n]).unwrap();
        let question = query.questions().next().unwrap();
        let mut response = Header::response_to(&query.header());
        response.flags.truncated = true;
        let mut reply = [0; 512];
        let size = write_message(&mut reply, response, &[question], &[], &[], &[]).unwrap();
        socket.send_to(&reply[..size], peer).unwrap();

        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut len = [0; 2];
        stream.read_exact(&mut len).unwrap();
        assert_eq!(usize::from(u16::from_be_bytes(len)), n);
        stream.read_exact(&mut reply[..n]).unwrap();
        assert_eq!(reply[..n], packet[..n]);
        observed[1].fetch_add(1, Ordering::Relaxed);
        response.flags.truncated = false;
        response.flags.authoritative = true;
        let host = Name::from_labels(question.name.labels()).unwrap();
        let answer = rr(&host, Rdata::A(&IP));
        let size =
            write_message(&mut reply[2..], response, &[question], &[answer], &[], &[]).unwrap();
        reply[..2].copy_from_slice(&(size as u16).to_be_bytes());
        stream.write_all(&reply[..size + 2]).unwrap();
    });
    let new = || {
        Resolver::new(
            Config {
                roots: vec![local.ip()],
                port: local.port(),
                ..Config::default()
            },
            DnsTransport,
        )
    };
    cold(
        "tcp",
        new,
        || std::array::from_fn(|i| counts[i].load(Ordering::Relaxed)),
        true,
        false,
    );
}

pub(super) fn run(new: impl Fn() -> Resolver<Route>, snapshot: impl Fn() -> [usize; 4]) {
    println!("workload,operations,udp,tcp,p50_ns,p95_ns,p99_ns");
    headers();
    let counts = || {
        let [root, child, _, _] = snapshot();
        [root, child]
    };
    cold("cold", &new, counts, false, false);
    fallback();
    for workers in [1, 4] {
        let host = Name::from_ascii("host1.bench.").unwrap();
        let resolver = new();
        lookup(&resolver, &host, false);
        let before = snapshot();
        let gate = Barrier::new(workers);
        let ns = thread::scope(|scope| {
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    scope.spawn(|| {
                        let mut ns = Vec::with_capacity(32_768);
                        gate.wait();
                        for _ in 0..32_768 {
                            ns.push(lookup(&resolver, &host, false));
                        }
                        ns
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().unwrap())
                .collect()
        });
        assert_eq!(snapshot(), before, "upstream traffic on a primed hit");
        report(&format!("readers_{workers}"), ns, 1, 0, 0);
    }
    cold("cold_plus_1ms", new, counts, false, true);
}
