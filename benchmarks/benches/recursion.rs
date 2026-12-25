//! Isolated multi-server hierarchy. All network traffic goes to loopback.
#[path = "support/readers.rs"]
mod readers;
#[path = "support/release.rs"]
mod release;

use hickory_proto::{
    op::Query,
    rr::{Name as HName, RData, RecordType},
};
use hickory_resolver::{
    config::ConnectionConfig,
    net::{runtime::TokioRuntimeProvider, NetError},
    recursor::{Recursor, RecursorOptions},
    ConnectionProvider, PoolContext,
};
use lemma::{
    parse_message,
    transport::{DnsTransport, Exchange},
    write_message, Config, Header, Name, Rdata, Record, Resolver, Soa,
};
use std::{
    net::{IpAddr, SocketAddr, UdpSocket},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::Instant,
};
const ROOT: [u8; 4] = [192, 0, 2, 1];
const ZONES: [&str; 4] = [".", "bench.", "child.bench.", "site.child.bench."];

fn address(level: usize) -> [u8; 4] {
    [192, 0, 2, level as u8 + 1]
}

#[derive(Clone)]
struct Route {
    servers: Arc<[SocketAddr]>,
    runtime: TokioRuntimeProvider,
}
impl Route {
    fn local(&self, ip: IpAddr) -> SocketAddr {
        let level = (0..self.servers.len())
            .find(|&i| ip == IpAddr::from(address(i)))
            .unwrap();
        self.servers[level]
    }
}
impl ConnectionProvider for Route {
    type Conn = <TokioRuntimeProvider as ConnectionProvider>::Conn;
    type FutureConn = <TokioRuntimeProvider as ConnectionProvider>::FutureConn;
    type RuntimeProvider = TokioRuntimeProvider;
    fn runtime_provider(&self) -> &TokioRuntimeProvider {
        &self.runtime
    }
    fn new_connection(
        &self,
        ip: IpAddr,
        config: &ConnectionConfig,
        cx: &PoolContext,
    ) -> Result<Self::FutureConn, NetError> {
        let addr = self.local(ip);
        let mut local = config.clone();
        local.port = addr.port();
        self.runtime.new_connection(addr.ip(), &local, cx)
    }
}
impl Exchange for Route {
    fn endpoint(&self, server: SocketAddr) -> SocketAddr {
        self.local(server.ip())
    }
    fn exchange(
        &self,
        attempt: &mut lemma::transport::Attempt<'_>,
    ) -> Result<Vec<u8>, lemma::transport::ExchangeError> {
        DnsTransport.exchange(attempt)
    }
}

fn rr<'a>(owner: &'a Name, data: Rdata<'a>) -> Record<'a> {
    Record {
        owner: owner.into(),
        class: 1,
        ttl: 600,
        data,
    }
}

fn serve(level: usize, depth: usize, counters: Arc<[AtomicUsize]>) -> SocketAddr {
    let socket = UdpSocket::bind(if level < 2 { "127.0.0.1:0" } else { "[::1]:0" }).unwrap();
    let addr = socket.local_addr().unwrap();
    thread::spawn(move || {
        let mut input = [0; 2048];
        let mut output = [0; 2048];
        let zone = Name::from_ascii(ZONES[level]).unwrap();
        let ns = Name::from_labels(std::iter::once(b"ns".as_slice()).chain(zone.labels())).unwrap();
        let next = (level + 1).min(depth);
        let child = Name::from_ascii(ZONES[next]).unwrap();
        let child_ns = Name::from_ascii(&format!("ns.{}", ZONES[next])).unwrap();
        let here = address(level);
        let there = address(next);
        loop {
            let (n, peer) = socket.recv_from(&mut input).unwrap();
            let Ok(message) = parse_message(&input[..n]) else {
                continue;
            };
            let Some(q) = message.questions().next() else {
                continue;
            };
            counters[level].fetch_add(1, Ordering::Relaxed);
            let host = Name::from_labels(q.name.labels()).unwrap();
            let mut header = Header::response_to(&message.header());
            let refer = level < depth && host != zone && host != ns;
            let (owner, server, ip) = if refer {
                (&child, &child_ns, &there)
            } else {
                (&zone, &ns, &here)
            };
            let delegation = rr(owner, Rdata::Ns(server.into()));
            let glue = rr(server, Rdata::A(ip));
            let label = host.labels().next().unwrap_or_default();
            let id = std::str::from_utf8(label)
                .unwrap()
                .get(4..)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or_default();
            let answer = [93, 184, (id >> 8) as u8, id as u8];
            let a = rr(&host, Rdata::A(if host == ns { &here } else { &answer }));
            let soa = rr(
                &zone,
                Rdata::Soa(Soa {
                    mname: (&ns).into(),
                    rname: (&zone).into(),
                    serial: 1,
                    refresh: 60,
                    retry: 60,
                    expire: 3600,
                    minimum: 30,
                }),
            );
            header.flags.authoritative = !refer;
            let size = if refer {
                write_message(&mut output, header, &[q], &[], &[delegation], &[glue])
            } else if q.qtype == 1 && host != zone {
                write_message(&mut output, header, &[q], &[a], &[], &[])
            } else if q.qtype == 2 && host == zone {
                write_message(&mut output, header, &[q], &[delegation], &[], &[glue])
            } else {
                write_message(&mut output, header, &[q], &[], &[soa], &[])
            }
            .unwrap();
            socket.send_to(&output[..size], peer).unwrap();
        }
    });
    addr
}
fn main() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(run());
}
async fn run() {
    let release_check = std::env::args_os().any(|arg| arg == "--release-check");
    let depth = if !release_check && std::env::var_os("LEMMA_DEEP").is_some() {
        3
    } else {
        1
    };
    let quick = std::env::var_os("LEMMA_SMOKE").is_some();
    let counters: Arc<[AtomicUsize]> = (0..=depth).map(|_| AtomicUsize::new(0)).collect();
    let snapshot = || {
        std::array::from_fn::<_, 4, _>(|i| counters.get(i).map_or(0, |c| c.load(Ordering::Relaxed)))
    };
    let route = Route {
        servers: (0..=depth)
            .map(|i| serve(i, depth, counters.clone()))
            .collect(),
        runtime: TokioRuntimeProvider::default(),
    };
    let config = Config {
        roots: vec![ROOT.into()],
        allow_private: true,
        ..Config::default()
    };
    let new_lemma = |minimise_qname| {
        let mut options = config.clone();
        options.minimise_qname = minimise_qname;
        Resolver::new(options, route.clone())
    };
    if release_check {
        return release::run(|| new_lemma(false), snapshot);
    }
    let new_hickory = || {
        let mut options = RecursorOptions::default();
        options.allow_server.push("192.0.2.0/24".parse().unwrap());
        Recursor::with_options(&config.roots, options, route.clone()).unwrap()
    };
    if std::env::var_os("LEMMA_READERS").is_some() {
        return readers::run(
            || new_lemma(false),
            new_hickory,
            snapshot,
            ZONES[depth],
            quick,
        )
        .await;
    }
    println!("round,workload,library,lookups,datagrams,median_ns,p95_ns,root,bench,child,site");
    for round in 0..=if quick { 1 } else { 9 } {
        for (workload, n) in [("cold", 128), ("same_zone", 256), ("hit", 8192)] {
            // Rotate the first participant between rounds. Keep the default
            // and minimised runs on independent resolvers and caches.
            let n = if quick { 4 } else { n };
            let mut participants = ["lemma", "lemma_minimised", "hickory"];
            if std::env::var_os("LEMMA_REVERSE").is_some() {
                participants.reverse();
            }
            for i in 0..participants.len() {
                let library = participants[(i + round) % participants.len()];
                let use_lemma = library != "hickory";
                let minimise = library == "lemma_minimised";
                let mut samples = Vec::with_capacity(n);
                let mut lemma = new_lemma(minimise);
                let mut hickory = new_hickory();
                let mut stages = [0usize; 4];
                for j in 0..=n {
                    if workload == "cold" && j != 0 {
                        if use_lemma {
                            lemma = new_lemma(minimise)
                        } else {
                            hickory = new_hickory()
                        }
                    }
                    // Drain pending runtime work outside the measurement.
                    if workload != "hit" {
                        tokio::task::yield_now().await;
                    }
                    let id = if workload == "hit" { 0 } else { j };
                    let text = format!("host{id}.{}", ZONES[depth]);
                    let host = Name::from_ascii(&text).unwrap();
                    let query = Query::query(HName::from_ascii(&text).unwrap(), RecordType::A);
                    let before = snapshot();
                    let start = Instant::now();
                    let ip = if use_lemma {
                        let answer = lemma.resolve(&host, 1).unwrap();
                        assert_eq!(answer.records.len(), 1);
                        let addr = answer.addresses().next().unwrap();
                        addr
                    } else {
                        let answer = hickory.resolve(query, start, false).await.unwrap();
                        assert_eq!(answer.answers.len(), 1);
                        let RData::A(a) = &answer.answers[0].data else {
                            panic!("expected A")
                        };
                        IpAddr::from(a.0)
                    };
                    let elapsed = start.elapsed().as_nanos();
                    assert_eq!(ip, IpAddr::from([93, 184, (id >> 8) as u8, id as u8]));
                    let after = snapshot();
                    if workload == "cold" || j == 0 {
                        assert!(
                            (0..=depth).all(|k| after[k] > before[k]),
                            "{library} skipped a referral"
                        );
                    }
                    if j > 0 {
                        assert_eq!(after[depth] > before[depth], workload != "hit");
                        samples.push(elapsed);
                        for k in 0..=depth {
                            stages[k] += after[k] - before[k];
                        }
                    }
                }
                let datagrams: usize = stages.iter().sum();
                let [root, bench, child, site] = stages;
                if workload == "hit" {
                    assert_eq!(datagrams, 0)
                } else {
                    assert!(datagrams >= n)
                }
                samples.sort_unstable();
                if round > 0 {
                    println!(
                        "{round},{workload},{library},{n},{datagrams},{},{},{root},{bench},{child},{site}",
                        samples[(n - 1) / 2],
                        samples[(n * 95).div_ceil(100) - 1]
                    );
                }
            }
        }
    }
}
