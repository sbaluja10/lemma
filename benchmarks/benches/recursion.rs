//! Isolated two-server hierarchy. All network traffic goes to loopback.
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
    io,
    net::{IpAddr, SocketAddr, UdpSocket},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::Instant,
};
const ROOT: [u8; 4] = [192, 0, 2, 1];
const CHILD: [u8; 4] = [192, 0, 2, 2];
const ANSWER: [u8; 4] = [93, 184, 216, 34];

#[derive(Clone)]
struct Route {
    root: SocketAddr,
    child: SocketAddr,
    runtime: TokioRuntimeProvider,
}
impl Route {
    fn local(&self, ip: IpAddr) -> SocketAddr {
        if ip == IpAddr::from(ROOT) {
            self.root
        } else {
            assert_eq!(ip, IpAddr::from(CHILD));
            self.child
        }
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
    fn exchange(
        &self,
        server: SocketAddr,
        name: &Name,
        qtype: u16,
        deadline: Instant,
    ) -> io::Result<Vec<u8>> {
        DnsTransport.exchange(self.local(server.ip()), name, qtype, deadline)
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

fn serve(root: bool, counter: Arc<AtomicUsize>) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    thread::spawn(move || {
        let mut input = [0; 2048];
        let mut output = [0; 2048];
        let zone = Name::from_ascii("bench.").unwrap();
        let ns = Name::from_ascii("ns.bench.").unwrap();
        loop {
            let (n, peer) = socket.recv_from(&mut input).unwrap();
            let Ok(message) = parse_message(&input[..n]) else {
                continue;
            };
            let Some(q) = message.questions().next() else {
                continue;
            };
            counter.fetch_add(1, Ordering::Relaxed);
            let host = Name::from_labels(q.name.labels()).unwrap();
            let mut header = Header::response_to(&message.header());
            let delegation = rr(&zone, Rdata::Ns((&ns).into()));
            let glue = rr(&ns, Rdata::A(&CHILD));
            let a = rr(&host, Rdata::A(if host == ns { &CHILD } else { &ANSWER }));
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
            header.flags.authoritative = !root;
            let size = if root {
                write_message(&mut output, header, &[q], &[], &[delegation], &[glue])
            } else if q.qtype == 1 {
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
    let counter = Arc::new(AtomicUsize::new(0));
    let route = Route {
        root: serve(true, counter.clone()),
        child: serve(false, counter.clone()),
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
    let new_hickory = || {
        let mut options = RecursorOptions::default();
        options.allow_server.push("192.0.2.0/24".parse().unwrap());
        Recursor::with_options(&config.roots, options, route.clone()).unwrap()
    };
    println!("round,workload,library,lookups,datagrams,median_ns,p95_ns");
    for round in 0..=7 {
        for (workload, n) in [("cold", 128), ("same_zone", 256), ("hit", 8192)] {
            // Rotate the first participant between rounds. Keep the default
            // and minimised runs on independent resolvers and caches.
            let participants = ["lemma", "lemma_minimised", "hickory"];
            for i in 0..participants.len() {
                let library = participants[(i + round) % participants.len()];
                let use_lemma = library != "hickory";
                let minimise = library == "lemma_minimised";
                let mut samples = Vec::with_capacity(n);
                let mut lemma = new_lemma(minimise);
                let mut hickory = new_hickory();
                let mut datagrams = 0;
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
                    let text = if workload == "hit" {
                        "www.bench.".to_owned()
                    } else {
                        format!("host{j}.bench.")
                    };
                    let host = Name::from_ascii(&text).unwrap();
                    let query = Query::query(HName::from_ascii(&text).unwrap(), RecordType::A);
                    let before = counter.load(Ordering::Relaxed);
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
                    assert_eq!(ip, IpAddr::from(ANSWER));
                    if j > 0 {
                        samples.push(elapsed);
                        datagrams += counter.load(Ordering::Relaxed) - before;
                    }
                }
                if workload == "hit" {
                    assert_eq!(datagrams, 0)
                } else {
                    assert!(datagrams >= n)
                }
                samples.sort_unstable();
                if round > 0 {
                    println!(
                        "{round},{workload},{library},{n},{datagrams},{},{}",
                        samples[n / 2],
                        samples[(n * 95).div_ceil(100) - 1]
                    );
                }
            }
        }
    }
}
