//! Full library calls against one unsigned, synthetic root on loopback.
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
    parse_message, write_message, Config, Header, Name, Rdata, Record, Resolver, Soa, Status,
};
use std::{
    ffi::{c_char, c_int, c_void, CStr, CString},
    net::{IpAddr, SocketAddr, UdpSocket},
    ptr::NonNull,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::Instant,
};

const V4: [u8; 4] = [93, 184, 216, 34];
const V6: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const ROOT: [u8; 4] = [127, 0, 0, 1];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Address(IpAddr),
    Missing,
    NoData,
}

unsafe extern "C" {
    fn bench_create(port: u16, threaded: c_int, full_name: c_int) -> *mut c_void;
    fn bench_query(
        ctx: *mut c_void,
        threaded: c_int,
        name: *const c_char,
        ty: c_int,
        out: *mut u8,
    ) -> c_int;
    fn ub_ctx_delete(ctx: *mut c_void);
    fn ub_version() -> *const c_char;
}

struct Unbound(NonNull<c_void>, bool);
impl Unbound {
    fn new(port: u16, threaded: bool, full_name: bool) -> Self {
        // SAFETY: the adapter returns a new owned context or NULL.
        Self(
            NonNull::new(unsafe { bench_create(port, threaded.into(), full_name.into()) })
                .expect("libunbound context"),
            threaded,
        )
    }
    fn resolve(&mut self, name: &CStr, ty: u16) -> Outcome {
        let mut bytes = [0; 16];
        // SAFETY: the context is live and exclusive. C copies at most 16
        // bytes during this call and retains neither pointer.
        let status = unsafe {
            bench_query(
                self.0.as_ptr(),
                self.1.into(),
                name.as_ptr(),
                ty.into(),
                bytes.as_mut_ptr(),
            )
        };
        match status {
            1 if ty == 1 => {
                Outcome::Address(IpAddr::from(<[u8; 4]>::try_from(&bytes[..4]).unwrap()))
            }
            1 if ty == 28 => Outcome::Address(IpAddr::from(bytes)),
            2 => Outcome::NoData,
            3 => Outcome::Missing,
            _ => panic!("unexpected libunbound result for {name:?}"),
        }
    }
}
impl Drop for Unbound {
    fn drop(&mut self) {
        // SAFETY: sole owner, all queries and callbacks have returned.
        unsafe { ub_ctx_delete(self.0.as_ptr()) }
    }
}

#[derive(Clone)]
struct Local(SocketAddr, TokioRuntimeProvider);
impl ConnectionProvider for Local {
    type Conn = <TokioRuntimeProvider as ConnectionProvider>::Conn;
    type FutureConn = <TokioRuntimeProvider as ConnectionProvider>::FutureConn;
    type RuntimeProvider = TokioRuntimeProvider;
    fn runtime_provider(&self) -> &Self::RuntimeProvider {
        &self.1
    }
    fn new_connection(
        &self,
        ip: IpAddr,
        config: &ConnectionConfig,
        cx: &PoolContext,
    ) -> Result<Self::FutureConn, NetError> {
        assert_eq!(ip, self.0.ip());
        let mut local = config.clone();
        local.port = self.0.port();
        self.1.new_connection(ip, &local, cx)
    }
}

fn rr<'a>(name: &'a Name, data: Rdata<'a>) -> Record<'a> {
    Record {
        owner: name.into(),
        class: 1,
        ttl: 600,
        data,
    }
}

type Counters = Arc<[AtomicUsize; 5]>;
fn serve() -> (SocketAddr, Counters) {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = udp.local_addr().unwrap();
    let counters: Counters = Arc::default();
    let counts = counters.clone();
    thread::spawn(move || {
        let ns = Name::from_ascii("ns.").unwrap();
        let mut input = [0; 2048];
        let mut output = [0; 2048];
        loop {
            let (len, peer) = udp.recv_from(&mut input).unwrap();
            assert!(peer.ip().is_loopback());
            let msg = parse_message(&input[..len]).unwrap();
            let q = msg.questions().next().unwrap();
            let host = Name::from_labels(q.name.labels()).unwrap();
            let mut h = Header::response_to(&msg.header());
            h.flags.authoritative = true;
            let label = host
                .labels()
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let index = match q.qtype {
                1 => 0,
                28 => 1,
                2 => 2,
                _ => 3,
            };
            counts[index].fetch_add(1, Ordering::Relaxed);
            let soa = rr(
                &Name::ROOT,
                Rdata::Soa(Soa {
                    mname: (&ns).into(),
                    rname: (&Name::ROOT).into(),
                    serial: 1,
                    refresh: 120,
                    retry: 60,
                    expire: 3600,
                    minimum: 300,
                }),
            );
            let mut answer = None;
            let mut authority = None;
            let mut additional = Vec::new();
            let target;
            // Distinct answers catch stale results and aliases resolved to the wrong target.
            let id = label
                .iter()
                .filter(|b| b.is_ascii_digit())
                .fold(0u16, |n, b| n * 10 + u16::from(b - b'0'));
            let mut v4 = V4;
            let mut v6 = V6;
            v4[2..].copy_from_slice(&id.to_be_bytes());
            v6[14..].copy_from_slice(&id.to_be_bytes());
            if label.starts_with(b"missing") {
                h.flags.response_code = lemma::BaseRcode::new(3).unwrap();
                authority = Some(soa);
            } else if q.qtype == 2 && host == Name::ROOT {
                answer = Some(rr(&host, Rdata::Ns((&ns).into())));
                additional.push(rr(&ns, Rdata::A(&ROOT)));
            } else if let Some(id) = label.strip_prefix(b"alias") {
                let mut bytes = b"target".to_vec();
                bytes.extend_from_slice(id);
                target = Name::from_labels(
                    std::iter::once(bytes.as_slice()).chain(host.labels().skip(1)),
                )
                .unwrap();
                answer = Some(rr(&host, Rdata::Cname((&target).into())));
            } else if q.qtype == 1 && host != Name::ROOT {
                answer = Some(rr(&host, Rdata::A(if host == ns { &ROOT } else { &v4 })));
            } else if q.qtype == 28 && label.starts_with(b"ipvsix") {
                answer = Some(rr(&host, Rdata::Aaaa(&v6)));
            } else {
                authority = Some(soa);
            }
            if msg
                .additionals()
                .any(|rr| matches!(rr.data, Rdata::Unknown { kind: 41, .. }))
            {
                counts[4].fetch_add(1, Ordering::Relaxed);
                additional.push(Record {
                    owner: (&Name::ROOT).into(),
                    class: 1232,
                    ttl: 0,
                    data: Rdata::Unknown {
                        kind: 41,
                        bytes: &[],
                    },
                });
            }
            let size = write_message(
                &mut output,
                h,
                &[q],
                answer.as_slice(),
                authority.as_slice(),
                &additional,
            )
            .unwrap();
            udp.send_to(&output[..size], peer).unwrap();
        }
    });
    (addr, counters)
}

enum Client {
    Lemma(Box<Resolver>),
    Edns(Box<Resolver<lemma::transport::EdnsTransport>>),
    Hickory(Box<Recursor<Local>>),
    Unbound(Unbound),
}

impl Client {
    fn new(library: &str, addr: SocketAddr) -> Self {
        match library {
            "lemma" | "lemma_minimised" | "lemma_edns" => {
                let config = Config {
                    roots: vec![addr.ip()],
                    port: addr.port(),
                    minimise_qname: library == "lemma_minimised",
                    ..Config::default()
                };
                if library == "lemma_edns" {
                    Self::Edns(Box::new(Resolver::new(
                        config,
                        lemma::transport::EdnsTransport,
                    )))
                } else {
                    Self::Lemma(Box::new(Resolver::new(
                        config,
                        lemma::transport::DnsTransport,
                    )))
                }
            }
            "hickory" => {
                let mut options = RecursorOptions::default();
                options.allow_server.push("127.0.0.1/32".parse().unwrap());
                Self::Hickory(Box::new(
                    Recursor::with_options(
                        &[addr.ip()],
                        options,
                        Local(addr, TokioRuntimeProvider::default()),
                    )
                    .unwrap(),
                ))
            }
            "unbound" | "unbound_worker" | "unbound_worker_full" => Self::Unbound(Unbound::new(
                addr.port(),
                library != "unbound",
                library == "unbound_worker_full",
            )),
            _ => unreachable!(),
        }
    }

    async fn query(&mut self, name: &CStr, ty: u16) -> Outcome {
        match self {
            Self::Unbound(ctx) => ctx.resolve(name, ty),
            Self::Lemma(ctx) => lemma_query(ctx, name, ty),
            Self::Edns(ctx) => lemma_query(ctx, name, ty),
            Self::Hickory(ctx) => {
                let host = HName::from_ascii(name.to_str().unwrap()).unwrap();
                let q = Query::query(host, RecordType::from(ty));
                match ctx.resolve(q, Instant::now(), false).await {
                    Err(e) if e.is_nx_domain() => Outcome::Missing,
                    Err(e) if e.is_no_records_found() => Outcome::NoData,
                    Err(e) => panic!("Hickory {name:?}: {e:?}"),
                    Ok(msg) => {
                        let mut values = msg.answers.iter().filter_map(|rr| match &rr.data {
                            RData::A(a) => Some(IpAddr::from(a.0)),
                            RData::AAAA(a) => Some(IpAddr::from(a.0)),
                            _ => None,
                        });
                        let address = values
                            .next()
                            .unwrap_or_else(|| panic!("Hickory {name:?}: {msg:?}"));
                        assert!(values.next().is_none());
                        Outcome::Address(address)
                    }
                }
            }
        }
    }
}

fn lemma_query<T: lemma::transport::Exchange>(ctx: &Resolver<T>, name: &CStr, ty: u16) -> Outcome {
    let host = Name::from_ascii(name.to_str().unwrap()).unwrap();
    let result = ctx.resolve(&host, ty).unwrap();
    match result.status {
        Status::Positive => {
            assert_eq!(result.records.len(), 1);
            Outcome::Address(result.addresses().next().unwrap())
        }
        Status::NxDomain => Outcome::Missing,
        Status::NoData => Outcome::NoData,
    }
}

fn main() {
    // SAFETY: ub_version returns a library-owned, NUL-terminated constant.
    eprintln!("libunbound {:?}", unsafe { CStr::from_ptr(ub_version()) });
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(run());
}

async fn run() {
    let (addr, counters) = serve();
    let snapshot = || counters.each_ref().map(|n| n.load(Ordering::Relaxed));
    let quick = std::env::var_os("LEMMA_SMOKE").is_some();
    println!("round,workload,library,lookups,a,aaaa,ns,other,with_opt,median_ns,p95_ns,startup_median_ns,startup_p95_ns");
    for round in 0..=if quick { 1 } else { 7 } {
        for (workload, prefix, ty, expected, count) in [
            ("cold_a", "host", 1, Outcome::Address(V4.into()), 64),
            ("zone_a", "host", 1, Outcome::Address(V4.into()), 256),
            ("zone_aaaa", "ipvsix", 28, Outcome::Address(V6.into()), 256),
            ("alias", "alias", 1, Outcome::Address(V4.into()), 128),
            ("nxdomain", "missing", 1, Outcome::Missing, 128),
            ("nodata", "host", 28, Outcome::NoData, 128),
            ("hit_a", "host", 1, Outcome::Address(V4.into()), 4096),
            ("hit_nx", "missing", 1, Outcome::Missing, 1024),
        ] {
            let n = if quick { 4 } else { count };
            let hit = workload.starts_with("hit_");
            let mut clients = [
                "lemma",
                "lemma_minimised",
                "lemma_edns",
                "hickory",
                "unbound",
                "unbound_worker",
                "unbound_worker_full",
            ];
            if std::env::var_os("LEMMA_REVERSE").is_some() {
                clients.reverse();
            }
            for i in 0..clients.len() {
                let library = clients[(i + round) % clients.len()];
                let mut client = Client::new(library, addr);
                let mut times = Vec::with_capacity(n);
                let mut queries = [0; 5];
                let mut startup = Vec::with_capacity(n);
                for j in 0..=n {
                    let index = if hit { 0 } else { j };
                    let name = CString::new(format!("{prefix}{index:05}.lab.bench.")).unwrap();
                    let expected = match expected {
                        Outcome::Address(_) if ty == 1 => {
                            Outcome::Address([V4[0], V4[1], (index >> 8) as u8, index as u8].into())
                        }
                        Outcome::Address(_) => Outcome::Address(IpAddr::from(
                            (u128::from_be_bytes(V6) & !0xffff | index as u128).to_be_bytes(),
                        )),
                        _ => expected,
                    };
                    if !hit {
                        tokio::task::yield_now().await;
                    }
                    let mut setup = None;
                    if j != 0 && workload == "cold_a" {
                        drop(client);
                        let start = Instant::now();
                        client = Client::new(library, addr);
                        setup = Some(start.elapsed().as_nanos());
                    }
                    let before = snapshot();
                    let start = Instant::now();
                    let result = client.query(&name, ty).await;
                    let elapsed = start.elapsed().as_nanos();
                    let after = snapshot();
                    assert_eq!(result, expected, "{library} {name:?}");
                    let requests =
                        after[..4].iter().sum::<usize>() - before[..4].iter().sum::<usize>();
                    if j == 0 || !hit {
                        assert!(
                            requests >= if workload == "alias" { 2 } else { 1 },
                            "{library} {workload}"
                        );
                    } else {
                        assert_eq!(requests, 0, "uncached {library} {workload}");
                    }
                    if j > 0 {
                        for k in 0..5 {
                            queries[k] += after[k] - before[k];
                        }
                        times.push(elapsed);
                        if let Some(setup) = setup {
                            startup.push(setup + elapsed);
                        }
                    }
                }
                times.sort_unstable();
                let [a, aaaa, ns, other, with_opt] = queries;
                startup.sort_unstable();
                let startup_csv = if startup.is_empty() {
                    ",".to_string()
                } else {
                    format!(
                        "{},{}",
                        startup[(n - 1) / 2],
                        startup[(95 * n).div_ceil(100) - 1]
                    )
                };
                if round > 0 || quick {
                    println!(
                        "{round},{workload},{library},{n},{a},{aaaa},{ns},{other},{with_opt},{},{},{startup_csv}",
                        times[(n - 1) / 2],
                        times[(95 * n).div_ceil(100) - 1]
                    );
                }
            }
        }
    }
}
