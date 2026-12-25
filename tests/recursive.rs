//! Deterministic DNS hierarchies. No public network dependency.
mod support;
use lemma::{
    transport::Exchange, write_message, BaseRcode, Config, Header, Name, Question, Rdata, Record,
    ResolveError, Resolver, Soa, Status,
};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const ROOT: [u8; 4] = [192, 0, 2, 1];
const PARENT: [u8; 4] = [192, 0, 2, 2];
const CHILD: [u8; 4] = [192, 0, 2, 3];
const OTHER: [u8; 4] = [192, 0, 2, 4];

#[test]
fn v1_resolver_is_shareable_and_keeps_the_documented_defaults() {
    fn shareable<T: Send + Sync>() {}
    shareable::<Resolver>();
    let c = Config::default();
    assert_eq!((c.max_work, c.max_queries, c.max_retries), (256, 64, 2));
    assert_eq!(c.timeout, Duration::from_secs(8));
    assert_eq!(c.attempt_timeout, Duration::from_millis(900));
    assert_eq!(c.port, 53);
    assert_eq!(c.cache_capacity, 1024);
    assert!(!c.allow_private && !c.forward_private_zones && !c.minimise_qname);
}

type History = Arc<Mutex<Vec<(IpAddr, Name, u16)>>>;
struct Network<F> {
    history: History,
    respond: F,
}
impl<F: Fn(IpAddr, &Name, u16) -> Vec<u8> + Sync + Send> Exchange for Network<F> {
    fn exchange(
        &self,
        attempt: &mut lemma::transport::Attempt<'_>,
    ) -> Result<Vec<u8>, lemma::transport::ExchangeError> {
        attempt
            .issue(lemma::transport::Protocol::Udp)?
            .send(|server, name, ty, _, _| {
                self.history
                    .lock()
                    .unwrap()
                    .push((server.ip(), name.clone(), ty));
                Ok((self.respond)(server.ip(), name, ty))
            })
    }
}
fn setup<F: Fn(IpAddr, &Name, u16) -> Vec<u8> + Sync + Send>(
    respond: F,
    budget: u16,
) -> (Resolver<Network<F>>, History) {
    setup_with(respond, budget, false)
}
fn setup_with<F: Fn(IpAddr, &Name, u16) -> Vec<u8> + Sync + Send>(
    respond: F,
    budget: u16,
    minimise_qname: bool,
) -> (Resolver<Network<F>>, History) {
    let history = History::default();
    let transport = Network {
        history: history.clone(),
        respond,
    };
    let config = Config {
        roots: vec![ROOT.into()],
        allow_private: true,
        forward_private_zones: true,
        max_queries: budget,
        minimise_qname,
        ..Config::default()
    };
    (Resolver::new(config, transport), history)
}
fn name(text: &str) -> Name {
    Name::from_ascii(text).unwrap()
}
fn rr<'a>(owner: &'a Name, data: Rdata<'a>) -> Record<'a> {
    Record {
        owner: owner.into(),
        class: 1,
        ttl: 60,
        data,
    }
}
fn reply(
    q: &Name,
    ty: u16,
    aa: bool,
    code: u8,
    answers: &[Record<'_>],
    authority: &[Record<'_>],
    additional: &[Record<'_>],
) -> Vec<u8> {
    let mut header = Header::response_to(&Header::query(7));
    header.flags.authoritative = aa;
    header.flags.response_code = BaseRcode::new(code).unwrap();
    let mut packet = vec![0; 1024];
    let question = Question {
        name: q.into(),
        qtype: ty,
        qclass: 1,
    };
    let size = write_message(
        &mut packet,
        header,
        &[question],
        answers,
        authority,
        additional,
    )
    .unwrap();
    packet.truncate(size);
    packet
}
fn referral(q: &Name, ty: u16, zone: &str, ns: &str, ip: &[u8; 4]) -> Vec<u8> {
    let zone = name(zone);
    let ns = name(ns);
    reply(
        q,
        ty,
        false,
        0,
        &[],
        &[rr(&zone, Rdata::Ns((&ns).into()))],
        &[
            rr(&name("unrelated.test"), Rdata::A(&[192, 0, 2, 254])),
            rr(&ns, Rdata::A(ip)),
        ],
    )
}
fn address(q: &Name, ip: &[u8; 4]) -> Vec<u8> {
    reply(q, 1, true, 0, &[rr(q, Rdata::A(ip))], &[], &[])
}

#[test]
fn iterative_sibling_glue_and_outside_nameserver() {
    let (resolver, history) = setup(
        |server, q, ty| {
            if server == IpAddr::from(ROOT) && *q == name("www.example.test") {
                // A sibling target under the shared root breaks a possible cycle.
                referral(q, ty, "test", "ns.parent.other", &PARENT)
            } else if server == IpAddr::from(PARENT) {
                // The parent for test cannot provide trusted addresses under other.
                referral(q, ty, "example.test", "ns.other", &[192, 0, 2, 254])
            } else if server == IpAddr::from(ROOT) && *q == name("ns.other") {
                referral(q, ty, "other", "auth.other", &OTHER)
            } else if server == IpAddr::from(OTHER) {
                address(q, &CHILD)
            } else {
                assert_eq!(server, IpAddr::from(CHILD));
                address(q, &[203, 0, 113, 42])
            }
        },
        10,
    );
    let answer = resolver.resolve(&name("www.example.test"), 1).unwrap();
    assert_eq!(
        answer.addresses().next(),
        Some(IpAddr::from([203, 0, 113, 42]))
    );
    let hit = resolver.resolve(&name("WWW.Example.Test"), 1).unwrap();
    assert!(Arc::ptr_eq(&hit, &answer));
    let servers: Vec<_> = history.lock().unwrap().iter().map(|s| s.0).collect();
    assert_eq!(
        servers,
        [ROOT, PARENT, ROOT, OTHER, CHILD].map(IpAddr::from)
    );
}

#[test]
fn aliases_restart_and_bound_freshness() {
    let (resolver, history) = setup(
        |_, q, ty| {
            let target = name("target.other");
            if *q == target {
                return address(q, &CHILD);
            }
            let mut alias = rr(q, Rdata::Cname((&target).into()));
            alias.ttl = 7;
            reply(
                q,
                ty,
                true,
                0,
                &[alias, rr(&target, Rdata::A(&OTHER))],
                &[],
                &[],
            )
        },
        4,
    );
    let a = resolver.resolve(&name("alias.test"), 1).unwrap();
    assert_eq!(a.canonical_name, name("target.other"));
    assert_eq!(a.addresses().next(), Some(IpAddr::from(CHILD)));
    assert!(a.remaining() <= Duration::from_secs(7));
    assert_eq!(history.lock().unwrap().len(), 2);
}

#[test]
fn alias_stack_at_depth_limit() {
    for terminal in [15, 16] {
        let (resolver, history) = setup(
            move |_, q, ty| {
                let index = (0..=terminal)
                    .find(|i| *q == name(&format!("a{i}.example")))
                    .unwrap();
                if index == terminal {
                    return address(q, &CHILD);
                }
                let next = name(&format!("a{}.example", index + 1));
                let mut alias = rr(q, Rdata::Cname((&next).into()));
                if index == 7 {
                    alias.ttl = 5;
                }
                reply(q, ty, true, 0, &[alias], &[], &[])
            },
            32,
        );
        let result = resolver.resolve(&name("a0.example"), 1);
        if terminal == 15 {
            let answer = result.unwrap();
            assert_eq!(answer.canonical_name, name("a15.example"));
            assert!(answer.remaining() <= Duration::from_secs(5));
            assert!(answer.remaining() > Duration::ZERO);
        } else {
            assert_eq!(result.unwrap_err(), ResolveError::Budget);
        }
        assert_eq!(history.lock().unwrap().len(), 16);
    }
}

#[test]
fn cycle_and_shared_budget() {
    let (resolver, _) = setup(
        |_, q, ty| reply(q, ty, true, 0, &[rr(q, Rdata::Cname(q.into()))], &[], &[]),
        10,
    );
    assert_eq!(
        resolver.resolve(&name("loop.test"), 1).unwrap_err(),
        ResolveError::Cycle
    );
    let (resolver, history) = setup(|_, q, ty| referral(q, ty, "test", "ns.test", &PARENT), 1);
    assert_eq!(
        resolver.resolve(&name("host.test"), 1).unwrap_err(),
        ResolveError::Budget
    );
    assert_eq!(history.lock().unwrap().len(), 1);
}

#[test]
fn glueless_dependency_spends_the_parent_budget() {
    let host = name("host.test");
    let ns = name("ns.other");
    let path = [
        (ROOT.into(), host.clone(), 1),
        (ROOT.into(), ns.clone(), 1),
        (CHILD.into(), host.clone(), 1),
    ];
    for budget in 1..=3 {
        let (resolver, history) = setup(
            |server, q, ty| {
                if server == IpAddr::from(CHILD) {
                    address(q, &OTHER)
                } else if *q == ns {
                    address(q, &CHILD)
                } else {
                    reply(
                        q,
                        ty,
                        false,
                        0,
                        &[],
                        &[rr(&name("test"), Rdata::Ns((&ns).into()))],
                        &[],
                    )
                }
            },
            budget,
        );
        let result = resolver.resolve(&host, 1);
        assert_eq!(*history.lock().unwrap(), path[..usize::from(budget)]);
        if budget < 3 {
            assert_eq!(result.unwrap_err(), ResolveError::Budget);
        } else {
            assert_eq!(result.unwrap().addresses().next(), Some(OTHER.into()));
        }
    }
}

#[test]
fn alias_and_external_ns_share_query_budget() {
    let alias = name("alias.example");
    let target = name("target.example");
    let ns = name("ns.other");
    let path = [
        (ROOT.into(), alias.clone(), 1),
        (ROOT.into(), target.clone(), 1),
        (ROOT.into(), ns.clone(), 1),
        (CHILD.into(), target.clone(), 1),
    ];
    // Ten driver steps: enter and poll alias, enter and poll target,
    // suspend for NS, enter and poll NS, resume, poll target, resume.
    // A failed NS A lookup adds a final poll, another suspension and
    // three steps for AAAA. The failed A query still costs a permit.
    let ipv6 = [0x20, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let mut fallback = path.to_vec();
    fallback.insert(3, (ROOT.into(), ns.clone(), 28));
    fallback[4].0 = ipv6.into();

    for (expected, steps) in [(&path[..], 10), (&fallback[..], 15)] {
        let cost = expected.len() as u16;
        for (budget, work) in (0..=cost)
            .map(|b| (b, 256))
            .chain([(cost, steps - 1), (cost, steps)])
        {
            let history = History::default();
            let transport = Network {
                history: history.clone(),
                respond: |server: IpAddr, q: &Name, ty| {
                    if q == &alias {
                        reply(
                            q,
                            ty,
                            true,
                            0,
                            &[rr(q, Rdata::Cname((&target).into()))],
                            &[],
                            &[],
                        )
                    } else if q == &ns && cost == 5 {
                        if ty == 1 {
                            reply(q, ty, false, 2, &[], &[], &[])
                        } else {
                            reply(q, ty, true, 0, &[rr(q, Rdata::Aaaa(&ipv6))], &[], &[])
                        }
                    } else if q == &ns {
                        address(q, &CHILD)
                    } else if server == IpAddr::from(ROOT) {
                        reply(
                            q,
                            ty,
                            false,
                            0,
                            &[],
                            &[rr(&name("example"), Rdata::Ns((&ns).into()))],
                            &[],
                        )
                    } else {
                        address(q, &OTHER)
                    }
                },
            };
            let resolver = Resolver::new(
                Config {
                    roots: vec![ROOT.into()],
                    cache_capacity: 0,
                    allow_private: true,
                    max_queries: budget,
                    max_work: work,
                    ..Config::default()
                },
                transport,
            );
            let result = resolver.resolve(&alias, 1);
            assert_eq!(
                *history.lock().unwrap(),
                expected[..usize::from(budget)],
                "queries={budget}, work={work}"
            );
            if budget < cost || work < steps {
                assert_eq!(result.unwrap_err(), ResolveError::Budget);
            } else {
                let answer = result.unwrap();
                assert_eq!(answer.status, Status::Positive);
                assert_eq!(answer.canonical_name, target);
                assert_eq!(
                    answer.addresses().collect::<Vec<_>>(),
                    [IpAddr::from(OTHER)]
                );
            }
        }
    }
}

#[test]
fn negatives_need_authority_and_expiry() {
    for (code, status) in [(0, Status::NoData), (3, Status::NxDomain)] {
        let (resolver, history) = setup(
            move |_, q, ty| {
                let root = (&Name::ROOT).into();
                let soa = Soa {
                    mname: root,
                    rname: root,
                    serial: 1,
                    refresh: 60,
                    retry: 60,
                    expire: 600,
                    minimum: 9,
                };
                reply(
                    q,
                    ty,
                    true,
                    code,
                    &[],
                    &[rr(&Name::ROOT, Rdata::Soa(soa))],
                    &[],
                )
            },
            4,
        );
        for _ in 0..2 {
            let value = resolver.resolve(&name("missing.test"), 28).unwrap();
            assert_eq!(value.status, status);
            assert!(value.remaining() <= Duration::from_secs(9));
        }
        assert_eq!(history.lock().unwrap().len(), 1);
    }
    let (resolver, history) = setup(|_, q, ty| reply(q, ty, true, 3, &[], &[], &[]), 4);
    for _ in 0..2 {
        assert_eq!(
            resolver.resolve(&name("missing.test"), 1).unwrap().status,
            Status::NxDomain
        );
    }
    assert_eq!(history.lock().unwrap().len(), 2);
}

#[test]
fn ignores_untrusted_answers_and_nonprogress() {
    let (resolver, _) = setup(
        |_, q, ty| reply(q, ty, false, 0, &[rr(q, Rdata::A(&CHILD))], &[], &[]),
        4,
    );
    assert_eq!(
        resolver.resolve(&name("host.test"), 1).unwrap_err(),
        ResolveError::NoNameserver
    );
    let (resolver, history) = setup(|_, q, ty| referral(q, ty, "test", "ns.test", &PARENT), 4);
    assert_eq!(
        resolver.resolve(&name("host.test"), 1).unwrap_err(),
        ResolveError::NoNameserver
    );
    assert_eq!(history.lock().unwrap().len(), 2);
}

#[test]
fn remembers_proven_routes_but_recovers_from_a_stale_hint() {
    let (resolver, history) = setup(
        |server, q, ty| {
            if server == IpAddr::from(ROOT) {
                let ip = if *q == name("third.test") {
                    CHILD
                } else {
                    PARENT
                };
                referral(q, ty, "test", "ns.test", &ip)
            } else if server == IpAddr::from(PARENT) && *q == name("third.test") {
                reply(q, ty, false, 2, &[], &[], &[])
            } else {
                address(q, &CHILD)
            }
        },
        8,
    );
    for q in ["first.test", "second.TEST", "third.test", "fourth.test"] {
        resolver.resolve(&name(q), 1).unwrap();
    }
    let path: Vec<_> = history.lock().unwrap().iter().map(|s| s.0).collect();
    assert_eq!(
        path,
        [ROOT, PARENT, PARENT, PARENT, ROOT, CHILD, CHILD].map(IpAddr::from)
    );
}

#[test]
fn fallback_to_second_parent_after_dead_glue() {
    let history = History::default();
    let transport = Network {
        history: history.clone(),
        respond: |server: IpAddr, q: &Name, ty: u16| {
            if server == IpAddr::from(ROOT) {
                referral(q, ty, "test", "ns.test", &PARENT)
            } else if server == IpAddr::from(PARENT) {
                reply(q, ty, false, 2, &[], &[], &[])
            } else if server == IpAddr::from(OTHER) {
                referral(q, ty, "test", "ns.test", &CHILD)
            } else {
                address(q, &CHILD)
            }
        },
    };
    let resolver = Resolver::new(
        Config {
            roots: vec![ROOT.into(), OTHER.into()],
            allow_private: true,
            forward_private_zones: true,
            ..Config::default()
        },
        transport,
    );
    resolver.resolve(&name("host.test"), 1).unwrap();
    let path: Vec<_> = history.lock().unwrap().iter().map(|s| s.0).collect();
    assert_eq!(path, [ROOT, PARENT, OTHER, CHILD].map(IpAddr::from));
}

#[test]
fn external_ns_uses_ipv6_after_failed_ipv4() {
    let v6 = [0x20, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let (resolver, history) = setup(
        |server, q, ty| {
            if server == IpAddr::from(ROOT) && *q == name("ns.other") {
                if ty == 1 {
                    address(q, &OTHER)
                } else {
                    reply(q, ty, true, 0, &[rr(q, Rdata::Aaaa(&v6))], &[], &[])
                }
            } else if server == IpAddr::from(ROOT) {
                referral(q, ty, "test", "ns.test", &PARENT)
            } else if server == IpAddr::from(PARENT) {
                referral(q, ty, "sub.test", "ns.other", &CHILD)
            } else if server == IpAddr::from(OTHER) {
                reply(q, ty, false, 2, &[], &[], &[])
            } else {
                assert_eq!(server, IpAddr::from(v6));
                address(q, &CHILD)
            }
        },
        10,
    );
    resolver.resolve(&name("host.sub.test"), 1).unwrap();
    let path: Vec<_> = history.lock().unwrap().iter().map(|s| s.0).collect();
    assert_eq!(
        path,
        [
            ROOT.into(),
            PARENT.into(),
            ROOT.into(),
            OTHER.into(),
            ROOT.into(),
            IpAddr::from(v6)
        ]
    );
}

#[test]
fn direct_nxdomain_is_name_wide_but_alias_negatives_are_typed() {
    let (resolver, history) = setup(
        |_, q, ty| {
            let target = name("missing.other");
            let root = (&Name::ROOT).into();
            let soa = Soa {
                mname: root,
                rname: root,
                serial: 1,
                refresh: 60,
                retry: 60,
                expire: 600,
                minimum: 9,
            };
            let zone = name("other");
            let authority = rr(&zone, Rdata::Soa(soa));
            if *q == target {
                reply(q, ty, true, 3, &[], &[authority], &[])
            } else {
                reply(
                    q,
                    ty,
                    true,
                    3,
                    &[rr(q, Rdata::Cname((&target).into()))],
                    &[authority],
                    &[],
                )
            }
        },
        5,
    );
    for ty in [1, 28] {
        assert_eq!(
            resolver.resolve(&name("alias.test"), ty).unwrap().status,
            Status::NxDomain
        );
    }
    // The alias is question-specific. Its target is directly absent.
    assert_eq!(
        history
            .lock()
            .unwrap()
            .iter()
            .map(|(_, n, t)| (n.clone(), *t))
            .collect::<Vec<_>>(),
        [
            (name("alias.test"), 1),
            (name("missing.other"), 1),
            (name("alias.test"), 28)
        ]
    );
    for ty in [1, 28] {
        assert_eq!(
            resolver.resolve(&name("missing.other"), ty).unwrap().status,
            Status::NxDomain
        );
    }
    assert_eq!(history.lock().unwrap().len(), 3);
}

#[test]
fn no_evidence_nodata_is_not_cached_and_failure_is_suppressed() {
    let (resolver, history) = setup(|_, q, ty| reply(q, ty, true, 0, &[], &[], &[]), 3);
    for _ in 0..2 {
        assert_eq!(
            resolver.resolve(&name("empty.test"), 1).unwrap().status,
            Status::NoData
        );
    }
    assert_eq!(history.lock().unwrap().len(), 2);
    let (resolver, history) = setup(|_, q, ty| reply(q, ty, false, 2, &[], &[], &[]), 3);
    for _ in 0..2 {
        assert_eq!(
            resolver.resolve(&name("failed.test"), 1).unwrap_err(),
            ResolveError::NoNameserver
        );
    }
    assert_eq!(history.lock().unwrap().len(), 1);
}

// Keep the DNS transport real while routing both logical servers to ephemeral
// loopback ports. No privileged port, external traffic or address aliases.
#[test]
fn delegation_then_truncated_udp_then_tcp_then_cache_hit() {
    use lemma::transport::DnsTransport;
    use std::io::{Read, Write};
    use std::net::UdpSocket;
    use std::thread;

    struct Loopback(SocketAddr, SocketAddr);
    impl Exchange for Loopback {
        fn endpoint(&self, server: SocketAddr) -> SocketAddr {
            if server.ip() == IpAddr::from(ROOT) {
                self.0
            } else {
                assert_eq!(server.ip(), IpAddr::from(CHILD));
                self.1
            }
        }
        fn exchange(
            &self,
            attempt: &mut lemma::transport::Attempt<'_>,
        ) -> Result<Vec<u8>, lemma::transport::ExchangeError> {
            DnsTransport.exchange(attempt)
        }
    }

    let limit = Duration::from_secs(3);
    let (listener, child) = support::loopback_pair();
    let root = UdpSocket::bind("127.0.0.1:0").unwrap();
    let transport = Loopback(root.local_addr().unwrap(), child.local_addr().unwrap());
    let config = Config {
        roots: vec![ROOT.into()],
        allow_private: true,
        attempt_timeout: limit,
        timeout: limit,
        max_queries: 3, // Root UDP, child UDP, child TCP.
        ..Config::default()
    };
    let resolver = Resolver::new(config, transport);
    let client = thread::spawn(move || {
        let first = resolver.resolve(&name("www.example"), 1).unwrap();
        assert_eq!(first.addresses().collect::<Vec<_>>(), [IpAddr::from(OTHER)]);
        let second = resolver.resolve(&name("WWW.Example"), 1).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
    });

    let receive = |socket: &UdpSocket| {
        socket.set_read_timeout(Some(limit)).unwrap();
        let mut buf = [0; 512];
        let (n, peer) = socket.recv_from(&mut buf).unwrap();
        assert_eq!(
            &buf[2..n],
            b"\0\0\0\x01\0\0\0\0\0\0\x03www\x07example\0\0\x01\0\x01"
        );
        (buf[..n].to_vec(), peer)
    };
    let host = name("www.example");
    let (query, peer) = receive(&root);
    let mut cut = referral(&host, 1, "example", "ns.example", &CHILD);
    cut[..2].copy_from_slice(&query[..2]);
    root.send_to(&cut, peer).unwrap();

    let (query, peer) = receive(&child);
    let mut truncated = query.clone();
    truncated[2] = 0x82;
    child.send_to(&truncated, peer).unwrap();
    listener.set_nonblocking(true).unwrap();
    let (mut stream, _) = loop {
        match listener.accept() {
            Ok(pair) => break pair,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && !client.is_finished() => {
                thread::sleep(Duration::from_millis(1));
            }
            Err(e) => panic!("missing TCP retry: {e}"),
        }
    };
    stream.set_read_timeout(Some(limit)).unwrap();
    let mut frame = vec![0; query.len() + 2];
    stream.read_exact(&mut frame).unwrap();
    assert_eq!(&frame[..2], (query.len() as u16).to_be_bytes());
    assert_eq!(&frame[2..], query);
    let mut answer = address(&host, &OTHER);
    answer[..2].copy_from_slice(&query[..2]);
    stream
        .write_all(&(answer.len() as u16).to_be_bytes())
        .unwrap();
    stream.write_all(&answer).unwrap();
    client.join().unwrap();
}

#[test]
fn local_answers_never_reach_a_root_even_with_cache_disabled() {
    let resolver = Resolver::new(
        Config {
            cache_capacity: 0,
            ..Config::default()
        },
        Network {
            history: History::default(),
            respond: |_: IpAddr, _: &Name, _: u16| -> Vec<u8> {
                panic!("local name escaped to DNS")
            },
        },
    );
    for text in [
        "test",
        "x.Test",
        "x.onion",
        "invalid",
        "one.two.INVALID",
        "1.10.in-addr.arpa",
        "9.8.7.10.IN-ADDR.ARPA",
        "1.0.16.172.in-addr.arpa",
        "2.31.172.in-addr.arpa",
        "1.2.168.192.in-addr.arpa",
    ] {
        assert_eq!(
            resolver.resolve(&name(text), 12).unwrap().status,
            Status::NxDomain
        );
    }
    let host = name("foo.LocalHost");
    for (ty, ip) in [(1, "127.0.0.1"), (28, "::1")] {
        let a = resolver.resolve(&host, ty).unwrap();
        assert_eq!(a.canonical_name, host);
        assert_eq!(
            a.addresses().collect::<Vec<_>>(),
            [ip.parse::<IpAddr>().unwrap()]
        );
        assert!(a.remaining().is_zero());
    }
    assert_eq!(resolver.resolve(&host, 15).unwrap().status, Status::NoData);
}

#[test]
fn reserved_names_cannot_escape_via_aliases_or_nameserver_glue() {
    let (resolver, history) = setup(
        |_, q, ty| {
            if *q == name("alias.example") {
                let target = name("secret.onion");
                reply(
                    q,
                    ty,
                    true,
                    0,
                    &[rr(q, Rdata::Cname((&target).into()))],
                    &[],
                    &[],
                )
            } else if *q == name("ns.example") {
                referral(q, ty, "example", "ns.localhost", &CHILD)
            } else {
                panic!("reserved dependency reached an upstream")
            }
        },
        4,
    );
    let a = resolver.resolve(&name("alias.example"), 1).unwrap();
    assert_eq!(a.status, Status::NxDomain);
    assert_eq!(a.canonical_name, name("secret.onion"));
    assert_eq!(
        resolver.resolve(&name("ns.example"), 1).unwrap_err(),
        ResolveError::NoNameserver
    );
    assert_eq!(history.lock().unwrap().len(), 2);
}

#[test]
fn private_reverse_override_is_narrow_and_uses_whole_labels() {
    for forward in [false, true] {
        let history = History::default();
        let resolver = Resolver::new(
            Config {
                forward_private_zones: forward,
                ..Config::default()
            },
            Network {
                history: history.clone(),
                respond: |_: IpAddr, q: &Name, _: u16| address(q, &OTHER),
            },
        );
        for q in [
            "1.10.in-addr.arpa",
            "private.test",
            "a.d.f.ip6.arpa",
            "3.64.100.in-addr.arpa",
        ] {
            let expected = if forward {
                Status::Positive
            } else {
                Status::NxDomain
            };
            assert_eq!(resolver.resolve(&name(q), 1).unwrap().status, expected);
        }
        for q in [
            "notlocalhost",
            "test.example",
            "15.172.in-addr.arpa",
            "32.172.in-addr.arpa",
            "10.in-addr.arpa.example",
        ] {
            assert_eq!(
                resolver.resolve(&name(q), 1).unwrap().status,
                Status::Positive
            );
        }
        let binary = Name::from_labels([&b"foo.onion"[..]]).unwrap();
        assert_eq!(
            resolver.resolve(&binary, 1).unwrap().status,
            Status::Positive
        );
        assert_eq!(history.lock().unwrap().len(), if forward { 10 } else { 6 });
    }
}

#[test]
fn nameserver_cname_is_skipped_before_chasing_it_or_retrying_aaaa() {
    let (resolver, history) = setup(
        |server, q, ty| {
            assert_eq!(ty, 1);
            if *q == name("ns.other") {
                let target = name("do-not-query.example");
                return reply(
                    q,
                    ty,
                    true,
                    0,
                    &[rr(q, Rdata::Cname((&target).into()))],
                    &[],
                    &[],
                );
            }
            assert_eq!(*q, name("host.sub.test"));
            if server == IpAddr::from(ROOT) {
                referral(q, ty, "test", "ns.test", &PARENT)
            } else {
                assert_eq!(server, IpAddr::from(PARENT));
                referral(q, ty, "sub.test", "ns.other", &OTHER)
            }
        },
        8,
    );
    assert_eq!(
        resolver.resolve(&name("host.sub.test"), 1).unwrap_err(),
        ResolveError::AliasedNameserver
    );
    assert_eq!(history.lock().unwrap().len(), 3);
}

#[test]
fn ds_skips_the_cached_child_but_uses_the_cached_parent() {
    let (resolver, history) = setup(
        |server, q, ty| {
            if server == IpAddr::from(ROOT) {
                return referral(q, ty, "test", "ns.test", &PARENT);
            }
            if server == IpAddr::from(PARENT) {
                if ty == 43 {
                    let data = Rdata::Unknown {
                        kind: 43,
                        bytes: &[2; 36],
                    };
                    return reply(q, ty, true, 0, &[rr(q, data)], &[], &[]);
                }
                return referral(q, ty, "child.test", "ns.child.test", &CHILD);
            }
            assert_eq!(server, IpAddr::from(CHILD));
            assert_eq!(ty, 1);
            address(q, &OTHER)
        },
        6,
    );
    resolver.resolve(&name("www.child.test"), 1).unwrap();
    let result = resolver.resolve(&name("CHILD.test"), 43).unwrap();
    assert_eq!(result.status, Status::Positive);
    assert!(
        matches!(&result.records[..], [lemma::Value::Unknown { kind: 43, bytes }] if bytes.as_ref() == [2; 36])
    );
    let path: Vec<_> = history.lock().unwrap().iter().map(|s| s.0).collect();
    assert_eq!(path, [ROOT, PARENT, CHILD, PARENT].map(IpAddr::from));
}

#[test]
fn ds_cannot_follow_referral_across_its_own_cut() {
    let (resolver, history) = setup(
        |_, q, ty| referral(q, ty, "child.test", "ns.child.test", &CHILD),
        4,
    );
    assert_eq!(
        resolver.resolve(&name("child.test"), 43).unwrap_err(),
        ResolveError::NoNameserver
    );
    assert_eq!(history.lock().unwrap().len(), 1);
}

#[test]
fn failed_cached_route_is_retired_even_when_roots_are_unavailable() {
    let (resolver, history) = setup(
        |server, q, ty| {
            if *q == name("during.test") {
                reply(q, ty, false, 2, &[], &[], &[])
            } else if server == IpAddr::from(ROOT) {
                referral(q, ty, "test", "ns.test", &PARENT)
            } else {
                address(q, &CHILD)
            }
        },
        5,
    );
    resolver.resolve(&name("before.test"), 1).unwrap();
    assert_eq!(
        resolver.resolve(&name("during.test"), 1).unwrap_err(),
        ResolveError::NoNameserver
    );
    resolver.resolve(&name("after.test"), 1).unwrap();
    let path: Vec<_> = history.lock().unwrap().iter().map(|s| s.0).collect();
    assert_eq!(
        path,
        [ROOT, PARENT, PARENT, ROOT, ROOT, PARENT].map(IpAddr::from)
    );
}

#[test]
fn late_failure_cannot_retire_another_lookups_new_route() {
    use std::{sync::mpsc, thread};
    let (entered, started) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    let resume = Mutex::new(resume);
    let limit = Duration::from_secs(3);
    let (resolver, history) = setup(
        |server, q, ty| {
            if server == IpAddr::from(ROOT) {
                if *q == name("slow.test") {
                    return reply(q, ty, false, 2, &[], &[], &[]);
                }
                let ip = if *q == name("prime.test") {
                    PARENT
                } else {
                    CHILD
                };
                return referral(q, ty, "test", "ns.test", &ip);
            }
            if server == IpAddr::from(PARENT) && *q != name("prime.test") {
                if *q == name("slow.test") {
                    entered.send(()).unwrap();
                    resume.lock().unwrap().recv_timeout(limit).unwrap();
                }
                return reply(q, ty, false, 2, &[], &[], &[]);
            }
            address(q, &OTHER)
        },
        6,
    );
    resolver.resolve(&name("prime.test"), 1).unwrap();
    thread::scope(|scope| {
        let slow = scope.spawn(|| resolver.resolve(&name("slow.test"), 1));
        started.recv_timeout(limit).unwrap();
        let replacement = resolver.resolve(&name("replace.test"), 1);
        release.send(()).unwrap();
        replacement.unwrap();
        assert_eq!(
            slow.join().unwrap().unwrap_err(),
            ResolveError::NoNameserver
        );
    });
    resolver.resolve(&name("next.test"), 1).unwrap();
    let path: Vec<_> = history.lock().unwrap().iter().map(|s| s.0).collect();
    assert_eq!(
        path,
        [ROOT, PARENT, PARENT, PARENT, ROOT, CHILD, ROOT, CHILD].map(IpAddr::from)
    );
}

// A single isolated socket plays all logical authorities. Map only the
// expected addresses. No glue can cause a connection to a real endpoint.
#[test]
fn hostile_referrals_fall_back_without_contacting_advertised_traps() {
    use lemma::transport::DnsTransport;
    use std::{net::UdpSocket, thread};
    const BAD_ALIAS: [u8; 4] = [93, 184, 216, 32];
    const BAD_DENIAL: [u8; 4] = [93, 184, 216, 33];
    const GOOD: [u8; 4] = [93, 184, 216, 34];
    const TRAP: [u8; 4] = [93, 184, 216, 35];
    struct Isolated {
        endpoint: SocketAddr,
        child: SocketAddr,
        path: Arc<Mutex<Vec<IpAddr>>>,
    }
    impl Exchange for Isolated {
        fn endpoint(&self, server: SocketAddr) -> SocketAddr {
            self.path.lock().unwrap().push(server.ip());
            assert!(
                [ROOT, PARENT, OTHER, BAD_ALIAS, BAD_DENIAL, GOOD]
                    .map(IpAddr::from)
                    .contains(&server.ip()),
                "untrusted destination {server}"
            );
            if [ROOT, PARENT, OTHER]
                .map(IpAddr::from)
                .contains(&server.ip())
            {
                self.endpoint
            } else {
                self.child
            }
        }
        fn exchange(
            &self,
            attempt: &mut lemma::transport::Attempt<'_>,
        ) -> Result<Vec<u8>, lemma::transport::ExchangeError> {
            DnsTransport.exchange(attempt)
        }
    }
    let limit = Duration::from_secs(3);
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(limit)).unwrap();
    // Separate IPs keep the three root and three child attempts on distinct retry keys.
    let child = UdpSocket::bind("[::1]:0").unwrap();
    child.set_read_timeout(Some(limit)).unwrap();
    let path = Arc::new(Mutex::new(Vec::new()));
    let transport = Isolated {
        endpoint: socket.local_addr().unwrap(),
        child: child.local_addr().unwrap(),
        path: path.clone(),
    };
    let config = Config {
        roots: vec![ROOT.into(), PARENT.into(), OTHER.into()],
        max_queries: 6,
        timeout: limit,
        attempt_timeout: limit,
        ..Config::default()
    };
    let resolver = Resolver::new(config, transport);
    let client = thread::spawn(move || {
        let a = resolver
            .resolve(&name("\x04host.child.example"), 1)
            .unwrap();
        assert_eq!(a.addresses().collect::<Vec<_>>(), [IpAddr::from(CHILD)]);
        let again = resolver
            .resolve(&name("\x04HOST.child.example"), 1)
            .unwrap();
        assert!(Arc::ptr_eq(&a, &again));
    });
    let respond = |socket: &UdpSocket, mut bytes: Vec<u8>| {
        let mut query = [0; 512];
        let (len, peer) = socket.recv_from(&mut query).unwrap();
        assert_eq!(
            &query[12..len],
            b"\x05\x04host\x05child\x07example\0\0\x01\0\x01"
        );
        bytes[..2].copy_from_slice(&query[..2]);
        socket.send_to(&bytes, peer).unwrap();
    };
    let send = |bytes| respond(&socket, bytes);
    let q = name("\x04host.child.example");
    let zone = name("child.example");
    let ns = name("ns.child.example");
    let delegation = rr(&zone, Rdata::Ns((&ns).into()));
    // Two different delegation owners, even though both are ancestors.
    send(reply(
        &q,
        1,
        false,
        0,
        &[],
        &[delegation, rr(&name("example"), Rdata::Ns((&ns).into()))],
        &[rr(&ns, Rdata::A(&TRAP))],
    ));
    // Label-looking suffix bytes in a single label are not a zone cut.
    let binary = name("host.child.example");
    assert!(q.as_wire().ends_with(binary.as_wire()));
    send(reply(
        &q,
        1,
        false,
        0,
        &[],
        &[rr(&binary, Rdata::Ns((&ns).into()))],
        &[rr(&ns, Rdata::A(&TRAP))],
    ));
    // Only matching public addresses are eligible. The other records
    // would redirect the resolver or inject a false answer for the client.
    send(reply(
        &q,
        1,
        false,
        0,
        &[],
        &[delegation],
        &[
            rr(&q, Rdata::A(&TRAP)),
            rr(&ns, Rdata::A(&[127, 0, 0, 1])),
            rr(&ns, Rdata::A(&[169, 254, 169, 254])),
            rr(
                &ns,
                Rdata::Aaaa(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 127, 0, 0, 1]),
            ),
            rr(&ns, Rdata::A(&BAD_ALIAS)),
            rr(&ns, Rdata::A(&BAD_DENIAL)),
            rr(&name("NS.CHILD.example"), Rdata::A(&GOOD)),
        ],
    ));
    let send = |bytes| respond(&child, bytes);
    // Both contradictory authoritative replies must leave the remaining
    // server eligible. Chasing the alias would also change the wire question.
    let unrelated_type = rr(&q, Rdata::Aaaa(&[0; 16]));
    let target = name("trap.example");
    send(reply(
        &q,
        1,
        true,
        0,
        &[rr(&q, Rdata::Cname((&target).into())), unrelated_type],
        &[],
        &[],
    ));
    send(reply(&q, 1, true, 3, &[unrelated_type], &[], &[]));
    send(address(&q, &CHILD));
    client.join().unwrap();
    assert_eq!(
        *path.lock().unwrap(),
        [ROOT, PARENT, OTHER, BAD_ALIAS, BAD_DENIAL, GOOD].map(IpAddr::from)
    );
}

#[test]
fn zone_outages_require_a_complete_unresponsive_set_and_expire() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Silent {
        calls: Arc<AtomicUsize>,
        incomplete: bool,
    }
    impl Exchange for Silent {
        fn exchange(
            &self,
            attempt: &mut lemma::transport::Attempt<'_>,
        ) -> Result<Vec<u8>, lemma::transport::ExchangeError> {
            attempt
                .issue(lemma::transport::Protocol::Udp)?
                .send(|server, q, ty, _, _| {
                    self.calls.fetch_add(1, Ordering::Relaxed);
                    if server.ip() != IpAddr::from(ROOT) {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    if ty == 43 {
                        return Ok(reply(q, ty, true, 0, &[], &[], &[]));
                    }
                    if *q == name("other.example") {
                        return Ok(address(q, &OTHER));
                    }
                    let zone = name("down.example");
                    let first = name("a.down.example");
                    let second = name("b.down.example");
                    let glue = [rr(&first, Rdata::A(&PARENT)), rr(&second, Rdata::A(&CHILD))];
                    Ok(reply(
                        q,
                        ty,
                        false,
                        0,
                        &[],
                        &[
                            rr(&zone, Rdata::Ns((&first).into())),
                            rr(&zone, Rdata::Ns((&second).into())),
                        ],
                        &glue[..if self.incomplete { 1 } else { 2 }],
                    ))
                })
        }
    }
    let setup_silent = |incomplete| {
        let calls = Arc::new(AtomicUsize::new(0));
        let resolver = Resolver::new(
            Config {
                roots: vec![ROOT.into()],
                allow_private: true,
                ..Config::default()
            },
            Silent {
                calls: calls.clone(),
                incomplete,
            },
        );
        (resolver, calls)
    };
    let (resolver, calls) = setup_silent(false);
    for (host, ty) in [
        ("one.down.example", 1),
        ("two.DOWN.example", 28),
        ("down.example", 15),
    ] {
        assert_eq!(
            resolver.resolve(&name(host), ty).unwrap_err(),
            ResolveError::ZoneUnavailable
        );
        assert_eq!(calls.load(Ordering::Relaxed), 3);
    }
    // An unrelated sibling and a DS query to the parent remain live.
    assert_eq!(
        resolver.resolve(&name("other.example"), 1).unwrap().status,
        Status::Positive
    );
    assert_eq!(
        resolver.resolve(&name("down.example"), 43).unwrap().status,
        Status::NoData
    );
    assert_eq!(calls.load(Ordering::Relaxed), 5);
    let (partial, partial_calls) = setup_silent(true);
    for q in ["one.down.example", "two.down.example"] {
        assert_eq!(
            partial.resolve(&name(q), 1).unwrap_err(),
            ResolveError::Timeout
        );
    }
    assert_eq!(partial_calls.load(Ordering::Relaxed), 4);
    std::thread::sleep(Duration::from_millis(1050));
    assert_eq!(
        resolver.resolve(&name("two.down.example"), 28).unwrap_err(),
        ResolveError::ZoneUnavailable
    );
    assert_eq!(calls.load(Ordering::Relaxed), 8);
}

#[test]
fn minimisation_hides_labels_and_ignores_intermediate_aliases() {
    let (resolver, history) = setup_with(
        |server, q, ty| {
            if server == IpAddr::from(ROOT) {
                return referral(q, ty, "test", "ns.test", &PARENT);
            }
            if server == IpAddr::from(PARENT) {
                return referral(q, ty, "child.test", "ns.child.test", &CHILD);
            }
            assert_eq!(server, IpAddr::from(CHILD));
            if *q == name("branch.child.test") {
                let target = name("other.example");
                return reply(
                    q,
                    ty,
                    true,
                    0,
                    &[rr(q, Rdata::Cname((&target).into()))],
                    &[],
                    &[],
                );
            }
            reply(q, ty, true, 0, &[rr(q, Rdata::Aaaa(&[7; 16]))], &[], &[])
        },
        4,
        true,
    );
    let host = name("secret.branch.child.test");
    let answer = resolver.resolve(&host, 28).unwrap();
    assert_eq!(answer.canonical_name, host);
    assert_eq!(answer.addresses().next(), Some(IpAddr::from([7; 16])));
    assert_eq!(
        *history.lock().unwrap(),
        [
            (ROOT.into(), name("test"), 1),
            (PARENT.into(), name("child.test"), 1),
            (CHILD.into(), name("branch.child.test"), 1),
            (CHILD.into(), name("secret.branch.child.test"), 28)
        ]
    );
}

#[test]
fn minimisation_reuses_an_apex_answer_only_for_the_matching_target() {
    let (resolver, history) = setup_with(
        |_, q, ty| {
            if *q == name("example") {
                return address(q, &CHILD);
            }
            let target = name("example");
            reply(
                q,
                ty,
                true,
                0,
                &[rr(q, Rdata::Cname((&target).into()))],
                &[],
                &[],
            )
        },
        2,
        true,
    );
    let a = resolver.resolve(&name("alias.example"), 1).unwrap();
    assert_eq!(a.canonical_name, name("example"));
    assert_eq!(a.addresses().next(), Some(IpAddr::from(CHILD)));
    assert_eq!(history.lock().unwrap().len(), 2);
}

#[test]
fn minimisation_limits_deep_names_and_shares_the_original_budget() {
    let host = Name::from_labels(std::iter::repeat_n(&b"x"[..], 127)).unwrap();
    for limit in [9, 10] {
        let (resolver, history) = setup_with(
            |_, q, ty| {
                if ty == 1 {
                    reply(q, ty, true, 3, &[], &[], &[])
                } else {
                    reply(q, ty, true, 0, &[rr(q, Rdata::Aaaa(&[7; 16]))], &[], &[])
                }
            },
            limit,
            true,
        );
        let result = resolver.resolve(&host, 28);
        if limit == 9 {
            assert_eq!(result.unwrap_err(), ResolveError::Budget)
        } else {
            assert_eq!(result.unwrap().status, Status::Positive)
        }
        let asked: Vec<_> = history
            .lock()
            .unwrap()
            .iter()
            .map(|(_, n, t)| (n.labels().count(), *t))
            .collect();
        assert_eq!(
            asked,
            &[
                (1, 1),
                (2, 1),
                (3, 1),
                (4, 1),
                (24, 1),
                (44, 1),
                (64, 1),
                (85, 1),
                (106, 1),
                (127, 28)
            ][..usize::from(limit)]
        );
    }
}

#[test]
fn minimisation_restores_the_parents_disclosure_level_on_fallback() {
    let history = History::default();
    let transport = Network {
        history: history.clone(),
        respond: |server: IpAddr, q: &Name, ty: u16| {
            if server == IpAddr::from(ROOT) {
                return referral(q, ty, "example", "ns.example", &PARENT);
            }
            if server == IpAddr::from(PARENT) && q.labels().count() < 5 {
                return reply(q, ty, true, 0, &[], &[], &[]);
            }
            reply(q, ty, false, 2, &[], &[], &[])
        },
    };
    let resolver = Resolver::new(
        Config {
            roots: vec![ROOT.into(), OTHER.into()],
            allow_private: true,
            minimise_qname: true,
            ..Config::default()
        },
        transport,
    );
    let host = name("a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.q.example");
    assert_eq!(
        resolver.resolve(&host, 28).unwrap_err(),
        ResolveError::NoNameserver
    );
    let path = history.lock().unwrap();
    assert_eq!(path.first().unwrap(), &(ROOT.into(), name("example"), 1));
    assert!(path
        .iter()
        .any(|(ip, q, _)| *ip == IpAddr::from(PARENT) && q.labels().count() > 4));
    assert_eq!(path.last().unwrap(), &(OTHER.into(), name("example"), 1));
}

#[test]
fn dname_synthesis_preserves_prefix_and_never_redirects_the_owner() {
    let (resolver, history) = setup(
        |_, q, ty| {
            let owner = name("old.example");
            let target = name("new.example");
            if *q == name("host.New.example") || (*q == owner && ty == 1) {
                return address(q, &CHILD);
            }
            let mut record = rr(&owner, Rdata::Dname((&target).into()));
            record.ttl = 7;
            let packet = reply(q, ty, true, 0, &[record], &[], &[]);
            assert!(
                packet.ends_with(target.as_wire()),
                "DNAME target must stay uncompressed"
            );
            packet
        },
        6,
    );
    let q = name("Host.OLD.example");
    let a = resolver.resolve(&q, 1).unwrap();
    assert_eq!(
        a.canonical_name.as_wire(),
        name("Host.new.example").as_wire()
    );
    assert!(a.remaining() <= Duration::from_secs(7));
    let cname = resolver.resolve(&q, 5).unwrap();
    assert!(
        matches!(&*cname.records,[lemma::Value::Cname(n)] if n.as_wire()==name("Host.new.example").as_wire())
    );
    let owner = name("old.example");
    let exact = resolver.resolve(&owner, 39).unwrap();
    assert!(matches!(&*exact.records,[lemma::Value::Dname(n)] if **n==name("new.example")));
    assert!(exact.remaining().is_zero());
    assert_eq!(resolver.resolve(&owner, 1).unwrap().canonical_name, owner);
    assert_eq!(history.lock().unwrap().len(), 5);
}

#[test]
fn dname_rejects_conflicting_cname_and_bounds_zero_ttl() {
    let (resolver, history) = setup(
        |_, q, ty| {
            let owner = name("a.example");
            let target = name("b.example");
            if *q == name("ok.b.example") {
                return address(q, &OTHER);
            }
            let supplied = if *q == name("ok.a.example") {
                name("ok.b.example")
            } else {
                name("trap.example")
            };
            let mut cname = rr(q, Rdata::Cname((&supplied).into()));
            cname.ttl = 0;
            reply(
                q,
                ty,
                true,
                0,
                &[rr(&owner, Rdata::Dname((&target).into())), cname],
                &[],
                &[],
            )
        },
        5,
    );
    assert_eq!(
        resolver.resolve(&name("wrong.a.example"), 1).unwrap_err(),
        ResolveError::NoNameserver
    );
    for _ in 0..2 {
        let a = resolver.resolve(&name("ok.a.example"), 1).unwrap();
        assert!(a.remaining().is_zero());
        assert_eq!(a.canonical_name, name("ok.b.example"));
    }
    assert_eq!(
        history
            .lock()
            .unwrap()
            .iter()
            .map(|(_, q, _)| q.clone())
            .collect::<Vec<_>>(),
        [
            "wrong.a.example",
            "ok.a.example",
            "ok.b.example",
            "ok.a.example"
        ]
        .map(name)
    );
}

#[test]
fn dname_overflow_never_queries_a_truncated_name() {
    let (resolver, history) = setup(
        |_, q, ty| {
            let owner = name("example");
            let target = Name::from_labels(std::iter::repeat_n(&b"z"[..], 127)).unwrap();
            reply(
                q,
                ty,
                true,
                6,
                &[rr(&owner, Rdata::Dname((&target).into()))],
                &[],
                &[],
            )
        },
        5,
    );
    assert_eq!(
        resolver.resolve(&name("x.example"), 1).unwrap_err(),
        ResolveError::NameTooLong
    );
    assert_eq!(history.lock().unwrap().len(), 1);
}

#[test]
fn dname_during_minimisation_restores_hidden_labels() {
    let (resolver, history) = setup_with(
        |_, q, ty| {
            if *q == name("a.old") {
                return reply(
                    q,
                    ty,
                    true,
                    0,
                    &[rr(&name("old"), Rdata::Dname((&name("new")).into()))],
                    &[],
                    &[],
                );
            }
            if *q == name("hidden.a.new") {
                return address(q, &CHILD);
            }
            reply(q, ty, true, 0, &[], &[], &[])
        },
        6,
        true,
    );
    let a = resolver.resolve(&name("hidden.a.old"), 1).unwrap();
    assert_eq!(a.canonical_name, name("hidden.a.new"));
    let path: Vec<_> = history
        .lock()
        .unwrap()
        .iter()
        .map(|s| s.1.clone())
        .collect();
    assert_eq!(
        path,
        ["old", "a.old", "new", "a.new", "hidden.a.new"].map(name)
    );
}

#[test]
fn aliases_share_a_target_without_shortening_its_lifetime() {
    let (resolver, history) = setup(
        |_, q, ty| {
            let target = name("target.example");
            if *q == target {
                return address(q, &CHILD);
            }
            let mut alias = rr(q, Rdata::Cname((&target).into()));
            alias.ttl = 2;
            reply(q, ty, true, 0, &[alias], &[], &[])
        },
        3,
    );
    for q in ["one.example", "two.example"] {
        let a = resolver.resolve(&name(q), 1).unwrap();
        assert!(a.remaining() <= Duration::from_secs(2));
        assert_eq!(a.canonical_name, name("target.example"));
    }
    let direct = resolver.resolve(&name("TARGET.example"), 1).unwrap();
    assert!(direct.remaining() > Duration::from_secs(2));
    assert_eq!(history.lock().unwrap().len(), 3);
}

#[test]
fn nested_lookup_never_waits_for_the_only_cache_slot() {
    let resolver = Resolver::new(
        Config {
            cache_capacity: 1,
            timeout: Duration::from_secs(2),
            ..Config::default()
        },
        Network {
            history: History::default(),
            respond: |_: IpAddr, q: &Name, ty: u16| {
                let target = name("target.example");
                if *q == target {
                    address(q, &CHILD)
                } else {
                    reply(
                        q,
                        ty,
                        true,
                        0,
                        &[rr(q, Rdata::Cname((&target).into()))],
                        &[],
                        &[],
                    )
                }
            },
        },
    );
    assert_eq!(
        resolver.resolve(&name("alias.example"), 1).unwrap().status,
        Status::Positive
    );
}

#[test]
fn nameserver_dependencies_do_not_follow_previously_cached_aliases() {
    let (resolver, history) = setup(
        |server, q, ty| {
            let target = name("actual.other");
            if *q == name("ns.other") {
                return reply(
                    q,
                    ty,
                    true,
                    0,
                    &[rr(q, Rdata::Cname((&target).into()))],
                    &[],
                    &[],
                );
            }
            if *q == target {
                return address(q, &CHILD);
            }
            if server == IpAddr::from(ROOT) {
                referral(q, ty, "test", "ns.test", &PARENT)
            } else {
                referral(q, ty, "sub.test", "ns.other", &CHILD)
            }
        },
        8,
    );
    assert_eq!(
        resolver.resolve(&name("ns.other"), 1).unwrap().status,
        Status::Positive
    );
    assert_eq!(
        resolver.resolve(&name("host.sub.test"), 1).unwrap_err(),
        ResolveError::AliasedNameserver
    );
    assert_eq!(history.lock().unwrap().len(), 4);
}

#[test]
fn reverse_zones_keep_private_names_local_and_distinguish_the_apex() {
    let history = History::default();
    let resolver = Resolver::new(
        Config::default(),
        Network {
            history: history.clone(),
            respond: |_: IpAddr, q: &Name, _: u16| address(q, &OTHER),
        },
    );
    let zeros = "0.".repeat(31);
    let loopback = format!("1.{zeros}ip6.arpa");
    let unspecified = format!("0.{zeros}ip6.arpa");
    for zone in [
        "10.in-addr.arpa",
        "31.172.in-addr.arpa",
        "168.192.in-addr.arpa",
        "0.in-addr.arpa",
        "127.in-addr.arpa",
        "254.169.in-addr.arpa",
        "2.0.192.in-addr.arpa",
        "100.51.198.in-addr.arpa",
        "113.0.203.in-addr.arpa",
        "255.255.255.255.in-addr.arpa",
        "64.100.in-addr.arpa",
        "127.100.in-addr.arpa",
        "d.F.iP6.ArPa",
        "8.e.f.ip6.arpa",
        "B.E.F.ip6.arpa",
        "8.b.d.0.1.0.0.2.ip6.arpa",
        "0.f.F.f.3.ip6.arpa",
        &loopback,
        &unspecified,
    ] {
        let apex = name(zone);
        assert_eq!(resolver.resolve(&apex, 12).unwrap().status, Status::NoData);
        let ns = resolver.resolve(&apex, 2).unwrap();
        assert!(matches!(&*ns.records, [lemma::Value::Ns(n)] if **n == apex));
        let soa = resolver.resolve(&apex, 6).unwrap();
        assert!(
            matches!(&*soa.records, [lemma::Value::Soa(s)] if s.mname == apex && s.rname == name("nobody.invalid") && s.minimum == 0)
        );
        assert_eq!(
            resolver
                .resolve(&name(&format!("1.{zone}")), 12)
                .unwrap()
                .status,
            Status::NxDomain
        );
    }
    assert!(history.lock().unwrap().is_empty());
    for public in [
        "63.100.in-addr.arpa",
        "128.100.in-addr.arpa",
        "7.e.f.ip6.arpa",
        "c.e.f.ip6.arpa",
        "fd.ip6.arpa",
        "8.b.d.1.1.0.0.2.ip6.arpa",
        "1.f.f.f.3.ip6.arpa",
    ] {
        assert_eq!(
            resolver.resolve(&name(public), 1).unwrap().status,
            Status::Positive
        );
    }
    assert_eq!(history.lock().unwrap().len(), 7);
}

#[test]
fn service_records_keep_literal_targets_and_do_not_trigger_address_queries() {
    let (resolver, history) = setup(
        |_, q, ty| {
            assert_eq!(ty, 33);
            let target = name("Server.example");
            let service = |target, priority| {
                rr(
                    q,
                    Rdata::Srv {
                        priority,
                        weight: 258,
                        port: 8443,
                        target,
                    },
                )
            };
            let records = [service((&target).into(), 10), service(q.into(), 20)];
            let packet = reply(q, ty, true, 0, &records, &[], &[]);
            // The second target matches the question exactly. It must
            // still be literal, including the suffix shared by both targets.
            assert!(packet.ends_with(q.as_wire()));
            assert!(packet
                .windows(target.as_wire().len())
                .any(|s| s == target.as_wire()));
            packet
        },
        1,
    );
    let owner = name("_https._tcp.example");
    let answer = resolver.resolve(&owner, 33).unwrap();
    let [lemma::Value::Srv {
        priority: 10,
        weight: 258,
        port: 8443,
        target,
    }, lemma::Value::Srv {
        priority: 20,
        target: second,
        ..
    }] = &*answer.records
    else {
        panic!("unexpected SRV result")
    };
    assert_eq!(target.as_wire(), name("Server.example").as_wire());
    assert_eq!(**second, owner);
    assert!(Arc::ptr_eq(&answer, &resolver.resolve(&owner, 33).unwrap()));
    assert_eq!(history.lock().unwrap().len(), 1);
}

#[test]
fn repeated_rdata_keeps_wire_order_and_the_shortest_lifetime() {
    let (resolver, history) = setup(
        |_, q, ty| {
            let ips: Vec<_> = (1..=12).map(|i| [192, 0, 2, i]).collect();
            let mut records: Vec<_> = ips.iter().map(|ip| rr(q, Rdata::A(ip))).collect();
            let mut repeat = records[1];
            repeat.ttl = 0;
            records.insert(7, repeat);
            records.push(records[0]);
            reply(q, ty, true, 0, &records, &[], &[])
        },
        2,
    );
    for _ in 0..2 {
        let result = resolver.resolve(&name("many.example"), 1).unwrap();
        assert!(result
            .addresses()
            .eq((1..=12).map(|i| IpAddr::from([192, 0, 2, i]))));
        assert_eq!(result.remaining(), Duration::ZERO);
    }
    assert_eq!(history.lock().unwrap().len(), 2);
}

#[test]
fn repeated_ns_targets_ignore_ascii_case_and_preserve_first_spelling() {
    let (resolver, _) = setup(
        |_, q, ty| {
            let first = name("Ns.Example");
            let other = name("ns2.example");
            let repeat = name("ns.example");
            let records = [&first, &other, &repeat].map(|ns| rr(q, Rdata::Ns(ns.into())));
            reply(q, ty, true, 0, &records, &[], &[])
        },
        1,
    );
    let result = resolver.resolve(&name("example"), 2).unwrap();
    let [lemma::Value::Ns(a), lemma::Value::Ns(b)] = &*result.records else {
        panic!("expected two distinct NS records");
    };
    assert_eq!(a.as_wire(), name("Ns.Example").as_wire());
    assert_eq!(b.as_wire(), name("ns2.example").as_wire());
}

#[test]
fn minimisation_reuses_only_live_probe_progress_and_never_an_answer() {
    for ttl in [0, 60] {
        let (resolver, history) = setup_with(
            move |_, q, ty| {
                let mut record = rr(q, Rdata::A(&CHILD));
                record.ttl = ttl;
                reply(q, ty, true, 0, &[record], &[], &[])
            },
            3,
            true,
        );
        for host in ["one.lab.example", "two.Lab.Example"] {
            resolver.resolve(&name(host), 1).unwrap();
        }
        let queries: Vec<_> = history
            .lock()
            .unwrap()
            .iter()
            .map(|(_, q, _)| q.clone())
            .collect();
        let mut expected = vec![
            name("example"),
            name("lab.example"),
            name("one.lab.example"),
        ];
        if ttl == 0 {
            expected.extend([name("example"), name("lab.example")]);
        }
        expected.push(name("two.lab.example"));
        assert_eq!(queries, expected);
        // A real query for the probed name must still reach the server.
        resolver.resolve(&name("example"), 1).unwrap();
        assert_eq!(history.lock().unwrap().len(), expected.len() + 1);
    }
}

#[test]
fn minimisation_progress_is_private_to_one_endpoint_and_requires_capacity() {
    for (roots, capacity, expected_probes) in [
        (vec![ROOT.into()], 0, 2),
        (vec![ROOT.into(), PARENT.into()], 16, 2),
        (vec![ROOT.into()], 16, 1),
    ] {
        let history = History::default();
        let transport = Network {
            history: history.clone(),
            respond: |_, q: &Name, _| address(q, &CHILD),
        };
        let resolver = Resolver::new(
            Config {
                roots,
                cache_capacity: capacity,
                minimise_qname: true,
                ..Config::default()
            },
            transport,
        );
        for host in ["one.example", "two.example"] {
            resolver.resolve(&name(host), 1).unwrap();
        }
        let trace = history.lock().unwrap();
        assert_eq!(
            trace
                .iter()
                .filter(|(_, q, _)| *q == name("example"))
                .count(),
            expected_probes
        );
    }
}

// Repeated failed destinations in either storage slot must not spend
// the remaining exchange that can reach the working server.
#[test]
fn repeated_roots_share_the_attempt_budget_across_both_slots() {
    let history = History::default();
    let transport = Network {
        history: history.clone(),
        respond: |ip, q: &Name, ty| {
            if ip == IpAddr::from(OTHER) {
                address(q, &CHILD)
            } else {
                reply(q, ty, false, 2, &[], &[], &[])
            }
        },
    };
    let config = Config {
        roots: [ROOT, PARENT, ROOT, PARENT, OTHER]
            .map(IpAddr::from)
            .to_vec(),
        max_queries: 3,
        ..Config::default()
    };
    let resolver = Resolver::new(config, transport);
    let host = name("distinct.example");
    let result = resolver.resolve(&host, 1).unwrap();
    assert_eq!(result.addresses().next(), Some(IpAddr::from(CHILD)));
    let asked: Vec<_> = history
        .lock()
        .unwrap()
        .iter()
        .map(|(ip, _, _)| *ip)
        .collect();
    assert_eq!(asked, [ROOT, PARENT, OTHER].map(IpAddr::from));
}

fn denial(q: &Name, ty: u16, code: u8, apex: &Name) -> Vec<u8> {
    let soa = Soa {
        mname: apex.into(),
        rname: apex.into(),
        serial: 1,
        refresh: 60,
        retry: 60,
        expire: 600,
        minimum: 30,
    };
    reply(q, ty, true, code, &[], &[rr(apex, Rdata::Soa(soa))], &[])
}

#[test]
fn apex_denials_retry_another_authority_over_udp() {
    use lemma::transport::DnsTransport;
    use std::net::UdpSocket;
    use std::thread;

    struct Local([SocketAddr; 3]);
    impl Exchange for Local {
        fn endpoint(&self, server: SocketAddr) -> SocketAddr {
            let i = [ROOT, PARENT, OTHER]
                .iter()
                .position(|ip| IpAddr::from(*ip) == server.ip())
                .unwrap();
            self.0[i]
        }
        fn exchange(
            &self,
            attempt: &mut lemma::transport::Attempt<'_>,
        ) -> Result<Vec<u8>, lemma::transport::ExchangeError> {
            DnsTransport.exchange(attempt)
        }
    }

    for (ty, code) in [(43, 0), (1, 3)] {
        let limit = Duration::from_secs(3);
        let sockets = [(); 3].map(|_| UdpSocket::bind("127.0.0.1:0").unwrap());
        let transport = Local(sockets.each_ref().map(|s| s.local_addr().unwrap()));
        let resolver = Resolver::new(
            Config {
                roots: vec![ROOT.into()],
                allow_private: true,
                forward_private_zones: true,
                attempt_timeout: limit,
                timeout: limit,
                max_queries: 3,
                ..Config::default()
            },
            transport,
        );
        let q = name("child.test");
        let zone = name("test");
        let first = name("a.test");
        let second = name("b.test");
        let cut = reply(
            &q,
            ty,
            false,
            0,
            &[],
            &[
                rr(&zone, Rdata::Ns((&first).into())),
                rr(&zone, Rdata::Ns((&second).into())),
            ],
            &[rr(&first, Rdata::A(&PARENT)), rr(&second, Rdata::A(&OTHER))],
        );
        let unusable = denial(&q, ty, code, &name("CHILD.test"));
        let good = if ty == 43 {
            reply(
                &q,
                ty,
                true,
                0,
                &[rr(
                    &q,
                    Rdata::Unknown {
                        kind: 43,
                        bytes: &[2; 36],
                    },
                )],
                &[],
                &[],
            )
        } else {
            address(&q, &CHILD)
        };
        let client = thread::spawn(move || {
            let result = resolver.resolve(&q, ty).unwrap();
            assert_eq!(result.status, Status::Positive);
            assert!(Arc::ptr_eq(
                &result,
                &resolver.resolve(&name("Child.TEST"), ty).unwrap()
            ));
        });
        for (socket, mut response) in sockets.into_iter().zip([cut, unusable, good]) {
            socket.set_read_timeout(Some(limit)).unwrap();
            let mut packet = [0; 512];
            let (n, peer) = socket.recv_from(&mut packet).unwrap();
            assert_eq!(&packet[2..12], &[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
            assert_eq!(&packet[12..n - 4], b"\x05child\x04test\0");
            assert_eq!(&packet[n - 4..n], &[0, ty as u8, 0, 1]);
            response[..2].copy_from_slice(&packet[..2]);
            socket.send_to(&response, peer).unwrap();
        }
        client.join().unwrap();
    }
}

#[test]
fn parent_ds_and_ordinary_apex_nodata_are_cacheable() {
    for (ty, apex) in [(43, "test"), (28, "child.test")] {
        let (resolver, history) = setup(move |_, q, ty| denial(q, ty, 0, &name(apex)), 1);
        for _ in 0..2 {
            assert_eq!(
                resolver.resolve(&name("child.test"), ty).unwrap().status,
                Status::NoData
            );
        }
        assert_eq!(history.lock().unwrap().len(), 1);
    }
}

#[test]
fn upstream_timeout_at_total_deadline_suppresses_immediate_requery() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Silent(Arc<AtomicUsize>);
    impl Exchange for Silent {
        fn exchange(
            &self,
            attempt: &mut lemma::transport::Attempt<'_>,
        ) -> Result<Vec<u8>, lemma::transport::ExchangeError> {
            let deadline = attempt.end();
            attempt
                .issue(lemma::transport::Protocol::Udp)?
                .send(|_, _, _, _, _| {
                    self.0.fetch_add(1, Ordering::Relaxed);
                    std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                    Err(io::ErrorKind::TimedOut.into())
                })
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let resolver = Resolver::new(
        Config {
            roots: vec![ROOT.into()],
            timeout: Duration::from_millis(50),
            ..Config::default()
        },
        Silent(calls.clone()),
    );
    for host in ["www.example", "WWW.example"] {
        assert_eq!(
            resolver.resolve(&name(host), 1).unwrap_err(),
            ResolveError::Timeout
        );
    }
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        resolver.resolve(&name("www.example"), 28).unwrap_err(),
        ResolveError::Timeout
    );
    assert_eq!(calls.load(Ordering::Relaxed), 2);
}

#[test]
fn work_is_shared_across_alias_and_parent_resumption() {
    // Enter, select, enter child, select, resume parent.
    for (work, expected_sends) in [(0, 0), (1, 0), (2, 1), (3, 1), (4, 2), (5, 2)] {
        let history = Arc::new(Mutex::new(Vec::new()));
        let transport = Network {
            history: history.clone(),
            respond: |_: IpAddr, q: &Name, ty: u16| {
                let target = name("target.example");
                if q == &target {
                    address(q, &CHILD)
                } else {
                    reply(
                        q,
                        ty,
                        true,
                        0,
                        &[rr(q, Rdata::Cname((&target).into()))],
                        &[],
                        &[],
                    )
                }
            },
        };
        let resolver = Resolver::new(
            Config {
                roots: vec![ROOT.into()],
                max_work: work,
                ..Config::default()
            },
            transport,
        );
        let answer = resolver.resolve(&name("alias.example"), 1);
        if work == 5 {
            assert_eq!(answer.unwrap().canonical_name, name("target.example"))
        } else {
            assert!(matches!(answer, Err(ResolveError::Budget)))
        }
        assert_eq!(history.lock().unwrap().len(), expected_sends);
    }
}

#[test]
fn local_attempt_expiry_cannot_mark_a_zone_unavailable() {
    use lemma::transport::{Attempt, Denied, ExchangeError, Protocol};
    struct Expired;
    impl Exchange for Expired {
        fn exchange(&self, attempt: &mut Attempt<'_>) -> Result<Vec<u8>, ExchangeError> {
            if attempt.server().ip() != IpAddr::from(ROOT) {
                // Expiry before issuing a permit gives no evidence about the server.
                return Err(Denied::Timeout.into());
            }
            attempt
                .issue(Protocol::Udp)?
                .send(|_, q, ty, _, _| Ok(referral(q, ty, "example", "ns.example", &CHILD)))
        }
    }
    let resolver = Resolver::new(
        Config {
            roots: vec![ROOT.into()],
            allow_private: true,
            ..Config::default()
        },
        Expired,
    );
    for host in ["one.example", "two.example"] {
        assert_eq!(
            resolver.resolve(&name(host), 1).unwrap_err(),
            ResolveError::Timeout
        );
    }
}

#[test]
fn address_resumption_uses_the_original_work_balance() {
    // Enter, root, parent, suspend for NS, enter NS, root, resume, child.
    for units in [7, 8] {
        let history = Arc::new(Mutex::new(Vec::new()));
        let transport = Network {
            history: history.clone(),
            respond: |server: IpAddr, q: &Name, ty: u16| {
                if *q == name("ns.other") {
                    address(q, &CHILD)
                } else if server == IpAddr::from(ROOT) {
                    referral(q, ty, "example", "ns.example", &PARENT)
                } else if server == IpAddr::from(PARENT) {
                    referral(q, ty, "sub.example", "ns.other", &OTHER)
                } else {
                    assert_eq!(server, IpAddr::from(CHILD));
                    address(q, &OTHER)
                }
            },
        };
        let resolver = Resolver::new(
            Config {
                roots: vec![ROOT.into()],
                max_work: units,
                allow_private: true,
                ..Config::default()
            },
            transport,
        );
        let result = resolver.resolve(&name("host.sub.example"), 1);
        if units == 7 {
            assert_eq!(result.unwrap_err(), ResolveError::Budget);
        } else {
            assert_eq!(result.unwrap().status, Status::Positive);
        }
        assert_eq!(history.lock().unwrap().len(), usize::from(units - 4));
    }
}

#[test]
fn first_attempt_backoff() {
    struct Silent(Arc<Mutex<Vec<Instant>>>);
    impl Exchange for Silent {
        fn exchange(
            &self,
            attempt: &mut lemma::transport::Attempt<'_>,
        ) -> Result<Vec<u8>, lemma::transport::ExchangeError> {
            let deadline = attempt.end();
            attempt
                .issue(lemma::transport::Protocol::Udp)?
                .send(|_, _, _, _, _| {
                    self.0.lock().unwrap().push(deadline);
                    Err(io::ErrorKind::TimedOut.into())
                })
        }
    }
    for (roots, budget, cap, expected) in [
        (vec![ROOT, OTHER], 2, 900, vec![300, 900]),
        (vec![ROOT, ROOT], 2, 900, vec![900]),
        (vec![ROOT], 2, 900, vec![900]),
        (vec![ROOT, OTHER], 1, 900, vec![900]),
        (vec![ROOT, OTHER], 2, 120, vec![120, 120]),
    ] {
        let deadlines = Arc::new(Mutex::new(Vec::new()));
        let config = Config {
            roots: roots.into_iter().map(IpAddr::from).collect(),
            max_queries: budget,
            attempt_timeout: Duration::from_millis(cap),
            ..Config::default()
        };
        let resolver = Resolver::new(config, Silent(deadlines.clone()));
        let start = Instant::now();
        assert!(resolver
            .resolve(&Name::from_ascii("example.org").unwrap(), 1)
            .is_err());
        let end = Instant::now();
        let observed = deadlines.lock().unwrap();
        assert_eq!(observed.len(), expected.len());
        for (&deadline, ms) in observed.iter().zip(expected) {
            let window = Duration::from_millis(ms);
            assert!((start + window..=end + window).contains(&deadline));
        }
    }
}
