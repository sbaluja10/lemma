//! Deterministic DNS hierarchies. No public network dependency.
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
type History = Arc<Mutex<Vec<(IpAddr, Name, u16)>>>;
struct Network<F> {
    history: History,
    respond: F,
}
impl<F: Fn(IpAddr, &Name, u16) -> Vec<u8> + Sync + Send> Exchange for Network<F> {
    fn exchange(
        &self,
        server: SocketAddr,
        name: &Name,
        ty: u16,
        _: Instant,
    ) -> io::Result<Vec<u8>> {
        self.history
            .lock()
            .unwrap()
            .push((server.ip(), name.clone(), ty));
        Ok((self.respond)(server.ip(), name, ty))
    }
}
fn setup<F: Fn(IpAddr, &Name, u16) -> Vec<u8> + Sync + Send>(
    respond: F,
    budget: u16,
) -> (Resolver<Network<F>>, History) {
    let history = History::default();
    let transport = Network {
        history: history.clone(),
        respond,
    };
    let config = Config {
        roots: vec![ROOT.into()],
        allow_private: true,
        max_exchanges: budget,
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
