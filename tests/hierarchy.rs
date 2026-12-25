//! An independent wire fixture spanning a root, parent and two child zones.
mod support;
use lemma::{
    transport::{EdnsTransport, Exchange},
    Config, Name, Resolver, Status,
};
use std::{
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr, UdpSocket},
    sync::{Arc, Barrier},
    thread,
    time::{Duration, Instant},
};

const LIMIT: Duration = Duration::from_secs(3);
const OPT: &[u8] = &[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0];

struct Local([SocketAddr; 4]);

impl Exchange for Local {
    fn endpoint(&self, server: SocketAddr) -> SocketAddr {
        let IpAddr::V4(ip) = server.ip() else {
            panic!("unexpected address")
        };
        let [192, 0, 2, i @ 1..=4] = ip.octets() else {
            panic!("unexpected server")
        };
        self.0[usize::from(i - 1)]
    }
    fn exchange(
        &self,
        attempt: &mut lemma::transport::Attempt<'_>,
    ) -> Result<Vec<u8>, lemma::transport::ExchangeError> {
        EdnsTransport.exchange(attempt)
    }
}

fn name(s: &str) -> Name {
    Name::from_ascii(s).unwrap()
}

fn record(packet: &mut Vec<u8>, owner: &[u8], ty: u8, data: &[u8]) {
    packet.extend_from_slice(owner);
    packet.extend_from_slice(&[0, ty, 0, 1, 0, 0, 0, 60]);
    packet.extend_from_slice(&(data.len() as u16).to_be_bytes());
    packet.extend_from_slice(data);
}

fn respond(
    socket: &UdpSocket,
    host: &str,
    ty: u8,
    edns: bool,
    build: impl FnOnce(&mut Vec<u8>),
) -> Vec<u8> {
    let mut buf = [0; 512];
    let (n, peer) = socket.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[2..12], &[0, 0, 0, 1, 0, 0, 0, 0, 0, u8::from(edns)]);
    let end = 12 + name(host).as_wire().len();
    assert_eq!(&buf[12..end], name(host).as_wire());
    assert_eq!(&buf[end..end + 4], &[0, ty, 0, 1]);
    assert_eq!(&buf[end + 4..n], if edns { OPT } else { &[] });
    let mut packet = buf[..end + 4].to_vec();
    packet[2] = 0x80;
    build(&mut packet);
    if edns && packet[3] != 1 {
        packet.extend_from_slice(OPT);
    }
    socket.send_to(&packet, peer).unwrap();
    buf[..n].to_vec()
}

fn delegate(socket: &UdpSocket, zone: &str, id: u8) {
    respond(socket, zone, 1, true, |packet| {
        packet[9] = 1;
        packet[11] = 2;
        let ns = name(&format!("ns.{zone}"));
        record(packet, &[192, 12], 2, ns.as_wire());
        record(packet, ns.as_wire(), 1, &[192, 0, 2, id]);
    });
}

fn deny(socket: &UdpSocket, host: &str, ty: u8, zone: &str, code: u8) {
    respond(socket, host, ty, true, |packet| {
        packet[2] = 0x84;
        packet[3] = code;
        packet[9] = 1;
        let mut soa = name(&format!("ns.{zone}")).as_wire().to_vec();
        soa.extend_from_slice(name(&format!("hostmaster.{zone}")).as_wire());
        for value in [1u32, 3600, 600, 86400, 30] {
            soa.extend_from_slice(&value.to_be_bytes());
        }
        record(packet, name(zone).as_wire(), 6, &soa);
    });
}

#[test]
fn concurrent_minimised_alias_across_zones_with_edns_and_tcp_fallback() {
    let (listener, right) = support::loopback_pair();
    let [root, parent, left] = [(); 3].map(|_| UdpSocket::bind("127.0.0.1:0").unwrap());
    let local = Local([&root, &parent, &left, &right].map(|socket| {
        socket.set_read_timeout(Some(LIMIT)).unwrap();
        socket.local_addr().unwrap()
    }));
    let resolver = Resolver::new(
        Config {
            roots: vec![[192, 0, 2, 1].into()],
            timeout: LIMIT,
            attempt_timeout: LIMIT,
            minimise_qname: true,
            allow_private: true,
            forward_private_zones: true,
            ..Config::default()
        },
        local,
    );

    let client = thread::spawn(move || {
        let start = Barrier::new(16);
        thread::scope(|scope| {
            let handles: Vec<_> = (0..16)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        resolver.resolve(&name("www.left.test"), 28).unwrap()
                    })
                })
                .collect();
            let answers: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            assert!(answers.iter().all(|a| Arc::ptr_eq(a, &answers[0])));
            assert_eq!(answers[0].canonical_name, name("edge.right.test"));
            assert_eq!(
                answers[0].addresses().next(),
                Some("2001:db8::7".parse().unwrap())
            );
        });
        assert_eq!(
            resolver
                .resolve(&name("EDGE.right.test"), 28)
                .unwrap()
                .status,
            Status::Positive
        );
        assert_eq!(
            resolver.resolve(&name("left.test"), 43).unwrap().status,
            Status::NoData
        );
        for ty in [1, 28, 15] {
            assert_eq!(
                resolver
                    .resolve(&name("missing.right.test"), ty)
                    .unwrap()
                    .status,
                Status::NxDomain
            );
        }
    });

    delegate(&root, "test", 2);
    delegate(&parent, "left.test", 3);
    // Legacy FORMERR with no OPT. The retry must omit EDNS.
    respond(&left, "www.left.test", 28, true, |p| {
        p[3] = 1;
        p[11] = 0;
    });
    respond(&left, "www.left.test", 28, false, |p| {
        p[2] = 0x84;
        p[7] = 1;
        record(p, &[192, 12], 5, name("edge.right.test").as_wire());
    });
    delegate(&parent, "right.test", 4);
    let query = respond(&right, "edge.right.test", 28, true, |p| p[2] = 0x82);

    listener.set_nonblocking(true).unwrap();
    let stop = Instant::now() + LIMIT;
    let (mut stream, _) = loop {
        match listener.accept() {
            Ok(pair) => break pair,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < stop => {
                thread::sleep(Duration::from_millis(1))
            }
            Err(e) => panic!("missing TCP retry: {e}"),
        }
    };
    stream.set_read_timeout(Some(LIMIT)).unwrap();
    stream.set_write_timeout(Some(LIMIT)).unwrap();
    let mut frame = vec![0; query.len() + 2];
    stream.read_exact(&mut frame).unwrap();
    assert_eq!(&frame[..2], (query.len() as u16).to_be_bytes());
    assert_eq!(&frame[2..], query);
    let mut packet = query[..query.len() - OPT.len()].to_vec();
    packet[2] = 0x84;
    packet[7] = 1;
    record(
        &mut packet,
        &[192, 12],
        28,
        &"2001:db8::7"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    packet.extend_from_slice(OPT);
    stream
        .write_all(&(packet.len() as u16).to_be_bytes())
        .unwrap();
    stream.write_all(&packet).unwrap();

    deny(&parent, "left.test", 43, "test", 0);
    deny(&right, "missing.right.test", 1, "right.test", 3);
    client.join().unwrap();
    for socket in [root, parent, left, right] {
        socket.set_nonblocking(true).unwrap();
        assert_eq!(
            socket.recv_from(&mut [0; 512]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn edns_downgrade_and_tcp_each_require_another_permit() {
    for (queries, retries, error) in [
        (1, 2, lemma::ResolveError::Budget),
        (2, 2, lemma::ResolveError::Budget),
        (3, 0, lemma::ResolveError::NoNameserver),
    ] {
        let (listener, socket) = support::loopback_pair();
        let addr = socket.local_addr().unwrap();
        socket.set_read_timeout(Some(LIMIT)).unwrap();
        let resolver = Resolver::new(
            Config {
                roots: vec![addr.ip()],
                port: addr.port(),
                max_queries: queries,
                max_retries: retries,
                attempt_timeout: LIMIT,
                timeout: LIMIT,
                ..Config::default()
            },
            EdnsTransport,
        );
        let client = thread::spawn(move || resolver.resolve(&name("www.example"), 1));
        respond(&socket, "www.example", 1, true, |p| {
            p[3] = 1;
            p[11] = 0;
        });
        if queries == 2 {
            respond(&socket, "www.example", 1, false, |p| p[2] = 0x82);
        }
        assert_eq!(client.join().unwrap().unwrap_err(), error);
        listener.set_nonblocking(true).unwrap();
        socket.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            socket.recv_from(&mut [0; 512]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn reply_before_failed_fallback_keeps_the_zone_reachable() {
    for downgrade in [false, true] {
        let (listener, child) = support::loopback_pair();
        let root = UdpSocket::bind("127.0.0.1:0").unwrap();
        for socket in [&root, &child] {
            socket.set_read_timeout(Some(LIMIT)).unwrap();
        }
        let local = Local([
            root.local_addr().unwrap(),
            child.local_addr().unwrap(),
            child.local_addr().unwrap(),
            child.local_addr().unwrap(),
        ]);
        let resolver = Resolver::new(
            Config {
                roots: vec![[192, 0, 2, 1].into()],
                allow_private: true,
                attempt_timeout: Duration::from_millis(200),
                timeout: LIMIT,
                ..Default::default()
            },
            local,
        );
        let client = thread::spawn(move || {
            assert_eq!(
                resolver.resolve(&name("example"), 1).unwrap_err(),
                lemma::ResolveError::Timeout
            );
            resolver.resolve(&name("next.example"), 1).unwrap()
        });
        delegate(&root, "example", 2);
        respond(&child, "example", 1, true, |p| {
            if downgrade {
                p[3] = 1;
                p[11] = 0;
            } else {
                p[2] = 0x82;
            }
        });
        // Leave TCP connected without a reply, or consume the plain retry silently.
        if downgrade {
            let mut buf = [0; 512];
            let (n, _) = child.recv_from(&mut buf).unwrap();
            assert!(n >= 12);
            assert_eq!(buf[11], 0);
        }
        respond(&root, "next.example", 1, true, |p| {
            p[2] = 0x84;
            p[7] = 1;
            p[11] = 1;
            record(p, &[192, 12], 1, &[192, 0, 2, 42]);
        });
        assert_eq!(client.join().unwrap().status, Status::Positive);
        drop(listener);
    }
}
