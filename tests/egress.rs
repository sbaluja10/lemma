use lemma::egress::{Egress, InvalidRule, Policy};
use std::sync::{Arc, Barrier};

#[test]
fn names() {
    let p = Policy::compile(&["Example.COM.", "*.GitHub.com"]).unwrap();
    for name in [
        "example.com",
        "EXAMPLE.COM.",
        "github.com",
        "a.b.GITHUB.com.",
    ] {
        assert!(p.allows_domain(name), "{name}");
    }
    for name in [
        "www.example.com",
        "evilgithub.com",
        "github.com.evil",
        "..github.com",
        "github.com..",
        "a@b.github.com",
        "github.com:443",
        "*.github.com",
        "-x.github.com",
        "ü.github.com",
        "a\0.github.com",
    ] {
        assert!(!p.allows_domain(name), "{name}");
    }
    let label = "a".repeat(63);
    let max = format!("{label}.{label}.{label}.{}", "b".repeat(61));
    assert!(Policy::compile(&[&max]).unwrap().allows_domain(&max));
    assert!(Policy::compile(&[&format!("{max}b")]).is_err());
}
#[test]
fn invalid_rules() {
    for entry in [
        "",
        "*",
        "*.",
        "*.*.example.org",
        "a..org",
        "1.2.3.4/33",
        "::/129",
        "::ffff:192.0.2.1/120",
        "1.2.3.4/+8",
        "1.2.3.4/",
        "*.127.0.0.1",
        "127.1",
        "0x7f000001",
        "https://a.org",
        "a.org/path",
        "foo.org\n",
        &"x".repeat(64),
    ] {
        assert_eq!(
            Policy::compile(&["ok.org", entry]).err(),
            Some(InvalidRule(1)),
            "{entry}"
        );
    }
}
#[test]
fn networks() {
    let p = Policy::compile(&[
        "192.0.2.77/24",
        "192.0.2.12/31",
        "192.0.2.1",
        "192.0.2.0/25",
        "2001:db8::1/127",
        "::ffff:198.51.100.8",
        "::1",
    ])
    .unwrap();
    for ip in [
        "192.0.2.0",
        "192.0.2.255",
        "::ffff:192.0.2.254",
        "198.51.100.8",
        "2001:db8::",
        "2001:db8::1",
        "::1",
    ] {
        assert!(p.allows_ip(ip.parse().unwrap()), "{ip}");
    }
    for ip in [
        "192.0.1.255",
        "192.0.3.0",
        "2001:db8::2",
        "198.51.100.7",
        "::",
    ] {
        assert!(!p.allows_ip(ip.parse().unwrap()), "{ip}");
    }
    let v6 = Policy::compile(&["::/0"]).unwrap();
    assert!(v6.allows_ip("ffff::".parse().unwrap()));
    assert!(!v6.allows_ip("::ffff:192.0.2.1".parse().unwrap()));
    let v4 = Policy::compile(&["0.0.0.0/0"]).unwrap();
    assert!(v4.allows_ip("255.255.255.255".parse().unwrap()));
    assert!(!v4.allows_domain("192.0.2.1"));
}
#[test]
fn live_updates() {
    let e = Egress::default();
    let ip = "192.0.2.1".parse().unwrap();
    assert!(!e.allows_ip(1, ip));
    assert!(!e.allows_domain(1, "a.org"));
    let first = Arc::new(Policy::compile(&["a.org", "192.0.2.1"]).unwrap());
    let next = Arc::new(Policy::compile(&["b.org"]).unwrap());
    e.set(1, first.clone());
    e.set(65, first.clone());
    let barrier = Barrier::new(5);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                assert!(e.allows_domain(1, "a.org"));
                barrier.wait();
                for _ in 0..1000 {
                    assert!(e.allows_ip(65, ip));
                    assert!(!e.allows_domain(65, "b.org"));
                }
                barrier.wait();
                assert!(!e.allows_ip(1, ip));
                assert!(e.allows_domain(1, "b.org"));
            });
        }
        barrier.wait();
        for _ in 0..500 {
            e.set(1, next.clone());
            e.set(1, first.clone());
        }
        e.set(1, next);
        barrier.wait();
    });
    e.remove(1);
    assert!(!e.allows_domain(1, "b.org"));
    e.set(1, Arc::new(Policy::default()));
    assert!(!e.allows_domain(1, "a.org"));
}

#[test]
fn tcp_requires_both_permissions_before_dial() {
    use std::{io::ErrorKind, net::TcpListener, time::Duration};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let table = Egress::default();
    let dial = || table.connect_tcp(7, "api.example.org", addr, Duration::from_secs(2));
    let denied = || assert_eq!(dial().unwrap_err().kind(), ErrorKind::PermissionDenied);
    let both = Arc::new(Policy::compile(&["*.example.org", "127.0.0.0/8"]).unwrap());
    table.set(8, both.clone());
    denied();
    let name = Arc::new(Policy::compile(&["*.example.org"]).unwrap());
    let ip = Arc::new(Policy::compile(&["127.0.0.1"]).unwrap());
    table.set(7, name.clone());
    denied();
    table.set(7, ip.clone());
    denied();
    table.set(7, both);
    let client = dial().unwrap();
    assert_eq!(client.peer_addr().unwrap(), addr);
    assert_eq!(listener.accept().unwrap().1, client.local_addr().unwrap());
    table.remove(7);
    denied();
    std::thread::scope(|s| {
        s.spawn(|| {
            for _ in 0..1000 {
                table.set(7, name.clone());
                table.set(7, ip.clone());
            }
        });
        for _ in 0..2000 {
            denied();
        }
    });
    listener.set_nonblocking(true).unwrap();
    assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
}

#[test]
fn attributed_policy_and_resolution() {
    use lemma::egress::{Denial, FailureKind::*};
    use std::{io::ErrorKind, time::Duration};
    let table = Egress::default();
    let attempt = table.attempt(12);
    let host = "api.example.org";
    let denied = || {
        attempt
            .resolve_and_connect(host, 80, Duration::from_secs(1), |_| {
                panic!("disclosed denied name")
            })
            .unwrap_err()
    };
    assert_eq!(denied().kind, Policy(Denial::MissingPolicy));
    table.set(12, Arc::default());
    assert_eq!(denied().kind, Policy(Denial::Name));
    let install = || {
        table.set(
            12,
            Arc::new(lemma::egress::Policy::compile(&[host]).unwrap()),
        )
    };
    install();
    let err = attempt
        .resolve_and_connect(host, 80, Duration::from_secs(1), |_| {
            Err(ErrorKind::TimedOut.into())
        })
        .unwrap_err();
    assert_eq!(err.kind, Resolution(ErrorKind::TimedOut));
    assert_eq!(err.sandbox, 12);
    assert!(!err.to_string().contains(host));
    let err = attempt
        .resolve_and_connect(host, 80, Duration::from_secs(1), |_| {
            Ok("127.0.0.1".parse().unwrap())
        })
        .unwrap_err();
    assert_eq!(err.kind, Policy(Denial::Address));
    let err = attempt
        .resolve_and_connect(host, 80, Duration::from_secs(1), |_| {
            table.set(
                12,
                Arc::new(lemma::egress::Policy::compile(&["127.0.0.1"]).unwrap()),
            );
            Ok("127.0.0.1".parse().unwrap())
        })
        .unwrap_err();
    assert_eq!(err.kind, Policy(Denial::Name));
}

#[test]
fn attributed_tcp_and_http() {
    use lemma::egress::{FailureKind, UpstreamStage};
    use std::{
        io::{ErrorKind, Read},
        net::TcpListener,
        time::Duration,
    };
    let table = Egress::default();
    let host = "api.example.org";
    table.set(9, Arc::new(Policy::compile(&[host, "127.0.0.1"]).unwrap()));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let a = table.attempt(9);
    let mut socket = a.connect(host, addr, Duration::from_secs(1)).unwrap();
    drop(listener.accept().unwrap());
    drop(listener);
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let err = a
        .upstream(UpstreamStage::Read, socket.read_exact(&mut [0]))
        .unwrap_err();
    assert_eq!(
        err.kind,
        FailureKind::Upstream(UpstreamStage::Read, ErrorKind::UnexpectedEof)
    );
    let err = table
        .attempt(9)
        .connect(host, addr, Duration::from_secs(1))
        .unwrap_err();
    assert_eq!(err.kind, FailureKind::Connect(ErrorKind::ConnectionRefused));
    assert!(err.os_code.is_some());
    for status in [200, 399] {
        a.http_status(status).unwrap();
    }
    for status in [400, 429, 503, 599] {
        assert_eq!(
            a.http_status(status).unwrap_err().kind,
            FailureKind::HttpStatus(status)
        );
    }
}
