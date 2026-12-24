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
