use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream, ToSocketAddrs, UdpSocket},
    process::Command,
    thread,
    time::{Duration, Instant},
};

const WAIT: Duration = Duration::from_millis(300);
const TCP: &str = "10.0.0.1:8000";
const UDP: &str = "10.0.0.1:8001";

fn serve() {
    let echo = UdpSocket::bind(UDP).unwrap();
    let dns = UdpSocket::bind("10.0.0.1:53").unwrap();
    let listener = TcpListener::bind(TCP).unwrap();
    thread::spawn(move || loop {
        let mut buf = [0; 64];
        let (_, peer) = echo.recv_from(&mut buf).unwrap();
        echo.send_to(peer.to_string().as_bytes(), peer).unwrap();
    });
    // Only the two fixed musl questions for lab.test. No general DNS parser.
    thread::spawn(move || loop {
        let mut buf = [0; 512];
        let (n, peer) = dns.recv_from(&mut buf).unwrap();
        if n != 26 || &buf[2..22] != b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03lab\x04test\x00"
        {
            continue;
        }
        let mut answer = buf[..n].to_vec();
        answer[2..4].copy_from_slice(&[0x81, 0x80]);
        match &buf[22..26] {
            [0, 1, 0, 1] => {
                answer[7] = 1;
                answer.extend_from_slice(
                    b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x00\x00\x04\x0a\x00\x00\x01",
                );
            }
            [0, 28, 0, 1] => (),
            _ => continue,
        }
        dns.send_to(&answer, peer).unwrap();
    });
    for stream in listener.incoming() {
        stream.unwrap().write_all(b"K").unwrap();
    }
}

fn command(line: &str) {
    let mut words = line.split_whitespace();
    assert!(
        Command::new(words.next().unwrap())
            .args(words)
            .status()
            .unwrap()
            .success(),
        "{line}"
    );
}

fn tcp() -> io::Result<String> {
    let mut s = TcpStream::connect_timeout(&TCP.parse().unwrap(), WAIT)?;
    s.set_read_timeout(Some(WAIT))?;
    let mut b = [0];
    s.read_exact(&mut b)?;
    assert_eq!(b, *b"K");
    Ok("connected".into())
}

fn dns() -> io::Result<String> {
    let addr = ("lab.test.", 8000).to_socket_addrs()?.next().unwrap();
    assert_eq!(addr.to_string(), TCP);
    Ok(addr.to_string())
}

fn socket() -> UdpSocket {
    // Do not accidentally reuse a prior conntrack tuple.
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(21000);
    let s = UdpSocket::bind(("10.0.0.2", NEXT.fetch_add(1, Ordering::Relaxed))).unwrap();
    s.connect(UDP).unwrap();
    s.set_read_timeout(Some(WAIT)).unwrap();
    s
}

fn echo(s: &UdpSocket) -> io::Result<String> {
    s.send(b"probe")?;
    let mut buf = [0; 64];
    let n = s.recv(&mut buf)?;
    Ok(String::from_utf8(buf[..n].to_vec()).unwrap())
}

fn udp() -> io::Result<String> {
    let s = socket();
    let peer = echo(&s)?;
    assert_eq!(s.local_addr()?.to_string(), peer);
    Ok(peer)
}

fn check(label: &str, phase: &str, probe: fn() -> io::Result<String>) {
    let start = Instant::now();
    let result = probe();
    println!(
        "OBS {label} {phase} {} {result:?}",
        start.elapsed().as_micros()
    );
    if phase != "fault" {
        result.unwrap();
        return;
    }
    let e = result.unwrap_err();
    match label {
        "snat" => assert_eq!(e.raw_os_error(), Some(1)),
        "ports" => assert_eq!(e.kind(), io::ErrorKind::AddrNotAvailable),
        "dns" => assert!(start.elapsed() >= WAIT),
        _ => assert!(matches!(
            e.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        )),
    }
}

fn trial() {
    assert!(std::fs::read_to_string("/proc/cmdline")
        .unwrap()
        .split_whitespace()
        .any(|s| s == "lemma_fault_lab=1"));
    // Wait for the peer listener before starting measured observations.
    let boot = Instant::now();
    while tcp().is_err() {
        assert!(
            boot.elapsed() < Duration::from_secs(5),
            "peer did not start"
        );
        thread::sleep(Duration::from_millis(50));
    }
    check("dns", "before", dns);
    command("iptables -A OUTPUT -p udp --dport 53 -j DROP");
    check("dns", "fault", dns);
    tcp().unwrap();
    command("iptables -D OUTPUT -p udp --dport 53 -j DROP");
    check("dns", "after", dns);

    check("ports", "before", tcp);
    let range = "/proc/sys/net/ipv4/ip_local_port_range";
    let old = std::fs::read_to_string(range).unwrap();
    std::fs::write(range, "22000 22007").unwrap();
    let held: Vec<_> = (0..8)
        .map(|i| TcpListener::bind(("0.0.0.0", 22000 + i)).unwrap())
        .collect();
    check("ports", "fault", tcp);
    drop(held);
    std::fs::write(range, old).unwrap();
    check("ports", "after", tcp);

    check("snat", "before", udp);
    let rule = "POSTROUTING -p udp --dport 8001 -j SNAT --to-source 10.0.0.3:42000-42003";
    command(&format!("iptables -t nat -A {rule}"));
    let mut held = Vec::new();
    let mut mappings = std::collections::HashSet::new();
    for _ in 0..4 {
        let s = socket();
        let peer = echo(&s).unwrap();
        println!("MAPPING {peer}");
        let a: std::net::SocketAddr = peer.parse().unwrap();
        assert_eq!(a.ip().to_string(), "10.0.0.3");
        assert!((42000..=42003).contains(&a.port()) && mappings.insert(peer));
        held.push(s);
    }
    check("snat", "fault", udp);
    echo(&held[0]).unwrap();
    command(&format!("iptables -t nat -D {rule}"));
    check("snat", "after", udp);

    check("loss", "before", udp);
    command("/sbin/tc qdisc add dev eth0 root netem loss 100%");
    check("loss", "fault", udp);
    command("/sbin/tc -s qdisc show dev eth0");
    command("/sbin/tc qdisc del dev eth0 root");
    check("loss", "after", udp);

    let rule = "OUTPUT -p tcp --dport 8000";
    command(&format!("iptables -A {rule} -j ACCEPT"));
    check("policy", "before", tcp);
    command(&format!("iptables -I {rule} -j DROP"));
    check("policy", "fault", tcp);
    udp().unwrap();
    command("iptables -nvL OUTPUT");
    command(&format!("iptables -D {rule} -j DROP"));
    check("policy", "after", tcp);
    println!("LAB_COMPLETE");
    loop {
        thread::park()
    }
}

fn main() {
    assert_eq!(
        std::process::id(),
        1,
        "only run as the disposable guest init"
    );
    match std::env::args().nth(1).as_deref() {
        Some("serve") => serve(),
        Some("test") => trial(),
        _ => panic!("expected serve or test"),
    }
}
