//! Fresh HTTP connections against a controlled origin. No external services.
use lemma::egress::{Egress, Policy};
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::Arc,
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(3);
const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: api.example.test\r\nConnection: close\r\n\r\n";
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

fn serve(listener: TcpListener) -> io::Result<()> {
    for stream in listener.incoming() {
        let mut stream = stream?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        let mut buf = [0; REQUEST.len()];
        if stream.read_exact(&mut buf).is_err() {
            continue;
        }
        if buf != REQUEST {
            continue;
        }
        stream.write_all(RESPONSE)?;
    }
    Ok(())
}

fn request(addr: SocketAddr, id: u64, policy: Option<&Egress>) -> io::Result<u128> {
    let start = Instant::now();
    let mut stream = match policy {
        Some(table) => table.connect_tcp(id, "api.example.test", addr, TIMEOUT)?,
        None => TcpStream::connect_timeout(&addr, TIMEOUT)?,
    };
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    stream.write_all(REQUEST)?;
    let mut response = [0; RESPONSE.len()];
    stream.read_exact(&mut response)?;
    let elapsed = start.elapsed().as_nanos();
    assert_eq!(response, RESPONSE);
    Ok(elapsed)
}

fn main() -> io::Result<()> {
    let addr = match std::env::args().nth(1).as_deref() {
        Some("--serve") => return serve(TcpListener::bind("0.0.0.0:18080")?),
        Some(s) => s.parse::<SocketAddr>().expect("controlled origin IP:port"),
        None => {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let addr = listener.local_addr()?;
            std::thread::spawn(move || serve(listener).unwrap());
            addr
        }
    };
    let table = Egress::default();
    let ip = addr.ip().to_string();
    for id in 0..100_000 {
        let p = Policy::compile(&["*.example.test", &ip, &format!("s{id}.test")]).unwrap();
        table.set(id, Arc::new(p));
    }
    eprintln!("origin {addr}, 100000 policies, 100 warmup pairs");
    println!("pair,direct_ns,checked_ns");
    for i in 0..2100 {
        std::thread::sleep(Duration::from_millis(2));
        let id = i * 7919 % 100_000;
        let direct = || request(addr, id, None).inspect_err(|e| eprintln!("direct pair {i}: {e}"));
        let checked =
            || request(addr, id, Some(&table)).inspect_err(|e| eprintln!("checked pair {i}: {e}"));
        let (a, b) = if i % 2 == 0 {
            (direct()?, checked()?)
        } else {
            let b = checked()?;
            (direct()?, b)
        };
        if i >= 100 {
            println!("{},{a},{b}", i - 100);
        }
    }
    Ok(())
}
