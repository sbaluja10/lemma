//! Compile the production limits in isolation. Read only inputs, never expectations.
#![allow(dead_code, unused_imports)]
#[path = "../../src/name.rs"]
mod name;
use name::Name;
const HEADER_LEN: usize = 12;
mod candidate {
    include!("../../src/limits/mod.rs");
    use self::time::TestClock;
    use std::io::BufRead;

    fn outcome(result: Result<(), Denied>) -> &'static str {
        match result {
            Ok(()) => "ok",
            Err(Denied::Queries) => "queries",
            Err(Denied::Work) => "work",
            Err(Denied::Timeout) => "timeout",
            Err(Denied::Invalid) => "invalid",
            Err(Denied::Retries) => "retries",
        }
    }
    pub fn run() -> Result<(), Denied> {
        let mut lines = io::stdin().lock().lines().map(Result::unwrap).peekable();
        let config = lines.next().unwrap();
        let mut values = config.split_whitespace();
        macro_rules! number {
            () => {
                values
                    .next()
                    .unwrap()
                    .parse()
                    .map_err(|_| Denied::Invalid)?
            };
        }
        let work = number!();
        let queries = number!();
        let retries = number!();
        let clock = TestClock::new(number!());
        let deadline = Deadline::new(
            &clock,
            Duration::from_millis(number!()),
            Duration::from_millis(number!()),
        )?;
        assert!(values.next().is_none());
        let mut limits = ResolutionLimits::new(work, queries, retries, deadline)?;
        let mut end = None;
        let mut depth = 0usize;
        let server = "192.0.2.1:53".parse().unwrap();
        while let Some(event) = lines.next() {
            let words: Vec<_> = event.split_whitespace().collect();
            let result = match words.as_slice() {
                ["step"] => limits
                    .network
                    .deadline
                    .check(clock.now())
                    .and_then(|_| limits.work.step().map(|_| ())),
                ["time", t] => {
                    clock.set(t.parse().unwrap());
                    Ok(())
                }
                ["child"] => {
                    depth += 1;
                    Ok(())
                }
                ["resume"] => {
                    depth = depth.checked_sub(1).unwrap();
                    Ok(())
                }
                ["begin"] => match limits.network.begin(&clock, server, &Name::ROOT, 1) {
                    Ok(a) => {
                        end = Some(a.end());
                        println!("until {}", a.end());
                        continue;
                    }
                    Err(e) => Err(e),
                },
                ["wait"] => Attempt {
                    responded: false,
                    server,
                    name: &Name::ROOT,
                    qtype: 1,
                    clock: &clock,
                    end: end.unwrap(),
                    ledger: &mut limits.network.ledger,
                }
                .remaining()
                .map(|_| ()),
                ["send"] => {
                    println!("spent");
                    continue;
                }
                ["issue", protocol, owner, ty, ip] => {
                    let protocol = match *protocol {
                        "UDP" => Protocol::Udp,
                        "TCP" => Protocol::Tcp,
                        _ => panic!(),
                    };
                    let name = Name::from_ascii(owner).unwrap();
                    let qtype = ty.parse().unwrap();
                    let addr = SocketAddr::new(ip.parse().unwrap(), 53);
                    // Component traces can vary the key within a fixed window.
                    let mut a = Attempt {
                        responded: false,
                        server: addr,
                        name: &name,
                        qtype,
                        clock: &clock,
                        end: end.unwrap(),
                        ledger: &mut limits.network.ledger,
                    };
                    let permit = match a.issue(protocol) {
                        Ok(p) => p,
                        Err(e) => {
                            println!("{}", outcome(Err(e)));
                            continue;
                        }
                    };
                    println!("ok");
                    while let Some(t) = lines.peek().and_then(|s| s.strip_prefix("time ")) {
                        clock.set(t.parse().unwrap());
                        lines.next();
                        println!("ok");
                    }
                    match lines.peek().map(String::as_str) {
                        Some("send") => {
                            lines.next();
                            permit
                                .send(|s, n, q, p, left| {
                                    assert_eq!((s, n, q, p), (addr, &name, qtype, protocol));
                                    assert!(!left.is_zero());
                                    Ok(())
                                })
                                .map_err(|e| match e {
                                    ExchangeError::Denied(d) => d,
                                    _ => panic!(),
                                })
                        }
                        Some("drop") => {
                            lines.next();
                            Ok(())
                        }
                        _ => continue,
                    }
                }
                _ => panic!("bad event {event}"),
            };
            println!("{}", outcome(result));
        }
        assert_eq!(depth, 0);
        Ok(())
    }
}
fn main() {
    if let Err(reason) = candidate::run() {
        assert_eq!(reason, candidate::Denied::Invalid);
        println!("invalid");
    }
}
