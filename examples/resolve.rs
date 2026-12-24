//! cargo run --release --example resolve -- example.org A
use lemma::{
    transport::{DnsTransport, EdnsTransport},
    Config, Name, Resolver, Value,
};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let mut config = Config::default();
    let mut edns = false;
    let host = loop {
        let arg = args.next().ok_or("usage: resolve [--edns] [--minimise] NAME [A|AAAA|NS|CNAME|DNAME|PTR|MX|SRV|SOA|TXT|DS|TYPE_NUMBER]")?;
        match arg.as_str() {
            "--edns" => edns = true,
            "--minimise" => config.minimise_qname = true,
            option if option.starts_with("--") => return Err("unknown resolve option".into()),
            _ => break arg,
        }
    };
    let name = Name::from_ascii(&host)?;
    let qtype = match args
        .next()
        .unwrap_or_else(|| "A".into())
        .to_ascii_uppercase()
        .as_str()
    {
        "A" => 1,
        "AAAA" => 28,
        "NS" => 2,
        "CNAME" => 5,
        "DNAME" => 39,
        "PTR" => 12,
        "MX" => 15,
        "SRV" => 33,
        "SOA" => 6,
        "TXT" => 16,
        "DS" => 43,
        n => n.parse()?,
    };
    if args.next().is_some() {
        return Err("unexpected argument".into());
    }
    let result = if edns {
        Resolver::new(config, EdnsTransport).resolve(&name, qtype)?
    } else {
        Resolver::new(config, DnsTransport).resolve(&name, qtype)?
    };
    println!(
        "{} {:?} ({}s remaining)",
        absolute(&result.canonical_name),
        result.status,
        result.remaining().as_secs()
    );
    for rr in &result.records {
        match rr {
            Value::A(ip) => println!("{ip}"),
            Value::Aaaa(ip) => println!("{ip}"),
            Value::Ns(n) | Value::Cname(n) | Value::Dname(n) | Value::Ptr(n) => {
                println!("{}", absolute(n))
            }
            Value::Mx {
                preference,
                exchange,
            } => println!("{preference} {}", absolute(exchange)),
            Value::Srv {
                priority,
                weight,
                port,
                target,
            } => println!("{priority} {weight} {port} {}", absolute(target)),
            Value::Soa(s) => println!(
                "{} {} {} {} {} {} {}",
                absolute(&s.mname),
                absolute(&s.rname),
                s.serial,
                s.refresh,
                s.retry,
                s.expire,
                s.minimum
            ),
            Value::Txt(bytes) => {
                let mut rest = bytes.as_ref();
                while let Some((&n, tail)) = rest.split_first() {
                    let (text, next) = tail.split_at(usize::from(n));
                    print!("{:?} ", String::from_utf8_lossy(text));
                    rest = next;
                }
                println!();
            }
            Value::Unknown { kind, bytes } => println!("TYPE{kind} {bytes:02x?}"),
        }
    }
    Ok(())
}

// Escape binary octets and embedded dots before writing to the terminal.
fn absolute(name: &Name) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for label in name.labels() {
        for &byte in label {
            match byte {
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' => out.push(char::from(byte)),
                _ => write!(out, "\\{byte:03}").unwrap(),
            }
        }
        out.push('.');
    }
    if out.is_empty() {
        out.push('.')
    }
    out
}
