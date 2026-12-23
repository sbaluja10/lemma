//! cargo run --release --example resolve -- example.org A
use lemma::{Name, Resolver, Value};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let host = args
        .next()
        .ok_or("usage: resolve NAME [A|AAAA|NS|CNAME|PTR|MX|SOA|TXT|TYPE_NUMBER]")?;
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
        "PTR" => 12,
        "MX" => 15,
        "SOA" => 6,
        "TXT" => 16,
        n => n.parse()?,
    };
    let resolver = Resolver::default();
    let result = resolver.resolve(&name, qtype)?;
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
            Value::Ns(n) | Value::Cname(n) | Value::Ptr(n) => println!("{}", absolute(n)),
            Value::Mx {
                preference,
                exchange,
            } => println!("{preference} {}", absolute(exchange)),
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
