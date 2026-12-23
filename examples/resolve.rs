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
        "{:?} ({}s remaining)",
        result.status,
        result.remaining().as_secs()
    );
    for rr in &result.records {
        match rr {
            Value::A(ip) => println!("{ip}"),
            Value::Aaaa(ip) => println!("{ip}"),
            data => println!("{data:?}"),
        }
    }
    Ok(())
}
