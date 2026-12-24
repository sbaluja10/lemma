//! RFC 6891 §§6–7.
include!("../src/lib.rs");
#[allow(dead_code)]
#[path = "../src/edns.rs"]
mod edns;
use edns::{Metadata, Reply};

fn response_opt() -> Record<'static> {
    Record {
        owner: (&Name::ROOT).into(),
        class: 1232,
        ttl: 0,
        data: Rdata::Unknown {
            kind: 41,
            bytes: &[],
        },
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn extended_code_and_fallback() {
    let mut metadata = Metadata::default();
    let mut opt = response_opt();
    let low = kani::any::<u8>() & 15;
    let base = BaseRcode::new(low).unwrap();
    let requested: bool = kani::any();
    assert_eq!(metadata.code(base), u16::from(low));
    let legacy = metadata.reply(requested, base);
    assert_eq!(legacy == Reply::RetryPlain, requested && low == 1);
    assert_ne!(legacy, Reply::Reject);
    let ttl: u32 = kani::any();
    opt.ttl = ttl;
    let additional: bool = kani::any();
    assert_eq!(metadata.observe(additional, opt).is_ok(), additional);
    if additional {
        assert_eq!(
            metadata.code(base),
            ((ttl >> 24) as u16) * 16 + u16::from(low)
        );
        assert_eq!(
            metadata.reply(requested, base),
            if requested {
                Reply::Accept
            } else {
                Reply::Reject
            }
        );
        assert!(metadata.observe(true, opt).is_err());
    } else {
        assert!(!metadata.present());
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn reject_named_opt() {
    let label: [u8; 1] = kani::any();
    let name = Name::from_labels([&label[..]]).unwrap();
    let opt = Record {
        owner: (&name).into(),
        ..response_opt()
    };
    let mut m = Metadata::default();
    assert!(m.observe(true, opt).is_err());
    assert!(!m.present());
}

#[kani::proof]
#[kani::unwind(3)]
fn option_framing() {
    let bytes: [u8; 8] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= bytes.len());
    let first = usize::from(bytes[2]) * 256 + usize::from(bytes[3]);
    let one = n >= 4 && first + 4 == n;
    let two = n == 8 && first == 0 && bytes[6] == 0 && bytes[7] == 0;
    assert_eq!(edns::valid_options(&bytes[..n]), n == 0 || one || two);
}

// An OPT extended error must never be mistaken for a successful A answer,
// even when the base RCODE is zero and all other fields look correct.
#[kani::proof]
#[kani::unwind(2)]
fn wire_address_with_opt() {
    let flags: u16 = kani::any();
    let [hi, lo] = flags.to_be_bytes();
    let ttl: u32 = kani::any();
    let [t, u, v, w] = ttl.to_be_bytes();
    let [a, b, c, d]: [u8; 4] = kani::any();
    let extended: u8 = kani::any();
    let packet = [
        0, 1, hi, lo, 0, 1, 0, 1, 0, 0, 0, 1, // Header
        0, 0, 1, 0, 1, // Root IN A question
        0, 0, 1, 0, 1, t, u, v, w, 0, 4, a, b, c, d, // Root IN A answer
        0, 0, 41, 4, 208, extended, 0, 0, 0, 0, 0, // OPT
    ];
    let result = edns::parse_supported(&packet);
    assert_eq!(result.is_some(), extended == 0);
    if let Some(message) = result {
        assert_eq!(message.header().flags.to_bits(), flags);
        assert_eq!(message.as_wire().as_ptr(), packet.as_ptr());
        assert_eq!(message.as_wire().len(), packet.len());
    }
}
