//! DNS message wire properties, independent of the encoder.
include!("../src/lib.rs");

#[kani::proof]
#[kani::unwind(2)]
fn address_answer() {
    let [a, b, c, d]: [u8; 4] = kani::any();
    let [t, u, v, w]: [u8; 4] = kani::any();
    let [hi, lo]: [u8; 2] = kani::any();
    let packet = [
        0, 0, 128, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 1, t, u, v, w, hi, lo, a, b, c, d,
    ];
    let result = parse_message(&packet);
    assert_eq!(result.is_ok(), hi == 0 && lo == 4);
    if let Ok(message) = result {
        let rr = message.answers().next().unwrap();
        assert_eq!(rr.ttl, u32::from_be_bytes([t, u, v, w]));
        let Rdata::A(ip) = rr.data else { panic!() };
        let i: usize = kani::any();
        kani::assume(i < 4);
        assert_eq!(ip[i], packet[23 + i]);
    }
}

// Enumerate the possible partitions of up to three wire bytes into TXT strings.
// A length byte of zero is itself a complete empty string.
#[kani::proof]
#[kani::unwind(4)]
fn txt_partitions() {
    let [a, b, c]: [u8; 3] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= 3);
    let valid = match n {
        0 => false,
        1 => a == 0,
        2 => a == 1 || (a == 0 && b == 0),
        _ => a == 2 || (a == 1 && c == 0) || (a == 0 && b == 1) || (a == 0 && b == 0 && c == 0),
    };
    assert_eq!(message::check_txt(&[a, b, c][..n]).is_ok(), valid);
}
