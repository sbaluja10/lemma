//! Run with kani proofs/transport.rs.
include!("../src/lib.rs");

#[path = "../src/transport.rs"]
#[allow(dead_code, unused_imports)]
mod validation;

// Independently state the matching predicate in wire offsets for a root
// question. Vary all header and question bytes, including TC and the RCODE.
#[kani::proof]
#[kani::unwind(4)]
fn root_response_match() {
    let packet: [u8; 17] = kani::any();
    let id: u16 = kani::any();
    let qtype: u16 = kani::any();
    let length: usize = kani::any();
    kani::assume(length <= packet.len());
    let matched = validation::matches_question(&packet[..length], id, &Name::ROOT, qtype);
    let word = |i: usize| u16::from_be_bytes([packet[i], packet[i + 1]]);
    assert_eq!(
        matched.is_some(),
        length == 17
            && word(0) == id
            && word(2) & 0xf910 == 0x8000
            && word(4) == 1
            && packet[12] == 0
            && word(13) == qtype
            && word(15) == 1
    );
    if let Some(header) = matched {
        assert_eq!(header.flags.truncated, packet[2] & 2 != 0);
    }
}

// Every ID and dynamic port is reachable, with exactly four preimages.
#[kani::proof]
fn independent_id_and_port() {
    let draw: u32 = kani::any();
    let (id, port) = validation::id_and_port(draw);
    assert_eq!(id, draw as u16);
    assert!(port >= 49152);
    assert_eq!(u32::from(port - 49152), draw >> 18);
}

#[kani::proof]
#[kani::unwind(6)]
fn one_label_udp_action() {
    use validation::UdpAction;
    let label: [u8; 1] = kani::any();
    let name = Name::from_labels([&label[..]]).unwrap();
    let packet: [u8; 20] = kani::any();
    let length: usize = kani::any();
    kani::assume(length <= packet.len());
    let id: u16 = kani::any();
    let qtype: u16 = kani::any();
    let word = |i: usize| u16::from_be_bytes([packet[i], packet[i + 1]]);
    let fold = |b: u8| if b'A' <= b && b <= b'Z' { b + 32 } else { b };
    let matched = length >= 19
        && word(0) == id
        && word(2) & 0xf910 == 0x8000
        && word(4) == 1
        && packet[12] == 1
        && fold(packet[13]) == fold(label[0])
        && packet[14] == 0
        && word(15) == qtype
        && word(17) == 1;
    let action = validation::udp_action(&packet[..length], 512, id, &name, qtype);
    assert_eq!(matches!(action, UdpAction::Ignore), !matched);
    assert_eq!(
        matches!(action, UdpAction::RetryTcp),
        matched && packet[2] & 2 != 0
    );
}

// Model a short stream with arbitrary splits and a possible early EOF.
// The last byte lies outside even the longest declared frame.
#[kani::proof]
#[kani::unwind(6)]
fn one_tcp_frame() {
    let mut wire: [u8; 7] = kani::any();
    wire[0] = 0;
    kani::assume(wire[1] <= 4);
    let payload = usize::from(wire[1]);
    let available: usize = kani::any();
    kani::assume(available <= wire.len());
    let mut consumed = 0;
    let result = validation::read_frame(|dst| {
        let limit = dst.len().min(available - consumed);
        let n: usize = kani::any();
        kani::assume(n <= limit && (n != 0 || limit == 0));
        dst[..n].copy_from_slice(&wire[consumed..consumed + n]);
        consumed += n;
        Ok(n)
    });
    assert_eq!(consumed, available.min(payload + 2));
    match result {
        Ok(body) => {
            assert!(available >= payload + 2);
            assert_eq!(body.len(), payload);
            let i: usize = kani::any();
            if i < payload {
                assert_eq!(body[i], wire[i + 2]);
            }
        }
        Err(e) => {
            assert!(available < payload + 2);
            assert_eq!(e.kind(), std::io::ErrorKind::UnexpectedEof);
        }
    }
}

#[kani::proof]
#[kani::unwind(7)]
fn write_every_byte_once() {
    let frame: [u8; 6] = kani::any();
    let mut sent = 0;
    let result = validation::write_frame(&frame, |remaining| {
        assert_eq!(remaining.as_ptr(), frame[sent..].as_ptr());
        assert_eq!(remaining.len(), frame.len() - sent);
        let n: usize = kani::any();
        kani::assume(n <= remaining.len());
        sent += n;
        Ok(n)
    });
    assert_eq!(result.is_ok(), sent == frame.len());
    if let Err(e) = result {
        assert_eq!(e.kind(), std::io::ErrorKind::WriteZero);
    }
}

#[kani::proof]
#[kani::unwind(17)]
fn bounded_bind_retries() {
    use std::io::ErrorKind;
    let collisions: usize = kani::any();
    kani::assume(collisions <= 16);
    let denied: bool = kani::any();
    let failed_draw: bool = kani::any();
    let draws: [u32; 16] = kani::any();
    let mut requested = 0;
    let mut tried = 0;
    let result = validation::bind_with_retry(
        || {
            let index = requested;
            requested += 1;
            if failed_draw && index == collisions {
                return Err(ErrorKind::TimedOut.into());
            }
            Ok(draws[index])
        },
        |port| {
            let index = tried;
            tried += 1;
            assert_eq!(u32::from(port), 49152 + (draws[index] >> 18));
            if index < collisions {
                Err(ErrorKind::AddrInUse.into())
            } else if denied {
                Err(ErrorKind::PermissionDenied.into())
            } else {
                Ok(index)
            }
        },
    );
    assert_eq!(requested, (collisions + 1).min(16));
    assert_eq!(tried, if failed_draw { collisions } else { requested });
    let error = if collisions == 16 {
        Some(ErrorKind::AddrInUse)
    } else if failed_draw {
        Some(ErrorKind::TimedOut)
    } else if denied {
        Some(ErrorKind::PermissionDenied)
    } else {
        None
    };
    match result {
        Ok((socket, id)) => {
            assert!(error.is_none());
            assert_eq!(socket, collisions);
            assert_eq!(id, draws[collisions] as u16);
        }
        Err(e) => assert_eq!(Some(e.kind()), error),
    }
}

// Time readings count down to zero. A terminal operation must still
// finish before the deadline, even if it started with time remaining.
#[kani::proof]
#[kani::unwind(5)]
fn absolute_deadline() {
    use std::{io::ErrorKind, time::Duration};
    let budget: u8 = kani::any();
    kani::assume(budget <= 3);
    let start = budget;
    let mut ticks = budget;
    let mut attempts = 0;
    let retries: u8 = kani::any();
    let denied: bool = kani::any();
    let result = validation::timed_with(
        || {
            if ticks == 0 {
                Err(ErrorKind::TimedOut.into())
            } else {
                let left = Duration::from_secs(u64::from(ticks));
                ticks -= 1;
                Ok(left)
            }
        },
        |left| {
            assert_eq!(left.as_secs(), u64::from(start - attempts));
            attempts += 1;
            if attempts <= retries {
                let kind = match kani::any::<u8>() {
                    0 => ErrorKind::Interrupted,
                    1 => ErrorKind::WouldBlock,
                    _ => ErrorKind::TimedOut,
                };
                Err(kind.into())
            } else if denied {
                Err(ErrorKind::PermissionDenied.into())
            } else {
                Ok(42)
            }
        },
    );
    assert_eq!(attempts, budget.min(retries.saturating_add(1)));
    let late = u16::from(retries) + 1 >= u16::from(budget);
    match result {
        Ok(n) => assert!(!late && !denied && n == 42),
        Err(e) if late => assert_eq!(e.kind(), ErrorKind::TimedOut),
        Err(e) => assert!(denied && e.kind() == ErrorKind::PermissionDenied),
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn tcp_length_field() {
    use std::io::ErrorKind;
    let [hi, lo]: [u8; 2] = kani::any();
    let size = usize::from(hi) * 256 + usize::from(lo);
    let mut calls = 0;
    let result = validation::read_frame(|dst| {
        calls += 1;
        if calls == 1 {
            assert_eq!(dst.len(), 2);
            dst[0] = hi;
            dst[1] = lo;
            Ok(2)
        } else {
            assert_eq!(dst.len(), size);
            Ok(0)
        }
    });
    if size == 0 {
        assert_eq!(calls, 1);
        assert!(result.unwrap().is_empty());
    } else {
        assert_eq!(calls, 2);
        assert_eq!(result.unwrap_err().kind(), ErrorKind::UnexpectedEof);
    }
}

#[allow(dead_code)]
#[path = "../src/edns.rs"]
mod edns;

#[kani::proof]
#[kani::unwind(2)]
fn upstream_wire_query() {
    let wire: [u8; 255] = kani::any();
    let n: usize = kani::any();
    kani::assume(n > 0 && n <= 255);
    let id: u16 = kani::any();
    let ty: u16 = kani::any();
    let opt: bool = kani::any();
    let mut storage = [0xa5; validation::FRAME_LEN];
    let frame = validation::query_frame(&mut storage, id, &wire[..n], ty, opt);
    let size = 16 + n + if opt { 11 } else { 0 };
    assert_eq!(frame.len(), size + 2);
    assert_eq!(usize::from(frame[0]) * 256 + usize::from(frame[1]), size);
    let [a, b] = id.to_be_bytes();
    let [x, y] = ty.to_be_bytes();
    let i: usize = kani::any();
    kani::assume(i < size);
    let expected = if i < 12 {
        [a, b, 0, 0, 0, 1, 0, 0, 0, 0, 0, u8::from(opt)][i]
    } else if i < 12 + n {
        wire[i - 12]
    } else if i < 16 + n {
        [x, y, 0, 1][i - 12 - n]
    } else {
        assert!(opt);
        [0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0][i - 16 - n]
    };
    assert_eq!(frame[2 + i], expected);
    if size + 2 < storage.len() {
        assert_eq!(storage[2 + size], 0xa5);
    }
}

// A matching root question with zero padding of arbitrary length.
// Even a set TC bit cannot turn an oversized datagram into a TCP retry.
#[kani::proof]
#[kani::unwind(3)]
fn udp_size_gate() {
    use validation::UdpAction;
    let edns: bool = kani::any();
    let tc: bool = kani::any();
    let limit = validation::udp_limit(edns);
    assert_eq!(limit, if edns { 1232 } else { 512 });
    let mut packet = [0u8; 1233];
    packet[2] = if tc { 0x82 } else { 0x80 };
    packet[5] = 1;
    packet[14] = 1;
    packet[16] = 1;
    let n: usize = kani::any();
    kani::assume(n <= limit + 1);
    let action = validation::udp_action(&packet[..n], limit, 0, &Name::ROOT, 1);
    let eligible = n >= 17 && n <= limit;
    assert_eq!(matches!(action, UdpAction::Ignore), !eligible);
    assert_eq!(matches!(action, UdpAction::RetryTcp), eligible && tc);
    assert_eq!(matches!(action, UdpAction::Validate), eligible && !tc);
}

#[kani::proof]
fn one_legacy_retry() {
    use std::io::ErrorKind;
    let end: u64 = kani::any();
    let first_error: bool = kani::any();
    let legacy: bool = kani::any();
    let second_error: bool = kani::any();
    let mut count = 0;
    let result = validation::with_edns(end, |deadline, enabled| {
        assert_eq!(deadline, end);
        count += 1;
        assert!(count <= 2);
        assert_eq!(enabled, count == 1);
        match count {
            1 if first_error => Err(ErrorKind::TimedOut),
            1 => Ok((1, legacy)),
            _ if second_error => Err(ErrorKind::InvalidData),
            _ => Ok((2, kani::any())),
        }
    });
    assert_eq!(count, if !first_error && legacy { 2 } else { 1 });
    if first_error {
        assert_eq!(result.unwrap_err(), ErrorKind::TimedOut);
    } else if legacy && second_error {
        assert_eq!(result.unwrap_err(), ErrorKind::InvalidData);
    } else {
        assert_eq!(result.unwrap(), count);
    }
}

// Every candidate question fits in the first 271 bytes, even at the
// maximum expanded name length. Vary the whole prefix and all truncations.
#[kani::proof]
#[kani::unwind(3)]
fn arbitrary_question_fields() {
    let n = usize::from(kani::any::<u8>());
    kani::assume(n > 0);
    let packet: [u8; 271] = kani::any();
    let length = usize::from(kani::any::<u16>());
    kani::assume(length <= packet.len());
    let id: u16 = kani::any();
    let ty: u16 = kani::any();
    let result = validation::question_fields(&packet[..length], id, n, ty);
    let word = |i: usize| u16::from_be_bytes([packet[i], packet[i + 1]]);
    assert_eq!(
        result.is_some(),
        length >= 16 + n
            && word(0) == id
            && word(2) & 0xf910 == 0x8000
            && word(4) == 1
            && word(12 + n) == ty
            && word(14 + n) == 1
    );
    if let Some((header, wire)) = result {
        assert_eq!(header.flags.truncated, packet[2] & 2 != 0);
        assert_eq!(wire.len(), n);
        let i: usize = kani::any();
        kani::assume(i < n);
        assert_eq!(wire[i], packet[12 + i]);
    }
}

// Two UDP replies and a possible TCP completion. The full codec is
// abstracted by a per-packet verdict and the UDP stream ends in timeout.
#[kani::proof]
#[kani::unwind(5)]
fn receive_sequence() {
    use std::io::ErrorKind;
    let edns: bool = kani::any();
    let matched: [bool; 3] = kani::any();
    let tc: [bool; 3] = kani::any();
    let valid: [bool; 3] = kani::any();
    let plain: [bool; 3] = kani::any();
    let tcp_error: bool = kani::any();
    let packet = |i: usize| {
        let mut p = [0u8; 17];
        p[1] = u8::from(!matched[i]);
        p[2] = 0x80 | (u8::from(tc[i]) << 1);
        p[3] = i as u8;
        p[5] = 1;
        p[14] = 1;
        p[16] = 1;
        p
    };
    let mut reads = 0;
    let mut tcp = false;
    let result = validation::receive_response::<std::io::Error>(
        0,
        &Name::ROOT,
        1,
        edns,
        |buf| {
            assert_eq!(buf.len(), if edns { 1233 } else { 513 });
            reads += 1;
            if reads > 2 {
                return Err(ErrorKind::TimedOut.into());
            }
            buf[..17].copy_from_slice(&packet(reads - 1));
            Ok(17)
        },
        || {
            tcp = true;
            if tcp_error {
                Err(ErrorKind::UnexpectedEof.into())
            } else {
                Ok(packet(2).to_vec())
            }
        },
        |p| {
            let i = usize::from(p[3]);
            assert!(matched[i] && !tc[i]);
            if valid[i] {
                Ok(plain[i])
            } else {
                Err(ErrorKind::InvalidData.into())
            }
        },
    );
    let eligible = |i: usize| matched[i] && (tc[i] || valid[i]);
    let first = if eligible(0) {
        0
    } else if eligible(1) {
        1
    } else {
        2
    };
    assert_eq!(reads, first + 1);
    assert_eq!(tcp, first < 2 && tc[first]);
    let actual = result.map_err(|e| e.kind());
    if first == 2 {
        assert_eq!(actual, Err(ErrorKind::TimedOut));
    } else if tcp && tcp_error {
        assert_eq!(actual, Err(ErrorKind::UnexpectedEof));
    } else if tcp && (!matched[2] || tc[2] || !valid[2]) {
        assert_eq!(actual, Err(ErrorKind::InvalidData));
    } else {
        let i = if tcp { 2 } else { first };
        let (reply, legacy) = actual.unwrap();
        assert_eq!(legacy, plain[i]);
        assert_eq!(reply.len(), 17);
        let index: usize = kani::any();
        kani::assume(index < 17);
        assert_eq!(reply[index], packet(i)[index]);
    }
}

// Vary both the incoming and expected octets for a maximum DNS label.
// Use a length byte and root separately from the binary payload.
#[kani::proof]
#[kani::unwind(67)]
fn response_label_case() {
    let original: [u8; 63] = kani::any();
    let received: [u8; 63] = kani::any();
    let n = 63;
    let expected = Name::from_labels([&original[..n]]).unwrap();
    let mut reply = [0u8; 81];
    reply[2] = 0x80;
    reply[5] = 1;
    reply[12] = n as u8;
    reply[13..13 + n].copy_from_slice(&received[..n]);
    reply[15 + n] = 1;
    reply[17 + n] = 1;
    let actual = validation::matches_question(&reply[..18 + n], 0, &expected, 1);
    let fold = |v: u8| if v >= 65 && v <= 90 { v + 32 } else { v };
    let mut same = true;
    for i in 0..63 {
        same &= fold(original[i]) == fold(received[i]);
    }
    assert_eq!(actual.is_some(), same);
}
