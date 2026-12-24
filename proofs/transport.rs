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
    let action = validation::udp_action(&packet[..length], id, &name, qtype);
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
