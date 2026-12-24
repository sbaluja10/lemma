//! Blocking, single-server DNS exchanges.
use crate::{parse_header, write_message, Header, Name, Question, HEADER_LEN, MAX_NAME_LEN};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

pub trait Exchange: Send + Sync {
    /// Ask one IN question with recursion disabled. Return the DNS wire message.
    fn exchange(
        &self,
        server: SocketAddr,
        name: &Name,
        qtype: u16,
        deadline: Instant,
    ) -> io::Result<Vec<u8>>;
}

#[derive(Default)]
pub struct DnsTransport;

/// Advertise an EDNS(0) UDP payload of 1232 bytes with no DNSSEC or options.
/// Retry once without OPT on a matching legacy FORMERR under the same deadline.
#[derive(Default)]
pub struct EdnsTransport;

const IN: u16 = 1;

// The only question is the first name in the packet, so there is no prior
// suffix to compress against. Match before walking any untrusted RR sections.
pub(crate) fn matches_question(packet: &[u8], id: u16, name: &Name, qtype: u16) -> Option<Header> {
    let header = parse_header(packet).ok()?;
    let flags = header.flags;
    if header.id != id
        || header.questions != 1
        || !flags.is_response
        || flags.opcode.value() != 0
        || flags.recursion_desired
        || flags.checking_disabled
    {
        return None;
    }
    let end = HEADER_LEN + name.as_wire().len();
    // Length octets are <= 63, outside the ASCII letter ranges.
    if !packet
        .get(HEADER_LEN..end)?
        .eq_ignore_ascii_case(name.as_wire())
        || packet.get(end..end + 2)? != qtype.to_be_bytes()
        || packet.get(end + 2..end + 4)? != IN.to_be_bytes()
    {
        return None;
    }
    Some(header)
}

pub(crate) enum UdpAction {
    Ignore,
    RetryTcp,
    Validate,
}

pub(crate) fn udp_action(packet: &[u8], id: u16, name: &Name, qtype: u16) -> UdpAction {
    match matches_question(packet, id, name, qtype) {
        None => UdpAction::Ignore,
        Some(h) if h.flags.truncated => UdpAction::RetryTcp,
        Some(_) => UdpAction::Validate,
    }
}

// Disjoint bits give a full ID and an unbiased IANA dynamic/private port
// in one random draw, even on hosts with sequential ephemeral allocation.
pub(crate) fn id_and_port(draw: u32) -> (u16, u16) {
    (draw as u16, 49152 + (draw >> 18) as u16)
}

const BIND_ATTEMPTS: usize = 16;

fn bind_query(
    local: IpAddr,
    deadline: Instant,
    mut random: impl FnMut() -> io::Result<u32>,
) -> io::Result<(UdpSocket, u16)> {
    bind_with_retry(
        || {
            remaining(deadline)?;
            random()
        },
        |port| UdpSocket::bind(SocketAddr::new(local, port)),
    )
}

pub(crate) fn bind_with_retry<S>(
    mut draw: impl FnMut() -> io::Result<u32>,
    mut bind: impl FnMut(u16) -> io::Result<S>,
) -> io::Result<(S, u16)> {
    let mut attempts = BIND_ATTEMPTS;
    loop {
        attempts -= 1;
        let (id, port) = id_and_port(draw()?);
        match bind(port) {
            Ok(socket) => return Ok((socket, id)),
            Err(e) if e.kind() == ErrorKind::AddrInUse && attempts > 0 => continue,
            Err(e) => return Err(e),
        }
    }
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(ErrorKind::TimedOut.into())
    } else {
        Ok(left)
    }
}

// Socket timeouts apply per syscall. Recompute even after a partial frame,
// an interrupted call or a platform-specific early timeout.
fn timed<T>(deadline: Instant, operation: impl FnMut(Duration) -> io::Result<T>) -> io::Result<T> {
    timed_with(|| remaining(deadline), operation)
}

pub(crate) fn timed_with<T>(
    mut time_left: impl FnMut() -> io::Result<Duration>,
    mut operation: impl FnMut(Duration) -> io::Result<T>,
) -> io::Result<T> {
    loop {
        match operation(time_left()?) {
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::TimedOut
                ) =>
            {
                continue
            }
            result => {
                time_left()?;
                return result;
            }
        }
    }
}

#[cfg(not(kani))]
impl Exchange for DnsTransport {
    fn exchange(
        &self,
        server: SocketAddr,
        name: &Name,
        qtype: u16,
        deadline: Instant,
    ) -> io::Result<Vec<u8>> {
        attempt(server, name, qtype, deadline, false).map(|(packet, _)| packet)
    }
}

#[cfg(not(kani))]
impl Exchange for EdnsTransport {
    fn exchange(
        &self,
        server: SocketAddr,
        name: &Name,
        qtype: u16,
        deadline: Instant,
    ) -> io::Result<Vec<u8>> {
        let (packet, legacy) = attempt(server, name, qtype, deadline, true)?;
        if legacy {
            DnsTransport.exchange(server, name, qtype, deadline)
        } else {
            Ok(packet)
        }
    }
}

#[cfg(not(kani))]
fn attempt(
    server: SocketAddr,
    name: &Name,
    qtype: u16,
    deadline: Instant,
    use_edns: bool,
) -> io::Result<(Vec<u8>, bool)> {
    use crate::edns;
    let local = if server.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    let (socket, id) = bind_query(local, deadline, || {
        getrandom::u32().map_err(|e| io::Error::other(e.to_string()))
    })?;
    let question = Question {
        name: name.into(),
        qtype,
        qclass: IN,
    };
    // Reserve the TCP length prefix so fallback needs no new query buffer.
    let mut frame = [0; 2 + HEADER_LEN + MAX_NAME_LEN + 4 + 11];
    let opt = use_edns.then(edns::request);
    let len = write_message(
        &mut frame[2..],
        Header::query(id),
        &[question],
        &[],
        &[],
        opt.as_slice(),
    )
    .map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?;
    socket.connect(server)?;
    let sent = timed(deadline, |left| {
        socket.set_write_timeout(Some(left))?;
        socket.send(&frame[2..2 + len])
    })?;
    if sent != len {
        return Err(ErrorKind::WriteZero.into());
    }

    let validate = |bytes: &[u8]| -> io::Result<bool> {
        let (message, metadata) =
            edns::parse(bytes).map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
        match metadata.reply(use_edns, message.header().flags.response_code) {
            edns::Reply::Reject => Err(io::Error::new(ErrorKind::InvalidData, "unsolicited OPT")),
            edns::Reply::RetryPlain => Ok(true),
            edns::Reply::Accept => Ok(false),
        }
    };
    // RFC 1035 §4.2.1 and RFC 6891 §6.2.3. One spare byte distinguishes
    // exact-fit datagrams from oversized messages truncated by recv().
    let limit = if use_edns {
        usize::from(edns::PAYLOAD)
    } else {
        512
    };
    let mut buf = [0; edns::PAYLOAD as usize + 1];
    loop {
        let n = timed(deadline, |left| {
            socket.set_read_timeout(Some(left))?;
            socket.recv(&mut buf[..=limit])
        })?;
        if n > limit {
            continue;
        }
        let packet = &buf[..n];
        match udp_action(packet, id, name, qtype) {
            UdpAction::Ignore => continue,
            UdpAction::Validate => {}
            UdpAction::RetryTcp => {
                frame[..2].copy_from_slice(&(len as u16).to_be_bytes());
                let reply = tcp(server, &frame[..2 + len], deadline)?;
                if !matches_question(&reply, id, name, qtype).is_some_and(|h| !h.flags.truncated) {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "unmatched or truncated TCP response",
                    ));
                }
                let legacy = validate(&reply)?;
                remaining(deadline)?;
                return Ok((reply, legacy));
            }
        }
        if let Ok(legacy) = validate(packet) {
            remaining(deadline)?;
            return Ok((packet.to_vec(), legacy));
        }
    }
}

fn tcp(server: SocketAddr, frame: &[u8], deadline: Instant) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&server, remaining(deadline)?)?;
    write_frame(frame, |bytes| {
        timed(deadline, |left| {
            stream.set_write_timeout(Some(left))?;
            stream.write(bytes)
        })
    })?;
    read_frame(|bytes| {
        timed(deadline, |left| {
            stream.set_read_timeout(Some(left))?;
            stream.read(bytes)
        })
    })
}

/// Write the length-prefixed query. The callback follows Write::write.
pub(crate) fn write_frame(
    mut frame: &[u8],
    mut write: impl FnMut(&[u8]) -> io::Result<usize>,
) -> io::Result<()> {
    while !frame.is_empty() {
        let n = write(frame)?;
        if n == 0 {
            return Err(ErrorKind::WriteZero.into());
        }
        frame = &frame[n..];
    }
    Ok(())
}

/// Consume one length-prefixed reply. The callback follows Read::read.
pub(crate) fn read_frame(
    mut read: impl FnMut(&mut [u8]) -> io::Result<usize>,
) -> io::Result<Vec<u8>> {
    let mut fill = |mut bytes: &mut [u8]| -> io::Result<()> {
        while !bytes.is_empty() {
            let n = read(bytes)?;
            if n == 0 {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            bytes = &mut bytes[n..];
        }
        Ok(())
    };
    let mut prefix = [0; 2];
    fill(&mut prefix)?;
    let mut reply = vec![0; usize::from(u16::from_be_bytes(prefix))];
    fill(&mut reply)?;
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collision_redraws_and_exhaustion_returns_addr_in_use() {
        let local = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut draw = 0;
        let (occupied, _) = bind_query(local, deadline, || {
            draw += 1 << 18;
            Ok(draw)
        })
        .unwrap();
        let mut calls = 0;
        let err = bind_query(local, deadline, || {
            calls += 1;
            Ok(draw)
        })
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AddrInUse);
        assert_eq!(calls, BIND_ATTEMPTS);

        let mut next = draw;
        let (socket, id) = bind_query(local, deadline, || {
            let current = next;
            next += (1 << 18) + 1;
            Ok(current)
        })
        .unwrap();
        assert_ne!(socket.local_addr().unwrap(), occupied.local_addr().unwrap());
        assert_ne!(id, 0);
    }
}
