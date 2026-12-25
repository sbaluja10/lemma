//! Blocking, single-server DNS exchanges.
use crate::{parse_header, Header, Name, HEADER_LEN, MAX_NAME_LEN};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

#[cfg(not(kani))]
pub use crate::limits::{Attempt, Clock, Denied, ExchangeError, Permit, Protocol, SystemClock};

#[cfg(not(kani))]
pub trait Exchange: Send + Sync {
    /// Select the physical destination before binding any permits.
    fn endpoint(&self, server: SocketAddr) -> SocketAddr {
        server
    }
    /// Use one fresh permit for each message, including fallback.
    fn exchange(&self, attempt: &mut Attempt<'_>) -> Result<Vec<u8>, ExchangeError>;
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
    let wire = name.as_wire();
    let (header, received) = question_fields(packet, id, wire.len(), qtype)?;
    // Length octets are <= 63, outside the ASCII letter ranges.
    received.eq_ignore_ascii_case(wire).then_some(header)
}

pub(crate) fn question_fields(
    packet: &[u8],
    id: u16,
    name_len: usize,
    qtype: u16,
) -> Option<(Header, &[u8])> {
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
    let end = HEADER_LEN + name_len;
    if packet.get(end..end + 2)? != qtype.to_be_bytes()
        || packet.get(end + 2..end + 4)? != IN.to_be_bytes()
    {
        return None;
    }
    Some((header, &packet[HEADER_LEN..end]))
}

pub(crate) enum UdpAction {
    Ignore,
    RetryTcp,
    Validate,
}

pub(crate) fn udp_limit(use_edns: bool) -> usize {
    if use_edns {
        usize::from(crate::edns::PAYLOAD)
    } else {
        512
    }
}

pub(crate) fn udp_action(
    packet: &[u8],
    limit: usize,
    id: u16,
    name: &Name,
    qtype: u16,
) -> UdpAction {
    if packet.len() > limit {
        return UdpAction::Ignore;
    }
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
    fn exchange(&self, ctx: &mut Attempt<'_>) -> Result<Vec<u8>, ExchangeError> {
        attempt(ctx, false).map(|(packet, _)| packet)
    }
}

pub(crate) const FRAME_LEN: usize = 2 + HEADER_LEN + MAX_NAME_LEN + 4 + crate::edns::REQUEST.len();

// The first and only question cannot use compression. Copy the validated
// name once. UDP skips the length prefix and TCP reuses the full frame.
pub(crate) fn query_frame<'a>(
    frame: &'a mut [u8; FRAME_LEN],
    id: u16,
    wire: &[u8],
    qtype: u16,
    use_edns: bool,
) -> &'a [u8] {
    debug_assert!((1..=MAX_NAME_LEN).contains(&wire.len()));
    let mut header = Header::query(id);
    header.additionals = u16::from(use_edns);
    let start = 2 + HEADER_LEN;
    let end = start + wire.len();
    // Assemble the fixed fields together so only one write depends on
    // the name's end offset. This keeps the all-lengths proof tractable.
    let [hi, lo] = qtype.to_be_bytes();
    let [class_hi, class_lo] = IN.to_be_bytes();
    let mut tail = [0; 4 + crate::edns::REQUEST.len()];
    tail[..4].copy_from_slice(&[hi, lo, class_hi, class_lo]);
    let tail_len = if use_edns {
        tail[4..].copy_from_slice(&crate::edns::REQUEST);
        tail.len()
    } else {
        4
    };
    let size = end + tail_len;
    frame[..2].copy_from_slice(&((size - 2) as u16).to_be_bytes());
    frame[2..start].copy_from_slice(&header.to_outgoing_bytes());
    frame[start..end].copy_from_slice(wire);
    frame[end..size].copy_from_slice(&tail[..tail_len]);
    &frame[..size]
}

#[cfg(not(kani))]
impl Exchange for EdnsTransport {
    fn exchange(&self, ctx: &mut Attempt<'_>) -> Result<Vec<u8>, ExchangeError> {
        with_edns(ctx.end(), |_, enabled| attempt(ctx, enabled))
    }
}

// A legacy reply gets one new transaction, sharing the original deadline.
pub(crate) fn with_edns<D: Copy, T, E>(
    deadline: D,
    mut exchange: impl FnMut(D, bool) -> Result<(T, bool), E>,
) -> Result<T, E> {
    let (packet, legacy) = exchange(deadline, true)?;
    if legacy {
        exchange(deadline, false).map(|(reply, _)| reply)
    } else {
        Ok(packet)
    }
}

#[cfg(not(kani))]
fn attempt(ctx: &mut Attempt<'_>, use_edns: bool) -> Result<(Vec<u8>, bool), ExchangeError> {
    use crate::edns;
    let server = ctx.server();
    let (name, qtype) = ctx.question();
    let deadline = ctx.end();
    let permit = ctx.issue(Protocol::Udp)?;
    let local = if server.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    let local_error = |error: io::Error| match error.kind() {
        ErrorKind::TimedOut => ExchangeError::Denied(Denied::Timeout),
        _ => ExchangeError::Io(error),
    };
    let (socket, id) = bind_query(local, deadline, || {
        getrandom::u32().map_err(|e| io::Error::other(e.to_string()))
    })
    .map_err(local_error)?;
    let mut storage = [0; FRAME_LEN];
    let frame = query_frame(&mut storage, id, name.as_wire(), qtype, use_edns);
    remaining(deadline).map_err(local_error)?;
    socket.connect(server).map_err(local_error)?;
    // A UDP send error spends the permit. Only reads and partial TCP
    // frame operations may retry under the same authorisation.
    let sent = permit
        .send(|_, _, _, _, left| {
            socket.set_write_timeout(Some(left))?;
            remaining(deadline)?;
            socket.send(&frame[2..])
        })
        .map_err(|error| match error {
            ExchangeError::Io(e) => local_error(e),
            other => other,
        })?;
    if sent != frame.len() - 2 {
        return Err(io::Error::from(ErrorKind::WriteZero).into());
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
    let reply = receive_response(
        id,
        name,
        qtype,
        use_edns,
        |buf| {
            timed(deadline, |left| {
                socket.set_read_timeout(Some(left))?;
                socket.recv(buf)
            })
        },
        || {
            ctx.record_reply();
            ctx.issue(Protocol::Tcp)?
                .send(|addr, _, _, _, _| tcp(addr, frame, deadline))
        },
        validate,
    )?;
    ctx.record_reply();
    remaining(deadline)?;
    Ok(reply)
}

// The receive callback follows UdpSocket::recv. Invalid UDP data can be
// ignored until the deadline. A TCP retry ends the transaction either way.
pub(crate) fn receive_response<E: From<io::Error>>(
    id: u16,
    name: &Name,
    qtype: u16,
    use_edns: bool,
    mut receive: impl FnMut(&mut [u8]) -> io::Result<usize>,
    retry_tcp: impl FnOnce() -> Result<Vec<u8>, E>,
    validate: impl Fn(&[u8]) -> io::Result<bool>,
) -> Result<(Vec<u8>, bool), E> {
    // RFC 1035 §4.2.1 and RFC 6891 §6.2.3. One spare byte distinguishes
    // exact-fit datagrams from oversized messages truncated by recv().
    let limit = udp_limit(use_edns);
    let mut buf = [0; crate::edns::PAYLOAD as usize + 1];
    loop {
        let n = receive(&mut buf[..=limit])?;
        let packet = &buf[..n];
        match udp_action(packet, limit, id, name, qtype) {
            UdpAction::Ignore => continue,
            UdpAction::Validate => {}
            UdpAction::RetryTcp => {
                let reply = retry_tcp()?;
                if !matches_question(&reply, id, name, qtype).is_some_and(|h| !h.flags.truncated) {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "unmatched or truncated TCP response",
                    )
                    .into());
                }
                let legacy = validate(&reply)?;
                return Ok((reply, legacy));
            }
        }
        if let Ok(legacy) = validate(packet) {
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
