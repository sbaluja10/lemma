mod support;
use lemma::transport::{DnsTransport, Exchange};
use lemma::{parse_message, Header, Name};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::thread;
use std::time::Duration;

const LIMIT: Duration = Duration::from_secs(3);

fn query(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    let mut buf = [0; 512];
    let (n, peer) = socket.recv_from(&mut buf).unwrap();
    assert!(peer.port() >= 49152);
    let packet = &buf[..n];
    let message = parse_message(packet).unwrap();
    assert_eq!(message.header(), Header::query(message.header().id));
    assert_eq!(&packet[12..], b"\x03Www\x07example\0\0\x1c\0\x01");
    (packet.to_vec(), peer)
}

fn exchange(server: SocketAddr, limit: Duration) -> io::Result<Vec<u8>> {
    let name = Name::from_ascii("Www.example").unwrap();
    use lemma::transport::{Attempt, ExchangeError};
    use std::sync::{Arc, Mutex};
    // Exercise the public transport through a real resolver-owned attempt.
    struct Capture(Arc<Mutex<Option<io::Result<Vec<u8>>>>>);
    impl Exchange for Capture {
        fn exchange(&self, attempt: &mut Attempt<'_>) -> Result<Vec<u8>, ExchangeError> {
            let reply = DnsTransport.exchange(attempt);
            *self.0.lock().unwrap() = Some(match reply {
                Err(ExchangeError::Io(e)) => Err(e),
                Err(ExchangeError::Denied(lemma::transport::Denied::Timeout)) => {
                    Err(ErrorKind::TimedOut.into())
                }
                Err(e) => panic!("{e:?}"),
                Ok(p) => Ok(p),
            });
            Err(io::Error::from(ErrorKind::TimedOut).into())
        }
    }
    let captured = Arc::new(Mutex::new(None));
    let resolver = lemma::Resolver::new(
        lemma::Config {
            roots: vec![server.ip()],
            port: server.port(),
            timeout: limit,
            attempt_timeout: LIMIT,
            ..Default::default()
        },
        Capture(captured.clone()),
    );
    let result = resolver.resolve(&name, 28);
    let packet = captured.lock().unwrap().take();
    packet.unwrap_or_else(|| {
        assert!(matches!(result, Err(lemma::ResolveError::Timeout)));
        Err(ErrorKind::TimedOut.into())
    })
}

#[test]
fn ignores_wrong_source_unmatched_tc_and_malformed_data() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let client = thread::spawn(move || exchange(addr, LIMIT));
    let (mut packet, peer) = query(&socket);
    packet[2] = 0x80;
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .send_to(&packet, peer)
        .unwrap();
    let n = packet.len();
    // Each bad match would trigger an unwanted TCP connection if accepted.
    packet[2] |= 2;
    for (offset, mask) in [
        (0, 1),
        (2, 128),
        (2, 8),
        (2, 1),
        (3, 16),
        (5, 1),
        (5, 3),
        (13, 1),
        (n - 3, 1),
        (n - 1, 1),
    ] {
        packet[offset] ^= mask;
        socket.send_to(&packet, peer).unwrap();
        packet[offset] ^= mask;
    }
    for end in 12..n {
        socket.send_to(&packet[..end], peer).unwrap();
    }
    packet[2] = 0x80;
    packet.push(0);
    socket.send_to(&packet, peer).unwrap();
    packet.pop();
    packet[13] = b'w';
    packet[3] = 3; // NXDOMAIN is a valid response.
    socket.send_to(&packet, peer).unwrap();
    assert_eq!(client.join().unwrap().unwrap(), packet);
}

fn fallback(limit: Duration, respond: impl FnOnce(TcpStream, Vec<u8>)) -> io::Result<Vec<u8>> {
    let (listener, socket) = support::loopback_pair();
    let addr = listener.local_addr().unwrap();
    let client = thread::spawn(move || exchange(addr, limit));
    let (request, peer) = query(&socket);
    let mut packet = request.clone();
    packet[2] = 0x82;
    packet[7] = 1; // Truncated before the first RR.
    socket.send_to(&packet, peer).unwrap();
    listener.set_nonblocking(true).unwrap();
    let (mut stream, _) = loop {
        match listener.accept() {
            Ok(pair) => break pair,
            Err(e) if e.kind() == ErrorKind::WouldBlock && !client.is_finished() => {
                thread::sleep(Duration::from_millis(1))
            }
            Err(e) => panic!("missing TCP retry: {e}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(LIMIT)).unwrap();
    let mut prefix = [0; 2];
    stream.read_exact(&mut prefix).unwrap();
    let mut body = vec![0; u16::from_be_bytes(prefix) as usize];
    stream.read_exact(&mut body).unwrap();
    assert_eq!(request, body);
    body[2] = 0x80;
    respond(stream, body);
    client.join().unwrap()
}

fn send(mut stream: TcpStream, body: &[u8]) {
    stream
        .write_all(&(body.len() as u16).to_be_bytes())
        .unwrap();
    stream.write_all(body).unwrap();
}

#[test]
fn matched_tc_retries_over_tcp_and_returns_unframed_reply() {
    let reply = fallback(LIMIT, |mut stream, mut body| {
        body[7] = 1;
        body.extend_from_slice(&[0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
        body.extend_from_slice(&[0xab; 16]);
        stream.write_all(&[0]).unwrap();
        thread::sleep(Duration::from_millis(5));
        stream.write_all(&[body.len() as u8]).unwrap();
        stream.write_all(&body[..8]).unwrap();
        thread::sleep(Duration::from_millis(5));
        stream.write_all(&body[8..]).unwrap();
    })
    .unwrap();
    assert_eq!(parse_message(&reply).unwrap().header().answers, 1);
    assert!(reply.ends_with(&[0xab; 16]));
}

#[test]
fn rejects_unmatched_truncated_or_malformed_tcp() {
    for index in [0, 2, 7, 13] {
        let result = fallback(LIMIT, |stream, mut body| {
            body[index] ^= 2;
            send(stream, &body);
        });
        assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidData);
    }
    let result = fallback(LIMIT, |mut stream, _| {
        stream.write_all(&[0, 20, 1]).unwrap()
    });
    assert_eq!(result.unwrap_err().kind(), ErrorKind::UnexpectedEof);
}

#[test]
fn expired_deadline_sends_nothing_and_silent_server_times_out() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    assert_eq!(
        exchange(addr, Duration::ZERO).unwrap_err().kind(),
        ErrorKind::TimedOut
    );
    socket.set_nonblocking(true).unwrap();
    assert_eq!(
        socket.recv_from(&mut [0; 512]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert_eq!(
        exchange(addr, Duration::from_millis(50))
            .unwrap_err()
            .kind(),
        ErrorKind::TimedOut
    );
}

#[test]
fn partial_tcp_reads_do_not_restart_the_deadline() {
    let result = fallback(Duration::from_millis(250), |mut stream, body| {
        stream
            .write_all(&(body.len() as u16).to_be_bytes())
            .unwrap();
        for chunk in body.chunks(5) {
            thread::sleep(Duration::from_millis(70));
            if stream.write_all(chunk).is_err() {
                break;
            }
        }
    });
    assert_eq!(result.unwrap_err().kind(), ErrorKind::TimedOut);
}

// The ignored datagram has a valid 512-byte prefix. Receiving exactly
// 512 bytes without an extra sentinel slot would silently accept it.
#[test]
fn classic_udp_distinguishes_exact_fit_from_an_oversized_prefix() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let client = thread::spawn(move || exchange(addr, LIMIT));
    let (mut packet, peer) = query(&socket);
    packet[2] = 0x80;
    packet[3] = 3;
    packet[11] = 1;
    packet.extend_from_slice(&[0, 0xff, 0, 0, 1, 0, 0, 0, 0]);
    let length = packet.len();
    let payload = (512 - length - 2) as u16;
    packet.extend_from_slice(&payload.to_be_bytes());
    packet.resize(512, 0);
    parse_message(&packet).unwrap();
    packet.extend_from_slice(&[0; 500]);
    socket.send_to(&packet, peer).unwrap();
    // A syntactically complete oversized reply must also be ignored.
    packet[length..length + 2].copy_from_slice(&(payload + 500).to_be_bytes());
    parse_message(&packet).unwrap();
    socket.send_to(&packet, peer).unwrap();
    packet.truncate(512);
    packet[length..length + 2].copy_from_slice(&payload.to_be_bytes());
    packet[3] = 0;
    socket.send_to(&packet, peer).unwrap();
    assert_eq!(client.join().unwrap().unwrap(), packet);
}
