//! Independent wire fixtures. Only ephemeral loopback sockets are used.
mod support;
use lemma::{transport::EdnsTransport, Config, Name, ResolveError, Resolver, Status};
use std::{
    net::{SocketAddr, UdpSocket},
    thread,
    time::Duration,
};

const OPT: &[u8] = &[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0];
const QUESTION: &[u8] = b"\x03www\x07example\0\0\x01\0\x01";
const ANSWER: &[u8] = &[192, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 14];

fn setup() -> (UdpSocket, Resolver<EdnsTransport>) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let addr = socket.local_addr().unwrap();
    let config = Config {
        roots: vec![addr.ip()],
        port: addr.port(),
        attempt_timeout: Duration::from_secs(3),
        ..Config::default()
    };
    (socket, Resolver::new(config, EdnsTransport))
}

fn query(socket: &UdpSocket, opt: bool) -> (Vec<u8>, SocketAddr) {
    let mut buf = [0; 512];
    let (len, peer) = socket.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[2..12], &[0, 0, 0, 1, 0, 0, 0, 0, 0, u8::from(opt)]);
    let end = 12 + QUESTION.len();
    assert_eq!(&buf[12..end], QUESTION);
    assert_eq!(&buf[end..len], if opt { OPT } else { &[] });
    let mut response = buf[..end].to_vec();
    response[2] = 0x84;
    (response, peer)
}

fn resolve(resolver: &Resolver<EdnsTransport>) -> Result<Status, ResolveError> {
    resolver
        .resolve(&Name::from_ascii("www.example").unwrap(), 1)
        .map(|a| a.status)
}

#[test]
fn legacy_formerr_retries_once_without_opt() {
    let (socket, resolver) = setup();
    let client = thread::spawn(move || resolve(&resolver));
    let (mut formerr, peer) = query(&socket, true);
    formerr[11] = 0;
    formerr[3] = 1;
    socket.send_to(&formerr, peer).unwrap();
    let (mut reply, peer) = query(&socket, false);
    reply[7] = 1;
    reply.extend_from_slice(ANSWER);
    socket.send_to(&reply, peer).unwrap();
    assert_eq!(client.join().unwrap(), Ok(Status::Positive));
}

#[test]
fn ignore_malformed_opt_then_accept_large_reply_with_unknown_option() {
    let (socket, resolver) = setup();
    let client = thread::spawn(move || resolve(&resolver));
    let (mut header, peer) = query(&socket, true);
    header[3] = 3; // Any accepted malformed packet would end the lookup as NXDOMAIN.
    let mut duplicate = header.clone();
    duplicate[11] = 2;
    duplicate.extend_from_slice(OPT);
    duplicate.extend_from_slice(OPT);
    socket.send_to(&duplicate, peer).unwrap();
    let mut short = header.clone();
    short.extend_from_slice(OPT);
    *short.last_mut().unwrap() = 4;
    short.extend_from_slice(&[0xfd, 0xff, 0, 1]);
    socket.send_to(&short, peer).unwrap();
    let mut misplaced = header.clone();
    misplaced[9] = 1;
    misplaced[11] = 0;
    misplaced.extend_from_slice(OPT);
    socket.send_to(&misplaced, peer).unwrap();
    header[3] = 0;
    header[7] = 1;
    header.extend_from_slice(ANSWER);
    header.extend_from_slice(&OPT[..9]);
    let length = header.len();
    for size in [1233, 1232] {
        let len = (size - length - 2) as u16;
        header.truncate(length);
        header.extend_from_slice(&len.to_be_bytes());
        header.extend_from_slice(&[0xfd, 0xff]);
        header.extend_from_slice(&(len - 4).to_be_bytes());
        header.resize(size, 0);
        header[3] = if size > 1232 { 3 } else { 0 };
        socket.send_to(&header, peer).unwrap();
    }
    assert_eq!(client.join().unwrap(), Ok(Status::Positive));
}

#[test]
fn extended_error_cannot_become_a_cached_answer() {
    let (socket, resolver) = setup();
    let client = thread::spawn(move || resolve(&resolver));
    let (mut packet, peer) = query(&socket, true);
    packet[7] = 1;
    packet.extend_from_slice(ANSWER);
    let mut opt = OPT.to_vec();
    opt[5] = 1; // Extended RCODE 16 (BADVERS), low four bits zero.
    packet.extend_from_slice(&opt);
    socket.send_to(&packet, peer).unwrap();
    assert_eq!(client.join().unwrap(), Err(ResolveError::NoNameserver));
}

#[test]
fn tcp_retry_keeps_opt_and_accepts_a_larger_frame() {
    use std::io::{ErrorKind, Read, Write};
    let (listener, socket) = support::loopback_pair();
    let addr = socket.local_addr().unwrap();
    let limit = Duration::from_secs(3);
    socket.set_read_timeout(Some(limit)).unwrap();
    let resolver = Resolver::new(
        Config {
            roots: vec![addr.ip()],
            port: addr.port(),
            attempt_timeout: limit,
            ..Config::default()
        },
        EdnsTransport,
    );
    let client = thread::spawn(move || resolve(&resolver));
    let (mut packet, peer) = query(&socket, true);
    packet[2] = 0x82;
    packet.extend_from_slice(OPT);
    socket.send_to(&packet, peer).unwrap();
    listener.set_nonblocking(true).unwrap();
    let (mut stream, _) = loop {
        match listener.accept() {
            Ok(pair) => break pair,
            Err(e) if e.kind() == ErrorKind::WouldBlock && !client.is_finished() => {
                thread::sleep(Duration::from_millis(1))
            }
            Err(e) => panic!("no TCP retry: {e}"),
        }
    };
    stream.set_read_timeout(Some(limit)).unwrap();
    stream.set_write_timeout(Some(limit)).unwrap();
    let mut frame = vec![0; 2 + packet.len()];
    stream.read_exact(&mut frame).unwrap();
    packet[2] = 0;
    assert_eq!(&frame[..2], (packet.len() as u16).to_be_bytes());
    assert_eq!(frame[2..], packet);
    packet.truncate(packet.len() - OPT.len());
    packet[2] = 0x84;
    packet[7] = 1;
    packet.extend_from_slice(ANSWER);
    packet.extend_from_slice(&OPT[..9]);
    packet.extend_from_slice(&[8, 4, 0xfd, 0xff, 8, 0]);
    packet.extend_from_slice(&[0; 2048]);
    stream
        .write_all(&(packet.len() as u16).to_be_bytes())
        .unwrap();
    stream.write_all(&packet).unwrap();
    assert_eq!(client.join().unwrap(), Ok(Status::Positive));
}
