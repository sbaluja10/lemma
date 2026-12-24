use std::io::ErrorKind;
use std::net::{TcpListener, UdpSocket};

// Ephemeral port allocation is independent for TCP and UDP. Keep both
// sockets bound once a port is available on both protocols.
pub fn loopback_pair() -> (TcpListener, UdpSocket) {
    for _ in 0..16 {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        match UdpSocket::bind(tcp.local_addr().unwrap()) {
            Ok(udp) => return (tcp, udp),
            Err(e) if e.kind() == ErrorKind::AddrInUse => continue,
            Err(e) => panic!("cannot bind loopback UDP socket: {e}"),
        }
    }
    panic!("no shared TCP/UDP loopback port after 16 attempts");
}
