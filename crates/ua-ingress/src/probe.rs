//! Local reachability probes: whether something listens on a loopback
//! address, without sending it anything (`ua doctor`'s `hub_port_hold`).
//! Only loopback addresses are dialled; this is not a way out of the host.

use std::io;
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// Connect to `addr` and close the connection at once, sending nothing.
/// `Ok` means something accepted it. An address that is not loopback
/// ([`crate::addr::is_loopback`]) is refused with `InvalidInput` without
/// dialling.
pub fn loopback_listener(addr: SocketAddr, timeout: Duration) -> io::Result<()> {
    if !crate::addr::is_loopback(addr.ip()) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{addr} is not a loopback address")));
    }
    TcpStream::connect_timeout(&addr, timeout).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_loopback_listeners_and_never_dials_elsewhere() {
        let t = Duration::from_millis(300);
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        assert!(loopback_listener(addr, t).is_ok());
        drop(l);
        assert_eq!(loopback_listener(addr, t).unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
        for other in ["192.0.2.1:80", "[2001:db8::1]:80", "0.0.0.0:80"] {
            let e = loopback_listener(other.parse().unwrap(), t).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{other}");
        }
    }
}
