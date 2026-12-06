//! Socket metadata and its projection into the official communicator address.
use core::{
    fmt::{self, Write},
    net::SocketAddr,
};
use gnunet_types::Error;

// Prefix, bracketed IPv6, separator and a decimal u16 port fit in 64 bytes.
const NUMERIC_TEXT_CAPACITY: usize = 64;

/// A native endpoint with the corresponding GNUnet TCP address bytes.
pub struct NativeAddress {
    socket: SocketAddr,
    text: NumericText,
}

impl NativeAddress {
    /// Numeric address represented on the wire, without local IPv6 metadata.
    /// IPv4-mapped IPv6 and the original IPv4 spelling share this key.
    pub const fn wire_socket(socket: SocketAddr) -> SocketAddr {
        SocketAddr::new(socket.ip().to_canonical(), socket.port())
    }

    /// Encode the address once. An IPv6 zone stays in the native endpoint:
    /// another host cannot use a local interface index from the wire. An
    /// IPv4 peer accepted on a dual-stack socket uses the IPv4 wire spelling.
    pub fn new(socket: SocketAddr) -> Result<Self, Error> {
        let mut text = NumericText {
            bytes: [0; NUMERIC_TEXT_CAPACITY],
            len: 0,
        };
        match Self::wire_socket(socket) {
            // Keep an explicit :0 for NAT hints: C TRANSPORT's fallback queue
            // lookup splits the port even though C TCP can parse a bare IP.
            SocketAddr::V4(v4) => write!(text, "tcp-{v4}"),
            SocketAddr::V6(v6) => write!(text, "tcp-{v6}"),
        }
        .map_err(|_| Error::TooLarge)?;
        Ok(Self { socket, text })
    }

    /// Full socket address, including any local IPv6 scope.
    pub const fn socket(&self) -> SocketAddr {
        self.socket
    }

    /// Official communicator address, without local IPv6 scope or flow fields.
    pub fn as_bytes(&self) -> &[u8] {
        &self.text.bytes[..self.text.len]
    }
}

struct NumericText {
    bytes: [u8; NUMERIC_TEXT_CAPACITY],
    len: usize,
}

impl Write for NumericText {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        let end = self.len.checked_add(value.len()).ok_or(fmt::Error)?;
        let range = self.bytes.get_mut(self.len..end).ok_or(fmt::Error)?;
        range.copy_from_slice(value.as_bytes());
        self.len = end;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::{Ipv4Addr, SocketAddrV6};

    #[test]
    fn mapped_peer_uses_ipv4_wire_address_and_keeps_native_metadata() -> Result<(), Error> {
        let mapped = Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped();
        let native = SocketAddrV6::new(mapped, 4321, 0, 0).into();
        let address = NativeAddress::new(native)?;
        assert_eq!(address.socket(), native);
        assert_eq!(
            NativeAddress::wire_socket(native),
            SocketAddr::from(([192, 0, 2, 1], 4321))
        );
        assert_eq!(address.as_bytes(), b"tcp-192.0.2.1:4321");
        Ok(())
    }
}
