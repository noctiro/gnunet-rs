//! Shared application profile for addresses, TRANSPORT queues and TLS ALPN.
use crate::{h3, raw};

/// Official QUIC communicator application profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    /// Raw GNUnet frames and the initiator identity on stream 4.
    Raw,
    /// GNUnet over HTTP/3 requests and responses.
    Http3,
}

impl Profile {
    /// Maximum GNUnet frame size advertised to the local TRANSPORT service.
    pub const fn advertised_mtu(self) -> usize {
        match self {
            Self::Raw => raw::ADVERTISED_MTU,
            Self::Http3 => h3::ADVERTISED_MTU,
        }
    }

    /// Exact registered communicator prefix, without its following hyphen.
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Raw => raw::ADDRESS_PREFIX,
            Self::Http3 => h3::ADDRESS_PREFIX,
        }
    }

    /// Official ALPN offers in preference order.
    pub const fn alpns(self) -> &'static [&'static [u8]] {
        match self {
            Self::Raw => &raw::ALPNS,
            Self::Http3 => &[h3::ALPN],
        }
    }
}
