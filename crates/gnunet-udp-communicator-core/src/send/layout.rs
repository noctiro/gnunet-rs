//! Datagram extents for the official Initial and BOX formats.

use crate::wire::{INITIAL_PREFIX, PREFIX, Rekey};
use gnunet_types::Error;
use gnunet_wire::official::HEADER_LEN;

/// Ordinary payload extent and the application space it leaves in each packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DatagramLayout(usize);

impl DatagramLayout {
    /// Official IPv4 budget: 1480-byte packet minus IPv4 and UDP headers.
    pub const IPV4: Self = Self(1480 - 20 - 8);
    /// Official IPv6 budget: 1280-byte packet minus IPv6 and UDP headers.
    pub const IPV6: Self = Self(1280 - 40 - 8);

    /// Select an ordinary payload size for a caller-managed datagram path.
    ///
    /// # Errors
    /// Returns `InvalidInput` when an Initial cannot hold a message header
    /// or a rekeying BOX could exceed the shared IPv4/IPv6 UDP payload bound.
    pub fn new(bytes: usize) -> Result<Self, Error> {
        const MIN: usize = INITIAL_PREFIX + HEADER_LEN;
        const MAX: usize = u16::MAX as usize - 20 - 8 - Rekey::WIRE_BYTES;
        if !(MIN..=MAX).contains(&bytes) {
            return Err(Error::InvalidInput);
        }
        Ok(Self(bytes))
    }

    /// Complete ordinary datagram payload.
    #[must_use]
    pub const fn datagram_bytes(self) -> usize {
        self.0
    }

    /// Maximum message in a fresh, signed Initial.
    #[must_use]
    pub const fn initial_mtu(self) -> usize {
        self.0 - INITIAL_PREFIX
    }

    /// Maximum message in a BOX; rekeying adds space outside this allowance.
    #[must_use]
    pub const fn boxed_mtu(self) -> usize {
        self.0 - PREFIX
    }

    /// Complete payload including optional rekey overhead.
    #[must_use]
    pub const fn maximum_transmitted(self) -> usize {
        self.box_bytes(true)
    }

    pub(super) const fn box_bytes(self, rekey: bool) -> usize {
        self.0 + if rekey { Rekey::WIRE_BYTES } else { 0 }
    }
}
