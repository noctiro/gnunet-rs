//! Best-effort cache port for an authenticated remote address.
use gnunet_transport::PeerId;
use gnunet_types::AbsoluteTime;

/// An authenticated peer's URL, with its original expiration and backing.
#[derive(Debug)]
pub struct AddressWrite {
    peer: PeerId,
    expiration: AbsoluteTime,
    value: Vec<u8>,
}

impl AddressWrite {
    pub(super) const fn new(peer: PeerId, expiration: AbsoluteTime, value: Vec<u8>) -> Self {
        Self {
            peer,
            expiration,
            value,
        }
    }

    /// Peer that authenticated this address.
    pub const fn peer(&self) -> PeerId {
        self.peer
    }

    /// Absolute record expiration chosen at validation.
    pub const fn expiration(&self) -> AbsoluteTime {
        self.expiration
    }

    /// PEERSTORE URL value including the terminal NUL.
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// Full byte capacity retained if the cache queues this value.
    pub fn backing_bytes(&self) -> usize {
        self.value.capacity()
    }

    /// Transfer the original value at retirement.
    pub fn into_value(self) -> Vec<u8> {
        self.value
    }
}

/// Cache authenticated remote addresses for later discovery.
pub trait AddressStore {
    /// Accept or discard this hint once under the backend's resource limits.
    /// A backend with asynchronous I/O drives it independently. Cache outcomes
    /// cannot change live authentication or delay the host's frame processing.
    fn cache_address(&mut self, write: AddressWrite);
}
