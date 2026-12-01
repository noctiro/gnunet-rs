//! Storage for the exact flight carried across one handshake retransmission.

use gnunet_types::Error;
use zeroize::Zeroize;

/// Storage policies available to the peer owner.
pub trait Storage<const F: usize>: Default {
    /// Replace the flight on success. Refusal leaves the previous bytes intact.
    fn store(&mut self, bytes: &[u8]) -> Result<(), Error>;
    /// Borrow the current flight, or an empty slice before it is armed.
    fn bytes(&self) -> &[u8];
    /// Wipe the current flight and release its storage if allocated.
    fn clear(&mut self);
}

/// Fixed handshake space owned by an allocation-free session.
pub struct FixedFlight<const F: usize> {
    bytes: [u8; F],
    len: usize,
}

impl<const F: usize> Default for FixedFlight<F> {
    fn default() -> Self {
        Self {
            bytes: [0; F],
            len: 0,
        }
    }
}

impl<const F: usize> Storage<F> for FixedFlight<F> {
    fn store(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let len = bytes.len();
        let target = self.bytes.get_mut(..len).ok_or(Error::Capacity)?;
        target.copy_from_slice(bytes);
        if len < self.len {
            self.bytes[len..self.len].zeroize();
        }
        self.len = len;
        Ok(())
    }

    fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    fn clear(&mut self) {
        self.bytes[..self.len].zeroize();
        self.len = 0;
    }
}

impl<const F: usize> Drop for FixedFlight<F> {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(feature = "alloc")]
use {alloc::vec::Vec, zeroize::Zeroizing};

#[cfg(feature = "alloc")]
#[derive(Default)]
/// Heap space held for the current handshake flight.
pub struct HeapFlight<const F: usize>(Zeroizing<Vec<u8>>);

#[cfg(all(feature = "alloc", test))]
impl<const F: usize> HeapFlight<F> {
    pub(super) fn retained_bytes(&self) -> usize {
        self.0.capacity()
    }
}

#[cfg(feature = "alloc")]
impl<const F: usize> Storage<F> for HeapFlight<F> {
    fn store(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if bytes.len() > F {
            return Err(Error::Capacity);
        }
        if self.0.len() == bytes.len() {
            self.0.copy_from_slice(bytes);
            return Ok(());
        }
        let mut flight = Vec::new();
        flight
            .try_reserve_exact(bytes.len())
            .map_err(|_| Error::Capacity)?;
        flight.extend_from_slice(bytes);
        self.0 = Zeroizing::new(flight);
        Ok(())
    }

    fn bytes(&self) -> &[u8] {
        &self.0
    }

    fn clear(&mut self) {
        self.0 = Zeroizing::new(Vec::new());
    }
}
