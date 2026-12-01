//! A bounded read destination that lends the validated packet to the coordinator.

use std::{fmt, io, mem};

/// The coordinator's exclusive storage for one raw IP receive operation.
pub struct ReadBuffer<'packet> {
    storage: &'packet mut Vec<u8>,
    maximum: usize,
}

impl<'packet> ReadBuffer<'packet> {
    pub(crate) fn new(storage: &'packet mut Vec<u8>, maximum: usize) -> Self {
        Self { storage, maximum }
    }

    /// Further constrain this read to the provider's own packet limit.
    #[must_use]
    pub fn limit(mut self, maximum: usize) -> Self {
        self.maximum = self.maximum.min(maximum);
        self
    }

    /// Maximum raw IP packet length accepted by this receive operation.
    #[must_use]
    pub const fn maximum(&self) -> usize {
        self.maximum
    }

    /// Borrow fixed storage for a whole-packet read, including one extra byte
    /// to detect reads clipped to the supplied area. Call `complete` with the
    /// actual count after a positive read.
    ///
    /// # Errors
    /// Returns an error if the area cannot fit an IP header or be allocated.
    pub fn read_area(&mut self) -> io::Result<&mut [u8]> {
        if self.maximum < 20 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let extent = self
            .maximum
            .checked_add(1)
            .ok_or(io::ErrorKind::InvalidInput)?;
        area(self.storage, extent)
    }

    /// Finish a positive read using only the bytes the original source wrote.
    ///
    /// # Errors
    /// Rejects an out-of-bounds count, an oversized packet or invalid IP framing.
    pub fn complete(self, received: usize) -> io::Result<ReadPacket<'packet>> {
        let bytes = self
            .storage
            .get(..received)
            .ok_or(io::ErrorKind::InvalidData)?;
        packet_bytes(bytes, self.maximum)?;
        Ok(ReadPacket(bytes))
    }

    /// Deliver a queued packet without copying if its backing capacity fits.
    /// Success empties `packet` and leaves any displaced storage with the producer.
    ///
    /// # Errors
    /// Rejects invalid framing or unavailable copy capacity without consuming `packet`.
    pub fn transfer(self, packet: &mut Vec<u8>) -> io::Result<ReadPacket<'packet>> {
        packet_bytes(packet, self.maximum)?;
        let len = packet.len();
        if packet.capacity() <= self.maximum {
            mem::swap(self.storage, packet);
        } else {
            area(self.storage, len)?.copy_from_slice(packet);
        }
        packet.clear();
        Ok(ReadPacket(&self.storage[..len]))
    }
}

impl fmt::Debug for ReadBuffer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadBuffer")
            .field("maximum", &self.maximum)
            .finish_non_exhaustive()
    }
}

/// A structurally valid raw IP packet in the coordinator's receive storage.
pub struct ReadPacket<'packet>(&'packet [u8]);

impl<'packet> ReadPacket<'packet> {
    /// The exact complete packet, excluding any oversize detection byte.
    #[must_use]
    pub const fn bytes(&self) -> &'packet [u8] {
        self.0
    }
}

impl fmt::Debug for ReadPacket<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadPacket")
            .field("len", &self.0.len())
            .finish()
    }
}

fn area(storage: &mut Vec<u8>, len: usize) -> io::Result<&mut [u8]> {
    if storage.len() < len {
        storage
            .try_reserve_exact(len - storage.len())
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        storage.resize(len, 0);
    }
    Ok(&mut storage[..len])
}

pub(crate) fn packet_bytes(bytes: &[u8], maximum: usize) -> io::Result<()> {
    if bytes.len() > maximum {
        return Err(io::ErrorKind::InvalidData.into());
    }
    gnunet_tun_host::version(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(())
}
