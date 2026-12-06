//! Buffer bounds shared by Apple flow admission and the native provider.
use std::io;

/// Native backing ceiling for a DNS datagram.
///
/// An IPC consumer may have a smaller envelope and supplies its own read bound.
pub(crate) const MAX_DATAGRAM_BYTES: usize = u16::MAX as usize;
/// Maximum copied bytes in one Apple application TCP read delivery or write.
pub const MAX_TCP_CHUNK_BYTES: usize = 1024 * 1024;
/// Finite per-read admission bounds, checked before starting the native read.
#[derive(Clone, Copy, Debug)]
pub struct ReadLimits {
    /// Maximum copied datagrams in a single completion, between 1 and 1024.
    pub datagrams: usize,
    /// Maximum bytes in one DNS datagram, at most 65,535.
    pub datagram_bytes: usize,
    /// Maximum total retained DNS byte-buffer capacity in the completion.
    pub batch_bytes: usize,
}
impl ReadLimits {
    /// Check the callback buffer and datagram bounds without starting a read.
    ///
    /// # Errors
    /// Returns invalid input for unrepresentable native read bounds.
    pub fn validate(self) -> io::Result<Self> {
        if self.datagrams == 0
            || self.datagram_bytes == 0
            || self.datagram_bytes > MAX_DATAGRAM_BYTES
            || self.batch_bytes < self.datagram_bytes
            || self.datagrams > 1024
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid native DNS read bounds",
            ));
        }
        Ok(self)
    }
}
