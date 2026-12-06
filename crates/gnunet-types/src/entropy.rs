use crate::Error;

/// Fallible cryptographic entropy supplied by the caller.
///
/// Implementations must fill the entire buffer on success. On failure, callers
/// erase any partial output before propagating the error.
pub trait Entropy {
    /// Fill `output` with fresh cryptographic random bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the provider cannot fill the entire buffer.
    fn fill(&mut self, output: &mut [u8]) -> Result<(), Error>;
}
