//! Shared scratch for synchronous decrypt and record validation.

use crate::Error;
use alloc::vec::Vec;
use zeroize::Zeroize;

/// Retains capacity, but never plaintext, between resolver steps.
#[derive(Default)]
pub(super) struct Plaintext(Vec<u8>);

impl Plaintext {
    pub(super) fn with_buffer<T>(
        &mut self,
        len: usize,
        read: impl FnOnce(&mut [u8]) -> Result<T, Error>,
    ) -> Result<T, Error> {
        if len > self.0.len() {
            self.0
                .try_reserve_exact(len - self.0.len())
                .map_err(|_| Error::Capacity)?;
            self.0.resize(len, 0);
        }
        let buffer = Wipe(&mut self.0[..len]);
        read(buffer.0)
    }
}

struct Wipe<'a>(&'a mut [u8]);

impl Drop for Wipe<'_> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reuses_wiped_storage_after_success_and_refusal() -> Result<(), Error> {
        let mut scratch = Plaintext::default();
        let pointer = scratch.with_buffer(32, |bytes| {
            bytes.fill(0x22);
            Ok(bytes.as_ptr())
        })?;
        assert_eq!(
            scratch.with_buffer(8, |bytes| {
                assert_eq!(bytes.as_ptr(), pointer);
                assert_eq!(bytes, &[0; 8]);
                bytes.fill(0x33);
                Err::<(), _>(Error::Malformed)
            }),
            Err(Error::Malformed)
        );
        scratch.with_buffer(32, |bytes| {
            assert_eq!(bytes.as_ptr(), pointer);
            assert_eq!(bytes, &[0; 32]);
            Ok(())
        })
    }
}
