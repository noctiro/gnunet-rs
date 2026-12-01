//! Scratch ownership for authenticated plaintext.
use zeroize::Zeroize;

pub(crate) struct Plaintext<'scratch>(&'scratch mut [u8]);

impl<'scratch> Plaintext<'scratch> {
    pub(crate) const fn new(bytes: &'scratch mut [u8]) -> Self {
        Self(bytes)
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        self.0
    }
}

impl Drop for Plaintext<'_> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
