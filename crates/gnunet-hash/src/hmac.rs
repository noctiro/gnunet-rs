//! HMAC over RustCrypto SHA-2 with erased key pads and keyed states.

use core::slice;
use sha2::{
    Digest, Sha512,
    digest::{
        Output,
        block_api::{Block, Buffer, BufferKindUser, CoreProxy, Eager, FixedOutputCore, UpdateCore},
    },
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

// RustCrypto's block and output sizes are associated types. Erase their bytes
// on every exit without requiring an optional trait on the array container.
struct SecretBytes<T: AsMut<[u8]>>(T);

impl<T: AsMut<[u8]>> Drop for SecretBytes<T> {
    fn drop(&mut self) {
        self.0.as_mut().zeroize();
    }
}

// Both pads end on a block boundary. Keep only the keyed cores between tags;
// RustCrypto supplies the streaming buffer and final padding for each message.
pub(crate) struct PreparedHmac<H: CoreProxy> {
    inner: H::Core,
    outer: H::Core,
}

impl<H> PreparedHmac<H>
where
    H: Digest + CoreProxy + ZeroizeOnDrop,
    H::Core: BufferKindUser<BufferKind = Eager> + FixedOutputCore + Default + Clone + ZeroizeOnDrop,
{
    pub(crate) fn new(key: &[u8]) -> Self {
        // hmac 0.13's padded key temporary has no drop erasure.
        let mut key_block = SecretBytes(Block::<H::Core>::default());
        let pad = &mut key_block.0;
        if key.len() > pad.len() {
            let hashed = SecretBytes(H::digest(key));
            pad[..hashed.0.len()].copy_from_slice(hashed.0.as_slice());
        } else {
            pad[..key.len()].copy_from_slice(key);
        }

        for byte in pad.iter_mut() {
            *byte ^= 0x36;
        }
        let mut inner = H::Core::default();
        inner.update_blocks(slice::from_ref(pad));

        for byte in pad.iter_mut() {
            *byte ^= 0x36 ^ 0x5c;
        }
        let mut outer = H::Core::default();
        outer.update_blocks(slice::from_ref(pad));
        Self { inner, outer }
    }

    pub(crate) fn tag<'a, const N: usize>(
        &self,
        parts: impl IntoIterator<Item = &'a [u8]>,
    ) -> Zeroizing<[u8; N]>
    where
        for<'tag> &'tag mut Output<H::Core>: From<&'tag mut [u8; N]>,
    {
        Self {
            inner: self.inner.clone(),
            outer: self.outer.clone(),
        }
        .into_tag(parts)
    }

    pub(crate) fn into_tag<'a, const N: usize>(
        mut self,
        parts: impl IntoIterator<Item = &'a [u8]>,
    ) -> Zeroizing<[u8; N]>
    where
        for<'tag> &'tag mut Output<H::Core>: From<&'tag mut [u8; N]>,
    {
        let mut buffer = Buffer::<H::Core>::default();
        for part in parts {
            buffer.digest_blocks(part, |blocks| self.inner.update_blocks(blocks));
        }
        let mut digest = SecretBytes(Output::<H::Core>::default());
        self.inner.finalize_fixed_core(&mut buffer, &mut digest.0);
        buffer.reset();
        buffer.digest_blocks(digest.0.as_slice(), |blocks| {
            self.outer.update_blocks(blocks)
        });
        drop(digest);
        let mut tag = Zeroizing::new([0; N]);
        self.outer
            .finalize_fixed_core(&mut buffer, (&mut *tag).into());
        tag
    }
}

/// Prepared HMAC-SHA512 key for multiple independent messages.
///
/// Its fixed storage is secret and erased on drop.
pub struct HmacSha512(PreparedHmac<Sha512>);

impl HmacSha512 {
    /// Precompute the inner and outer SHA-512 states for this key.
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        Self(PreparedHmac::new(key))
    }

    /// Compute a fresh tag over the ordered concatenation of the parts.
    #[must_use]
    pub fn tag(&self, parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
        self.0.tag(parts.iter().copied())
    }
}

/// Compute a standard HMAC-SHA512 tag over the ordered concatenation of the parts.
#[must_use]
pub fn hmac512_parts(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    PreparedHmac::<Sha512>::new(key).into_tag(parts.iter().copied())
}
