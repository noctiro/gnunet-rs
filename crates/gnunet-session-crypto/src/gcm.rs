//! AES256-GCM with the official UDP communicator's nonce12 and full tag16.
//!
//! The existing AES backend supplies the block cipher; approved RustCrypto
//! GHASH supplies field arithmetic. This primitive accepts explicit AAD, while
//! the separate official UDP payload methods always supply empty AAD.
use crate::aead::Payload;
use aes::Aes256Enc;
use cipher::{BlockCipherEncrypt, InnerIvInit, KeyInit, StreamCipherSeekCore};
use ctr::{CtrCore, flavors::Ctr32BE};
use ghash::{GHash, universal_hash::UniversalHash};
use gnunet_types::Error;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Official AES256 key width.
pub const KEY_BYTES: usize = 32;
/// Official `AES_IV_SIZE = 96/8`, not16.
pub const NONCE_BYTES: usize = 12;
/// Official full GCM authentication tag width.
pub const TAG_BYTES: usize = 16;
/// NIST SP800-38D payload limit:2^32-2 blocks, including a partial final block.
pub const MAX_PLAINTEXT_BYTES: u64 = (1_u64 << 36) - 32;
/// Maximum whole-byte AAD whose bit length fits the64-bit GHASH length field.
pub const MAX_ASSOCIATED_BYTES: u64 = (1_u64 << 61) - 1;

/// Check logical byte counts without allocating/scanning an enormous buffer.
/// This is a standard primitive bound, not a claim of huge C-buffer execution.
pub fn validate_lengths(plaintext_len: u64, aad_len: u64) -> Result<(), Error> {
    if plaintext_len > MAX_PLAINTEXT_BYTES || aad_len > MAX_ASSOCIATED_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(())
}
pub(crate) fn preflight(plaintext_len: usize, aad_len: usize) -> Result<(), Error> {
    validate_lengths(
        u64::try_from(plaintext_len).map_err(|_| Error::Overflow)?,
        u64::try_from(aad_len).map_err(|_| Error::Overflow)?,
    )
}
/// Exclusive cipher and GHASH subkey owner. No Clone/Debug or key byte view.
/// AES member Drop erases the expanded key; the explicit H owner is Zeroizing.
/// Per-operation GHash owns Polyval, whose enabled zeroize Drop erases its state.
/// Dependency-internal conversion temporaries/registers are not covered by an
/// all-copies erasure promise; no post-drop memory inspection is performed.
pub struct Aes256Gcm {
    cipher: Aes256Enc,
    h: Zeroizing<[u8; 16]>,
}
impl Aes256Gcm {
    /// Import exactly one explicit key and erase this local input copy.
    /// Any other copies retained by the caller remain its responsibility.
    #[must_use]
    pub fn from_bytes(mut key: [u8; KEY_BYTES]) -> Self {
        let cipher = Aes256Enc::new((&key).into());
        key.zeroize();
        let mut h = Zeroizing::new([0; 16]);
        cipher.encrypt_block((&mut *h).into());
        Self { cipher, h }
    }
    /// Encrypt caller bytes in place and return a detached tag. Length refusal
    /// precedes all output mutation; nonce uniqueness belongs to the caller.
    pub fn seal(
        &self,
        nonce: &[u8; NONCE_BYTES],
        aad: &[u8],
        bytes: &mut [u8],
    ) -> Result<[u8; TAG_BYTES], Error> {
        self.seal_payload(nonce, aad, Payload::in_place(bytes))
    }

    /// Encrypt in place or directly into a disjoint destination and return a tag.
    /// Length refusal leaves the destination unchanged.
    pub fn seal_payload(
        &self,
        nonce: &[u8; NONCE_BYTES],
        aad: &[u8],
        mut payload: Payload<'_, '_>,
    ) -> Result<[u8; TAG_BYTES], Error> {
        preflight(payload.input().len(), aad.len())?;
        payload.apply(self.payload_counter(nonce));
        Ok(self.tag(nonce, aad, payload.into_output()))
    }
    /// Authenticate ciphertext before decryption. Invalid authentication erases
    /// the complete mutable range; resource refusal leaves it unchanged.
    pub fn open(
        &self,
        nonce: &[u8; NONCE_BYTES],
        aad: &[u8],
        bytes: &mut [u8],
        tag: &[u8; TAG_BYTES],
    ) -> Result<(), Error> {
        self.open_payload(nonce, aad, Payload::in_place(bytes), tag)
            .map(|_| ())
    }

    /// Authenticate ciphertext before writing plaintext to the destination.
    /// Authentication failure erases the destination; length refusal leaves it unchanged.
    pub fn open_payload<'output>(
        &self,
        nonce: &[u8; NONCE_BYTES],
        aad: &[u8],
        mut payload: Payload<'_, 'output>,
        tag: &[u8; TAG_BYTES],
    ) -> Result<&'output mut [u8], Error> {
        preflight(payload.input().len(), aad.len())?;
        let expected = self.tag(nonce, aad, payload.input());
        if !bool::from(expected.ct_eq(tag)) {
            payload.into_output().zeroize();
            return Err(Error::Authentication);
        }
        payload.apply(self.payload_counter(nonce));
        Ok(payload.into_output())
    }
    fn tag(&self, nonce: &[u8; NONCE_BYTES], aad: &[u8], ciphertext: &[u8]) -> [u8; TAG_BYTES] {
        let mut hash = GHash::new((&*self.h).into());
        hash.update_padded(aad);
        hash.update_padded(ciphertext);
        let mut lengths = [0_u8; 16];
        // preflight proved both byte-to-bit multiplications fit u64.
        lengths[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
        lengths[8..].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
        hash.update(&[lengths.into()]);
        let mut result = hash.finalize();
        let mut mask = Zeroizing::new(j0(nonce));
        self.cipher.encrypt_block((&mut *mask).into());
        for (byte, key) in result.iter_mut().zip(mask.iter()) {
            *byte ^= *key;
        }
        result.into()
    }

    fn payload_counter(&self, nonce: &[u8; NONCE_BYTES]) -> CtrCore<&Aes256Enc, Ctr32BE> {
        let mut ctr = CtrCore::inner_iv_init(&self.cipher, (&j0(nonce)).into());
        // Offset 0 is J0 (tag mask). Offsets 1 through 2^32-2 encrypt the
        // payload, so the last allowed block has counter u32::MAX.
        ctr.set_block_pos(1);
        ctr
    }
}
fn j0(nonce: &[u8; NONCE_BYTES]) -> [u8; 16] {
    let mut block = [0; 16];
    block[..NONCE_BYTES].copy_from_slice(nonce);
    block[15] = 1;
    block
}

#[cfg(test)]
mod nist_vectors;
#[cfg(test)]
mod tests;
