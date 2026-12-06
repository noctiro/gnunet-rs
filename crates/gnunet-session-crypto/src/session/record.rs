//! CAKE sequence protection and reusable application-record keys.

use crate::{
    Prk,
    aead::{self, Payload},
};
use chacha20::{ChaChaCore, R20, variants::Ietf};
use cipher::{KeyIvInit, StreamCipherCore};
use gnunet_hash::HkdfSha256;
use gnunet_types::Error;
use zeroize::Zeroizing;

const SEQUENCE_INFO: &[&[u8]] = &[b"cake10", b"sn"];

/// An owner-held cipher key and its per-message nonce.
pub struct AeadMaterial {
    key: Zeroizing<[u8; 32]>,
    nonce: [u8; 24],
}

impl AeadMaterial {
    fn derive(expand: &HkdfSha256, seq: u64) -> Result<Self, Error> {
        let mut key = Zeroizing::new([0; 32]);
        let mut nonce = [0; 24];
        expand.expand(&[b"cake10", b"key"], key.as_mut())?;
        expand.expand(&[b"cake10", b"iv"], &mut nonce)?;
        xor_sequence(&mut nonce[16..], seq);
        Ok(Self { key, nonce })
    }

    /// Per-record nonce after the source-exact BE64 sequence XOR.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; 24] {
        &self.nonce
    }

    #[cfg(all(
        test,
        feature = "cake",
        feature = "exchange",
        feature = "tcp",
        feature = "udp"
    ))]
    pub(crate) fn test_key(&self) -> &[u8; 32] {
        &self.key
    }

    /// Write ciphertext to the payload destination and return the detached tag.
    pub fn seal(&self, aad: &[u8], payload: Payload<'_, '_>) -> Result<[u8; 16], Error> {
        aead::seal_xchacha(&self.key, &self.nonce, aad, payload)
    }

    /// Verify before releasing plaintext; authentication failure erases the destination.
    pub fn open<'output>(
        &self,
        aad: &[u8],
        payload: Payload<'_, 'output>,
        tag: &[u8; 16],
    ) -> Result<&'output [u8], Error> {
        Ok(aead::open_xchacha(
            &self.key,
            &self.nonce,
            aad,
            payload,
            tag,
        )?)
    }
}

/// Derive key and nonce, then XOR sequence BE64 into the last eight nonce bytes.
/// Callers must enforce official epochs, monotonic sequence and replay policy.
pub fn record_material(traffic: &Prk, seq: u64) -> Result<AeadMaterial, Error> {
    AeadMaterial::derive(&traffic.prepare(), seq)
}

/// Expand the independent CAKE record sequence-number protection bytes.
pub fn sequence_protection(secret: &Prk, output: &mut [u8]) -> Result<(), Error> {
    secret.expand(SEQUENCE_INFO, output)
}

fn sequence_key(expand: &HkdfSha256) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut key = Zeroizing::new([0; 32]);
    expand.expand(SEQUENCE_INFO, key.as_mut())?;
    Ok(key)
}

fn mask_sequence(key: &[u8; 32], tag: &[u8; 16], sequence: &[u8; 8]) -> [u8; 8] {
    let mut nonce = [0; 12];
    nonce.copy_from_slice(&tag[4..]);
    let mut core = ChaChaCore::<R20, Ietf>::new(key.into(), (&nonce).into());
    core.set_block_pos(u32::from_be_bytes([tag[0], tag[1], tag[2], tag[3]]));
    let mut mask = Zeroizing::new([0; 64]);
    core.write_keystream_block((&mut *mask).into());
    let mut out = *sequence;
    for (byte, mask) in out.iter_mut().zip(mask.iter()) {
        *byte ^= *mask;
    }
    out
}

fn xor_sequence(nonce: &mut [u8], sequence: u64) {
    for (byte, part) in nonce.iter_mut().zip(sequence.to_be_bytes()) {
        *byte ^= part;
    }
}

/// Apply the CAKE sequence-number mask to eight wire bytes in either direction.
/// The tag's first four bytes select a BE32 ChaCha block counter, and its last
/// twelve bytes form the nonce. The result grants no authentication authority.
pub fn protect_sequence(
    traffic: &Prk,
    tag: &[u8; 16],
    sequence: &[u8; 8],
) -> Result<[u8; 8], Error> {
    let key = sequence_key(&traffic.prepare())?;
    Ok(mask_sequence(&key, tag, sequence))
}

/// Reusable record protection for one CAKE traffic secret, erased on drop.
/// Store it with the original epoch. Nonce uniqueness and replay policy are
/// the session owner's responsibility.
pub struct RecordKeys {
    subkey: Zeroizing<[u8; 32]>,
    nonce_tail: Zeroizing<[u8; 8]>,
    sequence: Zeroizing<[u8; 32]>,
}

impl RecordKeys {
    /// Expand the traffic key, base nonce and sequence key once.
    ///
    /// # Errors
    /// Returns any failure from the source HKDF expansion.
    pub fn derive(traffic: &Prk) -> Result<Self, Error> {
        let expand = traffic.prepare();
        Self::with_sequence_key(&expand, sequence_key(&expand)?)
    }

    /// Unmask the sequence and let the caller reject it before preparing AEAD.
    /// A successful sequence check grants no authentication or replay authority.
    ///
    /// # Errors
    /// Propagates HKDF or sequence check failure without changing any ciphertext.
    pub fn derive_for_open(
        traffic: &Prk,
        tag: &[u8; 16],
        protected: &[u8; 8],
        check: impl FnOnce(u64) -> Result<(), Error>,
    ) -> Result<(Self, u64), Error> {
        let expand = traffic.prepare();
        let key = sequence_key(&expand)?;
        let sequence = u64::from_be_bytes(mask_sequence(&key, tag, protected));
        check(sequence)?;
        Ok((Self::with_sequence_key(&expand, key)?, sequence))
    }

    fn with_sequence_key(
        expand: &HkdfSha256,
        sequence: Zeroizing<[u8; 32]>,
    ) -> Result<Self, Error> {
        let material = AeadMaterial::derive(expand, 0)?;
        // CAKE XORs the record sequence into only the final eight nonce bytes.
        // XChaCha's HChaCha subkey depends on the unchanged first sixteen.
        let (subkey, nonce) = aead::subkey_nonce(&material.key, material.nonce());
        let mut nonce_tail = Zeroizing::new([0; 8]);
        nonce_tail.copy_from_slice(&nonce[4..]);
        Ok(Self {
            subkey,
            nonce_tail,
            sequence,
        })
    }

    fn nonce(&self, sequence: u64) -> Zeroizing<[u8; 12]> {
        let mut nonce = Zeroizing::new([0; 12]);
        nonce[4..].copy_from_slice(self.nonce_tail.as_ref());
        xor_sequence(&mut nonce[4..], sequence);
        nonce
    }

    /// Unmask a proposed sequence from the unauthenticated record header.
    #[must_use]
    pub fn sequence_number(&self, tag: &[u8; 16], protected: &[u8; 8]) -> u64 {
        u64::from_be_bytes(mask_sequence(&self.sequence, tag, protected))
    }

    /// Encrypt with official empty AAD; return the tag and masked sequence.
    ///
    /// # Errors
    /// If the payload exceeds the AEAD size limit, it is left unchanged.
    pub fn seal(
        &self,
        sequence: u64,
        payload: Payload<'_, '_>,
    ) -> Result<([u8; 16], [u8; 8]), Error> {
        let tag = aead::seal(&self.subkey, &self.nonce(sequence), &[], payload)?;
        Ok((
            tag,
            mask_sequence(&self.sequence, &tag, &sequence.to_be_bytes()),
        ))
    }

    /// Authenticate the sequence and decrypt with official empty AAD.
    /// Use the sequence recovered by [`Self::sequence_number`] or [`Self::derive_for_open`].
    ///
    /// # Errors
    /// Authentication failure erases the destination. Size refusal leaves it unchanged.
    pub fn open<'output>(
        &self,
        sequence: u64,
        payload: Payload<'_, 'output>,
        tag: &[u8; 16],
    ) -> Result<&'output [u8], Error> {
        Ok(aead::open(
            &self.subkey,
            &self.nonce(sequence),
            &[],
            payload,
            tag,
        )?)
    }
}

/// Protect one CAKE record with empty AAD, returning the tag and masked sequence.
/// The caller owns epoch, sequence and rekey policy.
pub fn seal_record(
    traffic: &Prk,
    sequence: u64,
    bytes: &mut [u8],
) -> Result<([u8; 16], [u8; 8]), Error> {
    RecordKeys::derive(traffic)?.seal(sequence, Payload::in_place(bytes))
}

/// Unmask the sequence, authenticate, then return the authenticated sequence.
/// Failed authentication erases the mutable range; no replay window is committed.
pub fn open_record(
    traffic: &Prk,
    tag: &[u8; 16],
    protected_sequence: &[u8; 8],
    bytes: &mut [u8],
) -> Result<u64, Error> {
    let keys = RecordKeys::derive(traffic)?;
    let sequence = keys.sequence_number(tag, protected_sequence);
    keys.open(sequence, Payload::in_place(bytes), tag)
        .map(|_| sequence)
}
