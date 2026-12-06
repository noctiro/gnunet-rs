//! Peer Ed25519 seed keys and exact GNUnet signature-purpose regions.
//!
//! Reference: GNUnet v0.29.1 `src/lib/util/crypto_ecc.c`, functions
//! `GNUNET_CRYPTO_eddsa_key_get_public`, `GNUNET_CRYPTO_eddsa_sign_` and
//! `GNUNET_CRYPTO_eddsa_verify_`. These use ordinary Ed25519 over the entire
//! region beginning at `GNUNET_CRYPTO_SignaturePurpose`, not Ed25519ph or a
//! separately hashed/private envelope. Signature validity alone does not grant
//! a contact, service capability, lifetime or protocol authorization.
#![no_std]
#![forbid(unsafe_code)]

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use gnunet_types::{Entropy, Error, SIGNATURE_PURPOSE_LEN, SignaturePurpose};
use zeroize::{Zeroize, Zeroizing};

/// An owner-held 32-byte peer Ed25519 seed, erased on drop.
///
/// No cloning, debug formatting, serialization or seed export is provided.
/// `ed25519-dalek`'s workspace `zeroize` feature erases its secret on drop.
///
/// ```compile_fail,E0599
/// let key = gnunet_eddsa::EddsaPrivateKey::from_seed([0; 32]);
/// let _copy = key.clone();
/// ```
///
/// ```compile_fail,E0277
/// let key = gnunet_eddsa::EddsaPrivateKey::from_seed([0; 32]);
/// let _printed = format!("{key:?}");
/// ```
pub struct EddsaPrivateKey(SigningKey);

impl EddsaPrivateKey {
    /// Derive an official peer key from a persisted Ed25519 seed.
    ///
    /// This function erases its local input copy. The caller must erase any
    /// separately retained seed bytes and control access to persistent storage.
    #[must_use]
    pub fn from_seed(mut seed: [u8; 32]) -> Self {
        let key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Self(key)
    }

    /// Generate an unclamped Ed25519 seed from caller-supplied fresh entropy.
    /// All temporary seed bytes are erased on success and on entropy failure.
    pub fn generate(entropy: &mut impl Entropy) -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0; 32]);
        fill_seed(entropy, &mut seed)?;
        Ok(Self(SigningKey::from_bytes(&seed)))
    }

    /// Derive the 32 public identity bytes; this does not authenticate a peer.
    #[must_use]
    pub fn public_key(&self) -> EddsaPublicKey {
        EddsaPublicKey(self.0.verifying_key().to_bytes())
    }

    /// Sign arbitrary bytes without a GNUnet purpose header, as required by
    /// the active REST `/sign` raw EdDSA contract. The caller must authorize
    /// this raw-signing operation and choose exactly which bytes may be signed.
    /// This signature alone grants no protocol-purpose or identity authority.
    #[must_use]
    pub fn sign_raw(&self, bytes: &[u8]) -> EddsaSignature {
        EddsaSignature(self.0.sign(bytes).to_bytes())
    }

    /// Sign exactly one complete, expected-purpose GNUnet signed region.
    ///
    /// Its eight-byte header must advertise exactly `signed_region.len()`;
    /// truncated prefixes, trailing data and purpose mismatches are rejected.
    /// The protocol owner chooses and authorizes `expected_purpose`.
    pub fn sign(
        &self,
        expected_purpose: u32,
        signed_region: &[u8],
    ) -> Result<EddsaSignature, Error> {
        validate_region(expected_purpose, signed_region)?;
        Ok(EddsaSignature(self.0.sign(signed_region).to_bytes()))
    }
}

/// Unauthenticated public Ed25519 identity bytes, not an admitted peer contact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EddsaPublicKey([u8; 32]);

impl EddsaPublicKey {
    /// Retain untrusted wire bytes. Curve/signature validation occurs in `verify`.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the exact official public-key representation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Check the canonical nonzero prime-order point used by a provisioned
    /// GNUnet peer identity. This checks the key, without authenticating an owner.
    pub fn validate_peer(self) -> Result<(), Error> {
        let key = self.verifying_key()?;
        if key.is_weak() || !key.to_edwards().is_torsion_free() {
            return Err(Error::Authentication);
        }
        Ok(())
    }

    /// Verify an expected-purpose region and its ordinary Ed25519 signature.
    ///
    /// Requires exact signed size, canonical public-key/R/S encodings and
    /// rejects small-order keys/R. Service-specific identity binding, expiry,
    /// authorization and replay checks remain the protocol owner's work.
    pub fn verify(
        self,
        expected_purpose: u32,
        signed_region: &[u8],
        signature: &EddsaSignature,
    ) -> Result<(), Error> {
        validate_region(expected_purpose, signed_region)?;
        self.verify_message(signed_region, signature)
    }

    /// Verify a raw Ed25519 message for a protocol that defines its own framing.
    /// The caller supplies the exact signed bytes and validates protocol claims.
    /// Key and signature encodings must be canonical. Small-order points are refused.
    pub fn verify_message(self, message: &[u8], signature: &EddsaSignature) -> Result<(), Error> {
        self.verifying_key()?
            .verify_strict(message, &ed25519_dalek::Signature::from_bytes(&signature.0))
            .map_err(|_| Error::Authentication)
    }

    fn verifying_key(self) -> Result<VerifyingKey, Error> {
        let key = VerifyingKey::from_bytes(&self.0).map_err(|_| Error::Authentication)?;
        if key.to_edwards().compress().to_bytes() != self.0 {
            return Err(Error::Authentication);
        }
        Ok(key)
    }
}

/// Unverified 64-byte Ed25519 signature in the official wire representation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EddsaSignature([u8; 64]);

impl EddsaSignature {
    /// Retain untrusted signature bytes without giving them authority.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// Borrow the exact signature bytes for an official message or record.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

fn validate_region(expected_purpose: u32, signed_region: &[u8]) -> Result<(), Error> {
    let prefix = signed_region
        .get(..SIGNATURE_PURPOSE_LEN)
        .ok_or(Error::Truncated)?;
    let header = SignaturePurpose::decode(prefix)?;
    header.validate_signed_size(signed_region.len())?;
    if header.purpose() != expected_purpose {
        return Err(Error::Authentication);
    }
    Ok(())
}

fn fill_seed(entropy: &mut impl Entropy, output: &mut [u8; 32]) -> Result<(), Error> {
    if entropy.fill(output).is_err() {
        output.zeroize();
        return Err(Error::Entropy);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
