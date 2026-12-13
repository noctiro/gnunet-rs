//! Allocation-free SHA-2, HMAC and key derivation used by GNUnet protocols.
#![no_std]
#![forbid(unsafe_code)]

mod crc32;
pub use crc32::{crc32_n, crc32_parts};
pub mod fingerprint;
mod hmac;
mod kdf;
#[cfg(test)]
mod tests;

pub use hmac::{HmacSha512, hmac512_parts};
pub use kdf::{HkdfSha256, hkdf_gnunet, hkdf256};
use sha2::{Digest, Sha256, Sha512};

/// SHA-256 with no hidden domain framing; callers supply canonical, domain-separated bytes.
#[must_use]
pub fn hash256(input: &[u8]) -> [u8; 32] {
    Sha256::digest(input).into()
}

/// Incremental standard SHA-256 with fixed storage and no hidden domain framing.
/// Cloning preserves a public hashing checkpoint; this type must not hold secret keys.
#[derive(Clone, Default)]
pub struct Hash256State(Sha256);
impl Hash256State {
    /// Start an empty SHA-256 message.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    /// Append the next canonical message bytes.
    pub fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }
    /// Consume this checkpoint and return its standard digest.
    #[must_use]
    pub fn finish(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

/// SHA-512 with no hidden domain framing; callers supply canonical, domain-separated bytes.
#[must_use]
pub fn hash512(input: &[u8]) -> [u8; 64] {
    Sha512::digest(input).into()
}

/// Incremental standard SHA-512 with fixed storage and no hidden domain framing.
/// Cloning retains a public hashing checkpoint, never a secret-key capability.
#[derive(Clone, Default)]
pub struct Hash512State(Sha512);
impl Hash512State {
    /// Start an empty standard SHA-512 message.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    /// Append the next exact message bytes without buffering the complete input.
    pub fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }
    /// Consume this checkpoint and return its standard digest.
    #[must_use]
    pub fn finish(self) -> [u8; 64] {
        self.0.finalize().into()
    }
}

/// SHA-256 over ordered, concatenated slices, avoiding an intermediate allocation.
#[must_use]
pub fn hash256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

/// SHA-512 over ordered, concatenated slices, avoiding an intermediate allocation.
#[must_use]
pub fn hash512_parts(parts: &[&[u8]]) -> [u8; 64] {
    let mut hash = Sha512::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}
