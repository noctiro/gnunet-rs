//! Borrowed authenticated payloads and detached ChaCha20-Poly1305 operations.

mod payload;
pub use payload::Payload;

#[cfg(feature = "aead")]
mod chacha;
#[cfg(feature = "aead")]
pub use chacha::*;
