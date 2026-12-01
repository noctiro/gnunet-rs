//! Official incremental SHA512 transcript and HMAC-SHA512, with no framing.
pub use gnunet_crypto::Hash512State;
/// Standard source HMAC-SHA512 over concatenated parts, with erased key pads.
/// The key is caller owned; no implicit tag truncation or wire fields are added.
#[must_use]
pub fn hmac512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    *gnunet_crypto::hmac512_parts(key, parts)
}
