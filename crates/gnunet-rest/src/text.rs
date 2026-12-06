//! GNUnet Base32 text for REST inputs and outputs. Typed key and capability
//! owners remain responsible for decoded tags and for erasing secret storage.
pub use gnunet_types::base32::{decode_canonical as decode, encode, encoded_len};
