//! Sensitive fixed-capacity ownership for official Messenger IPC, bodies and records.
//! Room/member/history/epoch authorization and native service ownership remain separate.
#![no_std]
#![forbid(unsafe_code)]
mod buffer;
pub use buffer::SensitiveBuffer;
pub use gnunet_wire::official::messenger::{
    self as wire, Request, Response, SensitiveBytes, envelope,
};

/// Official Messenger room ports and signed-message framing over CADET.
pub mod carrier;

/// Official hash/signature/MAC/HPKE/AEAD operations over sealed original wire
/// views and explicit caller-owned keys, entropy and zeroizing storage.
pub mod crypto;
