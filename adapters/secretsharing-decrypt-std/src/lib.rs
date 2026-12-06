//! GNUnet decryption requests (781), authenticated with the configured raw peer key.
//! Single-participant shares can complete locally; larger rosters use CONSENSUS.
#![forbid(unsafe_code)]
mod owner;
mod types;
pub use gnunet_service_runtime::clock::Bounds;
pub use gnunet_wire::official::secretsharing::IndexOrder;
pub use owner::Decrypt;
pub use types::*;
