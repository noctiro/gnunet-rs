//! Actual caller-driven RPS SERVICE and subgroup CADET channel ownership.
//! No background task, private protocol, sampler-result frame or peer ACK.
#![forbid(unsafe_code)]
/// Native entropy and the portable RPS ranking and group-port algorithms.
pub mod ports {
    pub use gnunet_native::entropy::NativeEntropy as NativeRandom;
    pub use gnunet_rps::{HmacRank, main_group_hash, subgroup_hash};
}
/// Real bounded application sockets and shared native CADET reactor.
pub mod server;
