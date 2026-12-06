//! GNUnet RPS: bounded Brahms gossip and client min-wise sampling.
//!
//! Transport authenticates the peer and subgroup. This core never treats a
//! local write as a remote liveliness proof, nor manufactures a peer ACK.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "crypto")]
mod crypto;
#[cfg(feature = "alloc")]
mod sampler;
#[cfg(feature = "alloc")]
mod service;
#[cfg(feature = "alloc")]
pub use sampler::{ClientSampler, SampleInfo, Sampler};
#[cfg(feature = "alloc")]
pub use service::{
    Action, Client, Completion, Config, Effect, EffectId, GroupId, Instance, Limits, PeerOutput,
    Retirement, RetirementCursor, Service, Terminal,
};

/// Authenticated GNUnet EdDSA peer identity, never a hostname.
pub type Peer = [u8; 32];
/// The 64-byte CADET port for the main group or a shared subgroup.
pub type Group = [u8; 64];

#[cfg(feature = "crypto")]
pub use crypto::{HmacRank, main_group_hash, subgroup_hash};
pub use gnunet_types::Entropy as Random;

/// Independent keyed min-wise ranking for a peer observation.
pub trait Rank {
    /// Return HMAC-SHA512(key, peer). A failure grants no sampler update.
    fn rank(&mut self, key: &[u8; 64], peer: &Peer) -> Result<[u8; 64], gnunet_types::Error>;
}
