//! Native local FS block storage and streaming file/directory operations.
//! Protocol artifacts and authenticated tree ownership remain in gnunet-fs;
//! this adapter supplies blocking filesystem I/O for a host worker or CLI.
#![cfg(any(unix, windows))]
#![forbid(unsafe_code)]

mod directory;
#[cfg(feature = "service")]
pub mod durable;
mod error;
/// Bounded local metadata and keyword extraction with no network runtime.
#[cfg(feature = "extraction")]
pub mod extraction;
mod files;
#[cfg(feature = "server")]
pub mod index;
mod input;
/// Original-handle source roots and bounded enumeration, independent of services.
pub mod input_tree;
#[cfg(feature = "service")]
pub mod ipc;
#[cfg(all(feature = "network", feature = "extraction"))]
pub mod jobs;
#[cfg(feature = "service")]
mod keyword_list;
#[cfg(feature = "service")]
pub use keyword_list::{KeywordLabel, OwnedKeywords};
#[cfg(all(test, any(feature = "network", feature = "server")))]
#[path = "../tests/support/local_peer.rs"]
mod local_peer;
#[cfg(feature = "network")]
pub mod namespace;
#[cfg(feature = "service")]
pub mod network;
mod output;
#[cfg(feature = "network")]
mod payload;
#[cfg(feature = "service")]
pub mod probe_task;
#[cfg(feature = "network")]
pub mod publication;
#[cfg(feature = "service")]
mod record;
#[cfg(all(feature = "network", feature = "extraction"))]
pub mod unindex_task;

/// Optional bounded directory-change coordinator using actual FS publication tasks.
#[cfg(feature = "auto-share")]
pub mod auto_share;
#[cfg(feature = "service")]
pub mod search;
#[cfg(feature = "server")]
pub mod server;
mod store;
#[cfg(feature = "service")]
mod time_limit;
#[cfg(feature = "network")]
mod tree;
pub use error::{Error, Result};
pub use files::{Buffers, Control, Limits, Progress, Published, ReadFile, open_input};
use gnunet_fs::content::{EncodedNode, NodeRef};
pub use gnunet_native::DirectorySync;
pub use gnunet_native::filesystem::{FileIdentity, FileIdentityParts};
#[cfg(feature = "service")]
pub use output::IncompleteOutput;
pub use output::{
    ArtifactFailure, ArtifactReport, ArtifactUpdate, CommitStage, DirectoryStage,
    OWNER_MARKER_NAME, ObservedFailure, OutputBinding, OutputDir, OwnedDirectoryFailure,
    RevalidateFailure, RevalidateStage, RevalidatedFile, RevalidationWork,
};
#[cfg(feature = "service")]
pub use output::{RevalidateRangeFailure, RevalidatedRange};
pub use store::{Insert, Repository, Retention};
#[cfg(feature = "network")]
pub use tree::{TreeBudget, TreeError, TreeLimits};

/// Block retrieval port. Returned bytes remain untrusted until the file reader
/// authenticates their actual size, query, AEAD tag and plaintext hash.
pub trait BlockSource {
    /// Copy one exact requested ciphertext block into caller storage.
    fn read_block(&mut self, request: NodeRef, output: &mut [u8]) -> Result<usize>;
}
/// Local/network storage boundary for actual encoded GNUnet blocks.
pub trait BlockSink {
    /// Retain this real encoded block; success reports its storage disposition.
    fn insert_block(&mut self, encoded: EncodedNode<'_>) -> Result<Insert>;
}
pub(crate) fn resize<T: Clone>(buffer: &mut Vec<T>, length: usize, fill: T) -> Result<()> {
    buffer
        .try_reserve_exact(length.saturating_sub(buffer.len()))
        .map_err(|_| Error::Limit)?;
    buffer.resize(length, fill);
    Ok(())
}
