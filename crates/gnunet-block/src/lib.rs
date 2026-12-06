//! Source-pinned GNUnet BLOCK context and duplicate-group primitives.
//!
//! Caller buffers, time, entropy and plugin selection are explicit. The `alloc`
//! feature adds owned Bloom groups alongside the allocation-free interfaces.
#![no_std]
#![forbid(unsafe_code)]
#[cfg(feature = "alloc")]
extern crate alloc;

pub mod bloom;
#[cfg(feature = "plugins")]
pub mod callbacks;
#[cfg(feature = "dns")]
pub mod dns;
#[cfg(feature = "plugins")]
pub mod plugins;
/// Shared GNUnet PoW primitive with caller-owned work memory.
#[cfg(feature = "revocation")]
pub use gnunet_crypto::pow;
pub mod regex;
mod reply;
pub use reply::Reply;
#[cfg(feature = "revocation")]
pub mod revocation;
use gnunet_types::Error;
/// Explicit resource/malformed error shared by core and caller plugin implementations.
pub use gnunet_types::Error as ResourceError;
/// Official64-byte SHA-512 result.
pub type Hash = [u8; 64];
pub use gnunet_types::BlockType;
/// Exact `GNUNET_GenericReturnValue`, retaining NO versus SYSERR.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i32)]
pub enum ReturnValue {
    /// Unsupported operation or plugin-specific error.
    SysErr = -1,
    /// Negative result, distinct from unsupported.
    No = 0,
    /// OK and YES have the same official value.
    Yes = 1,
}
/// One operation-time UTC sample, in absolute microseconds.
pub trait Clock {
    /// Read UTC at the original validation point; `u64::MAX` means never.
    fn now(&mut self) -> u64;
}
impl<F: FnMut() -> u64> Clock for F {
    fn now(&mut self) -> u64 {
        self()
    }
}
/// Key extraction result, independent of validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyResult {
    /// Original callback status.
    pub status: ReturnValue,
    /// Bytes actually written, if any.
    pub key: Option<Hash>,
}

#[cfg(feature = "revocation")]
mod fields {
    use gnunet_types::Error;

    fn read<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], Error> {
        bytes
            .get(offset..)
            .and_then(<[u8]>::first_chunk)
            .copied()
            .ok_or(Error::Truncated)
    }

    pub(super) fn be32(bytes: &[u8], offset: usize) -> Result<u32, Error> {
        read(bytes, offset).map(u32::from_be_bytes)
    }

    pub(super) fn be64(bytes: &[u8], offset: usize) -> Result<u64, Error> {
        read(bytes, offset).map(u64::from_be_bytes)
    }
}

/// Official reply classification; block/signature checks are separate operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i32)]
pub enum ReplyEvaluation {
    /// No plugin owns the concrete block type.
    Unsupported = -1,
    /// Likely duplicate in the original group.
    Duplicate = 0,
    /// Valid but irrelevant to this query.
    Irrelevant = 1,
    /// Relevant; additional results may follow.
    More = 2,
    /// Last possible result.
    Last = 3,
}
/// Presence of the optional void mark-seen callback. The public C wrapper can
/// return only YES (callback ran) or SYSERR (callback absent) for a real group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MarkSeen {
    /// No mark-seen callback is installed.
    Unsupported,
    /// Callback completed; it has no independent C return code.
    Marked,
}
/// Rust replacement for a group's nullable callback vtable.
/// One concrete G fixes the merge callback family at compile time. Returning
/// false for has_merge preserves the source exception which retains bg2.
pub trait GroupState {
    /// Original block type metadata; Bloom merge does not require matching types.
    fn block_type(&self) -> BlockType;
    /// Whether serialization is implemented by this group.
    fn serialize_into(&self, output: &mut [u8]) -> Result<Option<usize>, Error>;
    /// Optional void mark-seen callback, with explicit absence.
    fn mark_seen(&mut self, hashes: &[Hash]) -> MarkSeen;
    /// Whether a merge callback is installed.
    fn has_merge(&self) -> bool;
    /// Merge with another group from the same callback family.
    fn merge_from(&mut self, other: &Self) -> Result<ReturnValue, Error>;
}
/// Explicit ownership outcome for merge's documented-but-exceptional bg2 lifetime.
#[derive(Debug)]
pub enum MergeOutcome<G> {
    /// bg2 was absent, or consumed even when merge returned NO.
    Consumed(ReturnValue),
    /// The left group had no callback: SYSERR and bg2 remains caller-owned.
    Unsupported(G),
}
/// Mirror block.c nullable merge and second-owner consumption rules.
pub fn group_merge<G: GroupState>(
    left: Option<&mut G>,
    right: Option<G>,
) -> Result<MergeOutcome<G>, Error> {
    let Some(right) = right else {
        return Ok(MergeOutcome::Consumed(ReturnValue::Yes));
    };
    let Some(left) = left else {
        drop(right);
        return Ok(MergeOutcome::Consumed(ReturnValue::Yes));
    };
    if !left.has_merge() {
        return Ok(MergeOutcome::Unsupported(right));
    }
    let result = left.merge_from(&right);
    drop(right);
    result.map(MergeOutcome::Consumed)
}
/// Serialization of a NULL group is NO and does not write caller output.
pub fn group_serialize<G: GroupState>(
    group: Option<&G>,
    output: &mut [u8],
) -> Result<Option<usize>, Error> {
    group.map_or(Ok(None), |g| g.serialize_into(output))
}
/// Marking a NULL group succeeds; absent mark callback on a real group is SYSERR.
pub fn group_set_seen<G: GroupState>(group: Option<&mut G>, hashes: &[Hash]) -> ReturnValue {
    group.map_or(ReturnValue::Yes, |g| match g.mark_seen(hashes) {
        MarkSeen::Unsupported => ReturnValue::SysErr,
        MarkSeen::Marked => ReturnValue::Yes,
    })
}

/// Release an optional caller-owned group; Rust Drop replaces its destroy callback.
pub fn group_destroy<G: GroupState>(group: Option<G>) {
    drop(group);
}
