//! Bounded native tree construction shared by immediate and staged publication.

mod directory;
mod frame;
mod metadata;

pub(crate) use directory::DirectoryWorkspace;
pub(crate) use frame::{Frame, Ledger, ParentEntry, add_u64, add_usize, chk_record_bound, frame};
#[cfg(feature = "extraction")]
pub(crate) use metadata::MetadataSlot;
pub(crate) use metadata::{MetadataBody, compact_metadata, metadata, metadata_limits};

use crate::input_tree::SourceError;
use gnunet_fs::{directory as dir, metadata as md};
use gnunet_types::Error as ProtocolError;
use std::fmt;

/// Per-object and cumulative limits for one tree traversal.
#[derive(Clone, Copy, Debug)]
pub struct TreeLimits {
    /// Maximum relative component depth. The root itself has depth zero.
    pub max_depth: usize,
    /// Total file/directory entries, excluding the selected root.
    pub max_entries: u64,
    /// Maximum immediate children retained for any one directory.
    pub max_children: usize,
    /// Maximum encoded bytes in one basename.
    pub max_name_bytes: usize,
    /// Maximum complete root-relative Unix path bytes.
    pub max_path_bytes: usize,
    /// Name bytes retained across the entire live DFS stack.
    pub max_retained_name_bytes: usize,
    /// Maximum size of one metadata artifact.
    pub max_metadata_bytes: usize,
    /// Maximum wire size of one directory record, including metadata.
    pub max_record_bytes: usize,
    /// Maximum metadata bytes across the live traversal stack.
    pub max_retained_metadata_bytes: usize,
    /// Maximum sum of record size bounds across the live traversal stack.
    pub max_retained_record_bytes: usize,
    /// Maximum total metadata work across all directories.
    pub max_total_metadata_bytes: u64,
    /// Maximum total record size budget across all directories.
    pub max_total_record_bytes: u64,
    /// Total regular-file plaintext bytes.
    pub max_file_bytes: u64,
    /// Maximum sum of actual generated directory extents.
    pub max_directory_bytes: u64,
    /// Maximum one generated directory artifact, including official padding.
    pub max_directory_extent: u64,
    /// Total computed ciphertext bytes, including indexed leaves whose real
    /// stored payload is instead an official type6 descriptor.
    pub max_encoded_bytes: u128,
    /// Total actual DATASTORE payload bytes, including each 72-byte type6 leaf.
    pub max_stored_bytes: u128,
}
impl Default for TreeLimits {
    fn default() -> Self {
        let source = crate::input_tree::Limits::default();
        Self {
            max_depth: source.max_depth,
            max_entries: source.max_entries,
            max_children: source.max_children,
            max_name_bytes: source.max_name_bytes,
            max_path_bytes: source.max_path_bytes,
            max_retained_name_bytes: source.max_retained_name_bytes,
            max_metadata_bytes: 64 * 1024,
            max_record_bytes: 128 * 1024,
            max_retained_metadata_bytes: 16 * 1024 * 1024,
            max_retained_record_bytes: 32 * 1024 * 1024,
            max_total_metadata_bytes: 128 * 1024 * 1024,
            max_total_record_bytes: 256 * 1024 * 1024,
            max_file_bytes: 256 * 1024 * 1024 * 1024,
            max_directory_bytes: 256 * 1024 * 1024,
            max_directory_extent: 64 * 1024 * 1024,
            max_encoded_bytes: 512 * 1024 * 1024 * 1024,
            max_stored_bytes: 512 * 1024 * 1024 * 1024,
        }
    }
}

/// Exact global budget class which refused additional work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TreeBudget {
    /// Relative component depth.
    Depth,
    /// Total discovered entries.
    Entries,
    /// Retained names or one relative path.
    Path,
    /// Metadata artifact, retained or cumulative metadata bytes.
    Metadata,
    /// Record artifact, retained or cumulative record bytes.
    Records,
    /// Whole-operation regular-file plaintext.
    FileBytes,
    /// Whole-operation generated directory extents.
    DirectoryBytes,
    /// Per-object or whole-operation encoded payload bytes.
    EncodedBytes,
    /// Actual DATASTORE payload bytes, including indexed descriptors.
    StoredBytes,
}
/// Failure constructing a native tree artifact before transfer.
#[derive(Debug)]
pub enum TreeError {
    /// Descriptor, path, type or source change refusal.
    Source(SourceError),
    /// Directory artifact or placement refusal.
    Directory(dir::Error),
    /// Metadata encoding refusal.
    Metadata(md::Error),
    /// Capacity, counter or representation refusal.
    Protocol(ProtocolError),
    /// Explicit resource bound refused further work.
    Limit(TreeBudget),
}

impl fmt::Display for TreeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source(e) => e.fmt(f),
            Self::Directory(e) => e.fmt(f),
            Self::Metadata(e) => e.fmt(f),
            Self::Protocol(e) => e.fmt(f),
            Self::Limit(b) => write!(f, "FS tree publication exceeds {b:?} limit"),
        }
    }
}

impl std::error::Error for TreeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Source(e) => Some(e),
            Self::Directory(e) => Some(e),
            Self::Metadata(e) => Some(e),
            Self::Protocol(e) => Some(e),
            Self::Limit(_) => None,
        }
    }
}

impl From<SourceError> for TreeError {
    fn from(e: SourceError) -> Self {
        Self::Source(e)
    }
}

impl From<dir::Error> for TreeError {
    fn from(e: dir::Error) -> Self {
        Self::Directory(e)
    }
}

impl From<md::Error> for TreeError {
    fn from(e: md::Error) -> Self {
        Self::Metadata(e)
    }
}

impl From<ProtocolError> for TreeError {
    fn from(e: ProtocolError) -> Self {
        Self::Protocol(e)
    }
}
