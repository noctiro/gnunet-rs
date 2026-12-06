//! Managed namespace keys, acknowledged publication and persistent update graphs.
//! Local bookkeeping adds no GNUnet messages and never replays weighted PUTs.
pub mod graph;
pub mod key;
mod publication;
pub use publication::{AcceptedPending, Failure, FailureCause, PublishedNamespace};

/// One namespace publication's signed fields and exact selected metadata.
/// A managed publication uses an optional update to distinguish an untracked
/// PUT from a graph entry with an empty update. Both encode empty wire updates.
pub struct Publication<'a, Update = &'a [u8]> {
    /// Namespace identifier to sign.
    pub identifier: &'a [u8],
    /// Update label, including whether it was selected for graph tracking.
    pub update: Update,
    /// Official FS target URI to sign.
    pub uri: gnunet_fs::Uri<'a>,
    /// Selected metadata serialization, or absence.
    pub metadata: Option<&'a gnunet_fs::metadata::Plan<'a>>,
}
