//! Trusted handoff from native checkpoint storage to Messenger recovery.

/// A committed archive loaded from the configured local Messenger store.
///
/// Implement only for an integrity-checked, namespace-qualified checkpoint
/// selected by the original storage owner. Network and IPC bytes do not
/// establish that provenance. Messenger validates the history separately.
pub trait CommittedArchive {
    /// The original nonzero generation selected by native recovery.
    fn generation(&self) -> u64;

    /// The sensitive checkpoint body, without its storage envelope.
    fn expose_committed(&self) -> &[u8];
}

/// Sequential readback of one namespace-qualified local Messenger checkpoint.
///
/// The storage owner supplies the original length and generation. It may
/// validate the bytes during readback, but must confirm integrity and the
/// original store before accepting the staged recovery.
#[cfg(feature = "alloc")]
pub trait ArchiveRead {
    /// The nonzero generation declared by the selected storage envelope.
    fn generation(&self) -> core::num::NonZeroU64;

    /// Number of unread body bytes.
    fn remaining(&self) -> usize;

    /// Fill the entire destination with the next bytes or return an error.
    fn read_exact(&mut self, out: &mut [u8]) -> Result<(), crate::Error>;
}
