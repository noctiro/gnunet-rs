//! Borrow an already checked directory over its immutable owned bytes.

use super::*;

/// One exact selected page and its validated offsets. Keeping both together
/// allows repeated reads without rescanning or copying the original bytes.
pub struct CachedGraphPage {
    bytes: Zeroizing<Vec<u8>>,
    index: [ArchiveHistoryCell; u8::MAX as usize],
    count: usize,
    identity: GraphPageIdentity,
    room: Slot,
    accepted_through: u64,
    limits: Limits,
    next_deletion: Option<(u64, usize)>,
    messages_end: usize,
    epoch_count: u8,
    sessions_start: usize,
}

struct Readback<'a>(&'a [u8]);

impl CommittedGraphPageBytes for Readback<'_> {
    fn expose_committed_page(&self) -> &[u8] {
        self.0
    }
}

impl CachedGraphPage {
    /// Take ownership of the original bytes read by a trusted storage owner
    /// under the exact selected object ID.
    ///
    /// # Errors
    /// See [`CommittedGraphPage::open`].
    pub fn open(
        bytes: Zeroizing<Vec<u8>>,
        expected: GraphPageIdentity,
        limits: Limits,
    ) -> Result<Self, Error> {
        let mut index = [ArchiveHistoryCell::EMPTY; u8::MAX as usize];
        let readback = Readback(&bytes);
        let page = CommittedGraphPage::open(&readback, expected, limits, &mut index)?;
        let count = page.len();
        let room = page.room;
        let accepted_through = page.accepted_through;
        let next_deletion = page.next_deletion;
        let (messages_end, epoch_count, sessions_start) =
            (page.messages_end, page.epoch_count, page.sessions_start);
        Ok(Self {
            bytes,
            index,
            count,
            identity: expected,
            room,
            accepted_through,
            limits,
            next_deletion,
            messages_end,
            epoch_count,
            sessions_start,
        })
    }

    /// Lend the validated immutable page while the caller holds its selection.
    #[must_use]
    pub fn borrow(&self) -> CommittedGraphPage<'_, '_> {
        CommittedGraphPage {
            bytes: &self.bytes,
            index: &self.index[..self.count],
            identity: self.identity,
            room: self.room,
            accepted_through: self.accepted_through,
            limits: self.limits,
            next_deletion: self.next_deletion,
            messages_end: self.messages_end,
            epoch_count: self.epoch_count,
            sessions_start: self.sessions_start,
        }
    }
}

impl core::fmt::Debug for CachedGraphPage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CachedGraphPage")
            .field("rows", &self.count)
            .finish_non_exhaustive()
    }
}
