//! Bound native sessions and derive the replay task ceiling they can create.

use gnunet_tcp_communicator_core::session::REPLAY_CAPACITY;
use gnunet_types::Error;
use std::num::NonZeroUsize;

const MAX_SESSIONS: usize = 4096;

#[derive(Clone, Copy)]
pub(crate) struct SessionLimit(NonZeroUsize);

impl SessionLimit {
    pub(crate) const MAX_REPLAY_ENTRIES: usize = MAX_SESSIONS * REPLAY_CAPACITY;

    pub(crate) fn new(sessions: usize) -> Result<Self, Error> {
        if sessions > MAX_SESSIONS {
            return Err(Error::Capacity);
        }
        NonZeroUsize::new(sessions).map(Self).ok_or(Error::Capacity)
    }

    pub(crate) fn get(self) -> usize {
        self.0.get()
    }

    pub(crate) fn replay_entries(self) -> usize {
        self.get() * REPLAY_CAPACITY
    }
}
