//! Original callback rows that hold their session slot until settlement.
use super::{
    Error, Key,
    sessions::{Edit, Sessions},
};
use gnunet_resources::try_reserve_bounded_deque;
use std::{collections::VecDeque, ops::Deref};

pub(super) trait Callback {
    fn session_key(&self) -> Key;
}

pub(super) struct Callbacks<T>(VecDeque<T>);

impl<T> Callbacks<T> {
    pub(super) fn new() -> Self {
        Self(VecDeque::new())
    }

    pub(super) fn reserve(&mut self, limit: usize) -> Result<Vacancy<'_, T>, Error> {
        try_reserve_bounded_deque(&mut self.0, limit, 1)?;
        Ok(Vacancy(&mut self.0))
    }
}

impl<T: Callback> Callbacks<T> {
    // Consuming the callback and making its original session eligible for
    // retirement are one operation. Keep the edit open for any core result.
    pub(super) fn settle<'s, 'a>(
        &mut self,
        index: usize,
        peers: &'s mut Sessions<'a>,
    ) -> Result<(T, Edit<'s, 'a>), Error> {
        let row = self.0.remove(index).ok_or(Error::Stale)?;
        let mut peer = peers.get_mut(row.session_key())?;
        peer.release_callback()?;
        Ok((row, peer))
    }
}

impl<T> Deref for Callbacks<T> {
    type Target = VecDeque<T>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Storage reserved before an original external request can be queued.
pub(super) struct Vacancy<'q, T>(&'q mut VecDeque<T>);

impl<T: Callback> Vacancy<'_, T> {
    pub(super) fn admit(self, peer: &mut Edit<'_, '_>, row: T) {
        debug_assert_eq!(row.session_key(), peer.key());
        self.0.push_back(row);
        peer.retain_callback();
    }
}
