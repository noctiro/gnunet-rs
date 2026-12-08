//! Domain output FIFO with one temporary prefix for an oversized teardown.

use super::Output;
use alloc::collections::VecDeque;
use gnunet_types::Error;

pub(super) struct Outputs {
    ordinary: VecDeque<Output>,
    teardown: Option<VecDeque<Output>>,
    limit: usize,
}

impl Outputs {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        let mut ordinary = VecDeque::new();
        ordinary
            .try_reserve_exact(limit)
            .map_err(|_| Error::Capacity)?;
        Ok(Self {
            ordinary,
            teardown: None,
            limit,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.ordinary.len() + self.teardown.as_ref().map_or(0, VecDeque::len)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.teardown.is_none() && self.ordinary.is_empty()
    }

    pub(super) fn room(&self, needed: usize) -> bool {
        self.room_within(needed, self.limit)
    }

    pub(super) fn room_within(&self, needed: usize, limit: usize) -> bool {
        needed <= limit.min(self.limit).saturating_sub(self.len())
    }

    pub(super) fn teardown_room(&self, needed: usize) -> bool {
        needed == 0 || self.room(needed) || self.is_empty()
    }

    pub(super) fn push_back(&mut self, output: Output) {
        debug_assert!(self.room(1));
        self.ordinary.push_back(output);
    }

    pub(super) fn extend(&mut self, outputs: impl IntoIterator<Item = Output>) {
        for output in outputs {
            self.push_back(output);
        }
    }

    // A teardown returns debt from several bounded pools. It may exceed the
    // ordinary limit once, when idle, without growing the ordinary allocation.
    pub(super) fn commit_teardown(&mut self, outputs: VecDeque<Output>) {
        debug_assert!(self.teardown_room(outputs.len()));
        if outputs.len() > self.limit {
            self.teardown = Some(outputs);
        } else {
            self.extend(outputs);
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &Output> {
        self.teardown.iter().flatten().chain(&self.ordinary)
    }

    pub(super) fn retain(&mut self, mut keep: impl FnMut(&Output) -> bool) {
        if let Some(teardown) = &mut self.teardown {
            teardown.retain(&mut keep);
            self.release_teardown();
        }
        self.ordinary.retain(keep);
    }

    pub(super) fn pop_front(&mut self) -> Option<Output> {
        if let Some(teardown) = &mut self.teardown {
            let output = teardown.pop_front();
            self.release_teardown();
            return output;
        }
        self.ordinary.pop_front()
    }

    fn release_teardown(&mut self) {
        if self.teardown.as_ref().is_some_and(VecDeque::is_empty) {
            self.teardown = None;
        }
    }

    #[cfg(test)]
    pub(super) fn pop_back(&mut self) -> Option<Output> {
        if let Some(output) = self.ordinary.pop_back() {
            return Some(output);
        }
        let output = self.teardown.as_mut()?.pop_back();
        self.release_teardown();
        output
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PeerId;
    use alloc::vec::Vec;
    use gnunet_wire::official::AbsoluteTime;

    fn validation(time: u64) -> Output {
        Output::Validated {
            peer: PeerId([0; 32]),
            address: Vec::new(),
            until: AbsoluteTime::from_micros(time),
        }
    }

    #[test]
    fn teardown_prefix_preserves_fifo_and_releases_storage() -> Result<(), Error> {
        let mut outputs = Outputs::new(2)?;
        let ordinary_capacity = outputs.ordinary.capacity();
        let batch = || (1..=3).map(validation).collect();
        let elapsed = |o: Output| o.validated_expiration().map(AbsoluteTime::as_micros);

        outputs.commit_teardown(batch());
        assert!(!outputs.room(1));
        assert!(!outputs.teardown_room(3));
        assert_eq!(outputs.pop_front().and_then(elapsed), Some(1));
        assert!(!outputs.room(1));
        assert_eq!(outputs.pop_front().and_then(elapsed), Some(2));
        assert!(outputs.room(1));
        outputs.push_back(validation(4));
        assert_eq!(outputs.pop_front().and_then(elapsed), Some(3));
        assert!(outputs.teardown.is_none());
        assert_eq!(outputs.pop_front().and_then(elapsed), Some(4));

        outputs.commit_teardown(batch());
        outputs.retain(|_| false);
        assert!(outputs.is_empty());
        assert_eq!(outputs.ordinary.capacity(), ordinary_capacity);
        Ok(())
    }
}
