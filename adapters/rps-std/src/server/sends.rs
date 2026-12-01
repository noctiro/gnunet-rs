//! Own frames waiting for CADET credit and account for their original storage.

use super::{Budget, EffectId, Fault, Instant, OwnedFrame, VecDeque, cadet};
use gnunet_resources::try_reserve_bounded_deque;
use std::time::Duration;

const INITIAL_CAPACITY: usize = 4;

pub(super) struct Send<'id> {
    pub(super) id: EffectId<'id>,
    pub(super) channel: cadet::Channel<'id>,
    pub(super) frame: OwnedFrame,
    pub(super) hard: Instant,
}

pub(super) struct PeerSends<'id> {
    entries: VecDeque<Send<'id>>,
    limit: Budget,
    bytes: usize,
    expired: usize,
    lifetime: Duration,
}

impl<'id> PeerSends<'id> {
    pub(super) fn new(frames: usize, bytes: usize, lifetime: Duration) -> Self {
        Self {
            entries: VecDeque::new(),
            limit: Budget { frames, bytes },
            bytes: 0,
            expired: 0,
            lifetime,
        }
    }

    pub(super) fn fits(&self, bytes: usize) -> bool {
        self.entries.len() < self.limit.frames && bytes <= self.limit.bytes - self.bytes
    }

    pub(super) fn enqueue(
        &mut self,
        id: EffectId<'id>,
        channel: cadet::Channel<'id>,
        frame: OwnedFrame,
        admit: impl FnOnce(EffectId<'id>) -> Result<(), Fault>,
    ) -> Result<(), Fault> {
        let bytes = frame.retained_bytes();
        if !self.fits(bytes) {
            return Err(Fault::Capacity);
        }
        let hard = Instant::now()
            .checked_add(self.lifetime)
            .ok_or(Fault::Overflow)?;
        try_reserve_bounded_deque(&mut self.entries, self.limit.frames, 1)?;
        admit(id)?;
        self.entries.push_back(Send {
            id,
            channel,
            frame,
            hard,
        });
        self.bytes += bytes;
        Ok(())
    }

    pub(super) fn get(&self, index: usize) -> Option<&Send<'id>> {
        self.entries.get(index)
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.entries.get(self.expired).map(|send| send.hard)
    }

    /// Take one due alarm. Keep the frame until the real channel owner settles it.
    pub(super) fn take_due(&mut self, now: Instant) -> Option<cadet::Channel<'id>> {
        let send = self
            .entries
            .get(self.expired)
            .filter(|send| send.hard <= now)?;
        self.expired += 1;
        Some(send.channel)
    }

    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(super) fn remove(&mut self, index: usize) -> Option<Send<'id>> {
        let send = self.entries.remove(index)?;
        self.expired -= usize::from(index < self.expired);
        self.bytes -= send.frame.retained_bytes();
        if self.is_empty() && self.entries.capacity() > INITIAL_CAPACITY {
            self.entries = VecDeque::new();
        }
        Some(send)
    }
}
