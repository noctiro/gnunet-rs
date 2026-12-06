//! Original serving channels and their idle and drain deadlines.

use super::{Channel, OwnedFrame, Packet, Transmit, Write};
use gnunet_resources::{PackedSlot, PackedSlotHeap, PackedSlots};
use gnunet_types::{AbsoluteTime, Error};
use std::time::Duration;
use tokio::time::Instant;

enum Lifetime {
    Live(Idle),
    Closing(Instant),
}

pub(super) struct Idle {
    pub(super) logical: AbsoluteTime,
    pub(super) hard: Instant,
}

pub(super) struct Entry<'id> {
    pub(super) channel: Channel<'id>,
    pub(super) packet: Option<Packet<'id>>,
    pub(super) working: bool,
    pub(super) reply: Option<OwnedFrame>,
    pub(super) write: Option<(Transmit<'id>, Write)>,
    lifetime: Lifetime,
}

impl Entry<'_> {
    pub(super) const fn closing(&self) -> bool {
        matches!(self.lifetime, Lifetime::Closing(_))
    }

    fn logical(&self) -> Option<AbsoluteTime> {
        match &self.lifetime {
            Lifetime::Live(idle) => Some(idle.logical),
            Lifetime::Closing(_) => None,
        }
    }

    fn hard_idle(&self) -> Option<Instant> {
        match &self.lifetime {
            Lifetime::Live(idle) => Some(idle.hard),
            Lifetime::Closing(_) => None,
        }
    }

    fn drain(&self) -> Option<Instant> {
        match self.lifetime {
            Lifetime::Live(_) => None,
            Lifetime::Closing(until) => Some(until),
        }
    }

    #[cfg(test)]
    pub(super) fn hard(&self) -> Instant {
        match &self.lifetime {
            Lifetime::Live(idle) => idle.hard,
            Lifetime::Closing(until) => *until,
        }
    }
}

pub(super) struct Channels<'id> {
    rows: PackedSlots<Entry<'id>>,
    logical: PackedSlotHeap,
    hard_idle: PackedSlotHeap,
    drain: PackedSlotHeap,
}

impl<'id> Channels<'id> {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            logical: PackedSlotHeap::default(),
            hard_idle: PackedSlotHeap::default(),
            drain: PackedSlotHeap::default(),
        })
    }

    pub(super) fn insert(&mut self, channel: Channel<'id>, idle: Idle) -> Result<(), Error> {
        let limit = self.rows.limit();
        let row = self.rows.reserve_entry()?;
        let slot = row.slot();
        self.logical.reserve(slot, limit)?;
        self.hard_idle.reserve(slot, limit)?;
        self.drain.reserve(slot, limit)?;
        row.insert(Entry {
            channel,
            packet: None,
            working: false,
            reply: None,
            write: None,
            lifetime: Lifetime::Live(idle),
        });
        self.reindex(slot);
        Ok(())
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn is_full(&self) -> bool {
        self.rows.is_full()
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn find(&self, channel: Channel<'id>) -> Option<(PackedSlot, &Entry<'id>)> {
        self.rows.iter().find(|(_, entry)| entry.channel == channel)
    }

    pub(super) fn written(&self, token: Transmit<'id>) -> Option<PackedSlot> {
        self.rows.iter().find_map(|(slot, entry)| {
            entry
                .write
                .filter(|(pending, _)| *pending == token)
                .map(|_| slot)
        })
    }

    pub(super) fn entry_mut(&mut self, slot: PackedSlot) -> Result<&mut Entry<'id>, Error> {
        self.rows.get_mut(slot).ok_or(Error::StaleGeneration)
    }

    pub(super) fn at_mut(&mut self, position: usize) -> Option<(PackedSlot, &mut Entry<'id>)> {
        self.rows.at_mut(position)
    }

    #[cfg(test)]
    pub(super) fn iter(&self) -> impl Iterator<Item = &Entry<'id>> {
        self.rows.values()
    }

    fn reindex(&mut self, slot: PackedSlot) {
        self.logical.update(&self.rows, slot, Entry::logical);
        self.hard_idle.update(&self.rows, slot, Entry::hard_idle);
        self.drain.update(&self.rows, slot, Entry::drain);
    }

    pub(super) fn refresh(&mut self, slot: PackedSlot, idle: Idle) -> Result<(), Error> {
        let entry = self.entry_mut(slot)?;
        if entry.closing() {
            return Err(Error::StaleGeneration);
        }
        entry.lifetime = Lifetime::Live(idle);
        self.reindex(slot);
        Ok(())
    }

    pub(super) fn retire(&mut self, slot: PackedSlot, now: Instant, grace: Duration) {
        let Some(entry) = self.rows.get_mut(slot) else {
            return;
        };
        if let Lifetime::Live(ref idle) = entry.lifetime {
            // A late cancellation cannot buy extra time after the original cutoff.
            let started = now.min(idle.hard);
            entry.lifetime = Lifetime::Closing(started.checked_add(grace).unwrap_or(started));
            self.reindex(slot);
        }
    }

    pub(super) fn retire_all(&mut self, now: Instant, grace: Duration) {
        while let Some((_, slot)) = self.hard_idle.first(&self.rows, Entry::hard_idle) {
            self.retire(slot, now, grace);
        }
    }

    pub(super) fn remove(&mut self, slot: PackedSlot) {
        if self.rows.remove(slot).is_some() {
            self.logical.remove(&self.rows, slot, Entry::logical);
            self.hard_idle.remove(&self.rows, slot, Entry::hard_idle);
            self.drain.remove(&self.rows, slot, Entry::drain);
        }
    }

    pub(super) fn clear(&mut self) {
        self.rows.clear();
        self.logical = PackedSlotHeap::default();
        self.hard_idle = PackedSlotHeap::default();
        self.drain = PackedSlotHeap::default();
    }

    pub(super) fn logical_target(&self) -> Option<AbsoluteTime> {
        self.logical
            .first(&self.rows, Entry::logical)
            .map(|(at, _)| at)
    }

    pub(super) fn drain_target(&self) -> Option<Instant> {
        self.drain.first(&self.rows, Entry::drain).map(|(at, _)| at)
    }

    pub(super) fn native_target(&self) -> Option<Instant> {
        self.hard_idle
            .first(&self.rows, Entry::hard_idle)
            .map(|(at, _)| at)
            .into_iter()
            .chain(self.drain_target())
            .min()
    }

    pub(super) fn expire_native(&mut self, now: Instant, grace: Duration) -> u64 {
        let mut expired = 0;
        while let Some((_, slot)) = self
            .hard_idle
            .first(&self.rows, Entry::hard_idle)
            .filter(|(at, _)| *at <= now)
        {
            self.retire(slot, now, grace);
            expired += 1;
        }
        expired
    }

    pub(super) fn expire_logical(
        &mut self,
        until: AbsoluteTime,
        now: Instant,
        grace: Duration,
    ) -> u64 {
        let mut expired = 0;
        while let Some((_, slot)) = self
            .logical
            .first(&self.rows, Entry::logical)
            .filter(|(at, _)| *at <= until)
        {
            self.retire(slot, now, grace);
            expired += 1;
        }
        expired
    }
}
