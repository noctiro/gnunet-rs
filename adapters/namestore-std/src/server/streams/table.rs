//! Live cursors for one original physical connection.

use super::{Driver, Kind, MonitorState, Target};
use gnunet_namestore::{Monitor, ZoneIterator};
use gnunet_types::Error;

pub(in crate::server) struct Streams {
    live: Vec<Driver>,
    monitor_at: Option<u16>,
    iterator_limit: u16,
    generation: u64,
    cursor: u16,
}

impl Streams {
    pub(in crate::server) fn new(iterator_limit: usize) -> Result<Self, Error> {
        let iterator_limit = u16::try_from(iterator_limit).map_err(|_| Error::Capacity)?;
        Ok(Self {
            live: Vec::new(),
            monitor_at: None,
            iterator_limit,
            generation: 0,
            cursor: 0,
        })
    }

    pub(in crate::server) fn start_iterator(
        &mut self,
        request: u32,
        open: impl FnOnce() -> Result<ZoneIterator, Error>,
    ) -> Result<(), Error> {
        if self
            .live
            .iter()
            .any(|driver| driver.request() == Some(request))
        {
            return Err(Error::Conflict);
        }
        if self.live.len() - usize::from(self.monitor_at.is_some())
            >= usize::from(self.iterator_limit)
        {
            return Err(Error::Capacity);
        }
        self.insert(|| {
            Ok(Kind::Iterator {
                request,
                owner: open()?,
            })
        })?;
        Ok(())
    }

    pub(in crate::server) fn start_monitor(
        &mut self,
        open: impl FnOnce() -> Result<Monitor, Error>,
    ) -> Result<(), Error> {
        if self.monitor_at.is_some() {
            return Err(Error::Conflict);
        }
        self.monitor_at =
            Some(self.insert(|| open().map(|owner| Kind::Monitor(MonitorState::new(owner))))?);
        Ok(())
    }

    fn insert(&mut self, open: impl FnOnce() -> Result<Kind, Error>) -> Result<u16, Error> {
        let generation = self.generation.checked_add(1).ok_or(Error::Overflow)?;
        let len = self.live.len();
        let at = u16::try_from(len).map_err(|_| Error::Capacity)?;
        let kind = open()?;
        if len == self.live.capacity() {
            let next = len
                .saturating_mul(2)
                .max(1)
                .min(usize::from(self.iterator_limit) + 1);
            self.live
                .try_reserve_exact(next - len)
                .map_err(|_| Error::Capacity)?;
        }
        self.live.push(Driver {
            target: Target(generation),
            kind,
        });
        self.generation = generation;
        Ok(at)
    }

    pub(in crate::server) fn iterator_mut(&mut self, id: u32) -> Option<&mut ZoneIterator> {
        self.live
            .iter_mut()
            .find_map(|driver| match &mut driver.kind {
                Kind::Iterator { request, owner } if *request == id => Some(owner),
                _ => None,
            })
    }

    pub(in crate::server) fn monitor(&self) -> Option<&MonitorState> {
        match &self.live.get(usize::from(self.monitor_at?))?.kind {
            Kind::Monitor(monitor) => Some(monitor),
            Kind::Iterator { .. } => None,
        }
    }

    pub(in crate::server) fn monitor_mut(&mut self) -> Option<&mut MonitorState> {
        match &mut self.live.get_mut(usize::from(self.monitor_at?))?.kind {
            Kind::Monitor(monitor) => Some(monitor),
            Kind::Iterator { .. } => None,
        }
    }

    pub(in crate::server) fn by_target(&mut self, target: Target) -> Option<&mut Driver> {
        self.live
            .iter_mut()
            .find(|driver| driver.target() == target)
    }

    pub(in crate::server) fn has_prepared(&self) -> bool {
        self.live.iter().any(|driver| driver.prepared().is_some())
    }

    pub(in crate::server) fn iter_mut(&mut self) -> impl Iterator<Item = &mut Driver> {
        self.live.iter_mut()
    }

    pub(in crate::server) fn turn(&mut self, offset: usize) -> Option<(u16, &mut Driver)> {
        let count = self.live.len();
        if offset >= count {
            return None;
        }
        let at = usize::from(self.cursor) + offset;
        let at = if at < count { at } else { at - count };
        Some((u16::try_from(at).ok()?, &mut self.live[at]))
    }

    pub(in crate::server) fn advance(&mut self, at: u16) {
        self.cursor = at
            .checked_add(1)
            .filter(|next| usize::from(*next) < self.live.len())
            .unwrap_or(0);
    }

    pub(in crate::server) fn retire(&mut self, at: u16) {
        let last = self.live.len() - 1;
        drop(self.live.swap_remove(usize::from(at)));
        if self.monitor_at == Some(at) {
            self.monitor_at = None;
        } else if self.monitor_at.map(usize::from) == Some(last) {
            self.monitor_at = Some(at);
        }
        // Continue past the completed position. A displaced tail waits for
        // the next turn and keeps its original generation and write debt.
        self.advance(at);
        if self.live.is_empty() {
            self.live = Vec::new();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_namestore::{Core, Filter, StreamLimits, StreamProgress, critical_type};

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Verify live stream identity and a queued write across retirement and reuse"
    )]
    fn moving_a_monitor_keeps_its_original_write_and_retired_generations_stale() -> Result<(), Error>
    {
        let core = Core::new(
            gnunet_namestore::Limits::default(),
            Vec::new(),
            critical_type,
        )?;
        let limits = StreamLimits::default();
        let iter = |request| ZoneIterator::new(&core, request, None, Filter::NONE, limits);
        let mut streams = Streams::new(2)?;
        streams.start_iterator(11, || iter(11))?;
        streams.start_iterator(22, || iter(22))?;
        assert_eq!(
            streams.start_iterator(11, || iter(11)),
            Err(Error::Conflict)
        );
        assert_eq!(
            streams.start_iterator(33, || iter(33)),
            Err(Error::Capacity)
        );
        streams.start_monitor(|| Monitor::new(&core, None, false, Filter::NONE, limits))?;

        let (_, monitor) = streams.turn(2).ok_or(Error::Stale)?;
        let target = monitor.target();
        assert_eq!(monitor.prepare(&core, 0)?, StreamProgress::Prepared);
        let write = monitor.prepared().ok_or(Error::NotReady)?.write.clone();
        monitor.queued(&write)?;

        streams.iterator_mut(11).ok_or(Error::Stale)?.stop();
        let (slot, stopped) = streams.turn(0).ok_or(Error::Stale)?;
        assert_eq!(stopped.request(), Some(11));
        let retired = stopped.target();
        assert_eq!(stopped.prepare(&core, 0)?, StreamProgress::Stopped);
        streams.retire(slot);
        assert!(streams.monitor().is_some());
        assert_eq!(streams.turn(0).ok_or(Error::Stale)?.1.request(), Some(22));

        let monitor = streams.by_target(target).ok_or(Error::StaleGeneration)?;
        monitor.exposed(&write)?;
        monitor.written(&write)?;
        streams.start_iterator(11, || iter(11))?;
        assert!(streams.by_target(retired).is_none());
        assert!(streams.iterator_mut(11).is_some());
        Ok(())
    }
}
