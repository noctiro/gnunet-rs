//! Physical local streams, selected by readiness, original token or deadline.

use super::{ClientId, Error, Fault, Origin, Targets};
use gnunet_dht::network::NetworkOwner;
use gnunet_resources::{PackedSlot, PackedSlots, try_reserve_bounded};
use gnunet_service_runtime::{
    clock::RuntimeClock,
    framing::{Framed, ReadStep, WriteProgress},
    readiness::ReadySlots,
};
use std::{
    collections::HashMap,
    io,
    task::{Context, Poll, Waker},
    time::Duration,
};

mod deadlines;
use deadlines::Deadlines;

pub(super) struct Local<'id> {
    pub(super) token: ClientId<'id>,
    pub(super) io: Framed<Origin<'id>>,
    input: Option<Targets>,
    output: Option<Targets>,
    first: Option<Targets>,
    pub(super) read_first: bool,
    wake: Waker,
    retry: Option<usize>,
}

impl<'id> Local<'id> {
    pub(super) fn input(&self) -> Option<Targets> {
        self.input
    }

    pub(super) fn output_start(
        &self,
        clock: &dyn RuntimeClock,
        lifetime: Duration,
    ) -> Result<Option<Targets>, Error> {
        self.output
            .is_none()
            .then(|| Targets::after(clock, lifetime))
            .transpose()
    }

    fn targets(&self) -> Option<Targets> {
        [self.first, self.input, self.output]
            .into_iter()
            .flatten()
            .reduce(|a, b| Targets {
                until: a.until.min(b.until),
                hard: a.hard.min(b.hard),
            })
    }

    pub(super) fn poll_read(&mut self) -> Poll<io::Result<ReadStep>> {
        self.io.poll_read(&mut Context::from_waker(&self.wake))
    }

    pub(super) fn poll_write(&mut self) -> Poll<io::Result<WriteProgress<Origin<'id>>>> {
        self.io.poll_write(&mut Context::from_waker(&self.wake))
    }
}

pub(super) struct LocalClients<'id> {
    rows: PackedSlots<Local<'id>>,
    by_serial: HashMap<u64, PackedSlot>,
    ready: ReadySlots,
    deadlines: Deadlines,
    retry: Vec<PackedSlot>,
}

impl<'id> LocalClients<'id> {
    pub(super) fn new(limit: usize) -> Result<Self, Fault> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            by_serial: HashMap::new(),
            ready: ReadySlots::new(limit)?,
            deadlines: Deadlines::default(),
            retry: Vec::new(),
        })
    }

    pub(super) fn attach(
        &mut self,
        owner: &mut NetworkOwner<'id>,
        io: Framed<Origin<'id>>,
        first: Option<Targets>,
    ) -> Result<(PackedSlot, ClientId<'id>), Fault> {
        let slot = self.rows.reserve_slot()?;
        self.by_serial.try_reserve(1).map_err(|_| Fault::Capacity)?;
        self.ready.reserve(slot.offset())?;
        self.deadlines.reserve(slot, self.rows.limit())?;
        // Every admitted client can retain one complete request for retry.
        let additional = self.rows.len() + 1 - self.retry.len();
        try_reserve_bounded(&mut self.retry, self.rows.limit(), additional)?;
        let installed = self.rows.insert_reserved_with(|slot| {
            let wake = self.ready.install(slot.offset())?;
            let token = match owner.connect_client() {
                Ok(token) => token,
                Err(error) => {
                    self.ready.remove(slot.offset());
                    return Err(error);
                }
            };
            Ok(Local {
                token,
                io,
                input: None,
                output: None,
                first,
                read_first: false,
                wake,
                retry: None,
            })
        })?;
        let token = self.rows.get(installed).ok_or(Fault::Stale)?.token;
        let previous = self.by_serial.insert(token.diagnostic(), installed);
        debug_assert!(previous.is_none());
        self.deadlines.attach(installed, first);
        Ok((installed, token))
    }

    pub(super) fn get(&self, slot: PackedSlot) -> Option<&Local<'id>> {
        self.rows.get(slot)
    }

    pub(super) fn get_mut(&mut self, slot: PackedSlot) -> Option<&mut Local<'id>> {
        self.rows.get_mut(slot)
    }

    pub(super) fn destination(&self, token: ClientId<'id>) -> Option<PackedSlot> {
        let slot = *self.by_serial.get(&token.diagnostic())?;
        (self.rows.get(slot)?.token == token).then_some(slot)
    }

    pub(super) fn last(&self) -> Option<PackedSlot> {
        self.rows.last_slot()
    }

    pub(super) fn is_full(&self) -> bool {
        self.rows.is_full()
    }

    pub(super) fn remove(&mut self, slot: PackedSlot) -> Option<Local<'id>> {
        self.unblock(slot);
        self.ready.remove(slot.offset());
        let local = self.rows.remove(slot)?;
        let previous = self.by_serial.remove(&local.token.diagnostic());
        debug_assert_eq!(previous, Some(slot));
        if self.rows.is_empty() {
            self.by_serial = HashMap::new();
            self.deadlines = Deadlines::default();
            self.retry = Vec::new();
        } else {
            self.deadlines.remove(slot, self.rows.extent());
        }
        Some(local)
    }

    pub(super) fn block(&mut self, slot: PackedSlot) {
        if let Some(local) = self.rows.get_mut(slot)
            && local.retry.is_none()
        {
            local.retry = Some(self.retry.len());
            self.retry.push(slot);
        }
    }

    fn unblock(&mut self, slot: PackedSlot) {
        if let Some(index) = self.rows.get_mut(slot).and_then(|local| local.retry.take()) {
            self.retry.swap_remove(index);
            if let Some(moved) = self
                .retry
                .get(index)
                .and_then(|&slot| self.rows.get_mut(slot))
            {
                moved.retry = Some(index);
            }
        }
    }

    pub(super) fn begin(&self, owner: &Waker) {
        // Released credit may come from a different provider or a canonical
        // tick. Retry these original frames once per turn without self-waking.
        for &slot in &self.retry {
            self.ready.schedule(slot.offset());
        }
        self.ready.begin(owner);
    }

    pub(super) fn pop(&self) -> Option<PackedSlot> {
        self.ready.pop().and_then(PackedSlot::from_offset)
    }

    pub(super) fn pending(&self) -> bool {
        self.ready.is_pending()
    }

    fn progress(
        &mut self,
        slot: PackedSlot,
        update: impl FnOnce(&mut Local<'id>),
    ) -> Result<(), Fault> {
        let local = self.rows.get_mut(slot).ok_or(Fault::Stale)?;
        update(local);
        self.deadlines.replace(slot, local.targets());
        self.ready.schedule(slot.offset());
        Ok(())
    }

    pub(super) fn read_progress(
        &mut self,
        slot: PackedSlot,
        start: Option<Targets>,
    ) -> Result<(), Fault> {
        self.progress(slot, |local| {
            local.input = local.input.or(start);
            local.read_first = false;
        })
    }

    pub(super) fn write_progress(&mut self, slot: PackedSlot) -> Result<(), Fault> {
        self.progress(slot, |local| {
            if local.io.queued_frames() == 0 {
                local.output = None;
            }
            local.read_first = true;
        })
    }

    pub(super) fn request_processed(
        &mut self,
        slot: PackedSlot,
        reply: Option<Targets>,
    ) -> Result<(), Fault> {
        self.unblock(slot);
        self.progress(slot, |local| {
            local.io.release_frame();
            local.input = None;
            local.first = None;
            local.output = local.output.or(reply);
        })
    }

    pub(super) fn output_queued(
        &mut self,
        slot: PackedSlot,
        start: Option<Targets>,
    ) -> Result<(), Fault> {
        self.progress(slot, |local| local.output = local.output.or(start))
    }

    pub(super) fn native_expired(&mut self, cx: &mut Context<'_>) -> Option<PackedSlot> {
        self.deadlines.native_expired(cx)
    }

    pub(super) fn canonical_expired(&self, now: u64) -> Option<PackedSlot> {
        self.deadlines.canonical_expired(now)
    }
}
