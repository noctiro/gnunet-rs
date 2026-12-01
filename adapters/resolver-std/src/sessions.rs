//! Physical IPC ownership and readiness, independent of the core's slot geometry.

use crate::{
    Limits,
    io::{Session, Step, Stream},
};
use gnunet_resolver_service_core::owner::{ClientId, Output, Resolver};
use gnunet_resources::{PackedSlot, PackedSlots, try_reserve_bounded};
use gnunet_service_runtime::readiness::ReadySlots;
use gnunet_types::{
    Error,
    slot_heap::{Cell, Heap},
};
use std::{
    collections::HashMap,
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::time::Instant;

pub(super) enum Event {
    Activity,
    Frame(ClientId),
    Closed(ClientId),
}

struct Local {
    client: ClientId,
    io: Session,
    wake: Waker,
}

pub(super) struct Sessions {
    rows: PackedSlots<Local>,
    // Core indices may differ from native slots, for instance while a close
    // effect still owns an index. The locator only covers live sockets.
    by_client: HashMap<u32, PackedSlot>,
    ready: ReadySlots,
    idle: Option<IdleDeadlines>,
}

impl Sessions {
    pub(super) fn new(limits: Limits) -> Result<Self, Error> {
        Ok(Self {
            rows: PackedSlots::new(limits.max_connections)?,
            by_client: HashMap::new(),
            ready: ReadySlots::new(limits.max_connections)?,
            idle: (limits.idle_timeout != Duration::MAX)
                .then(|| IdleDeadlines::new(limits.idle_timeout)),
        })
    }

    pub(super) fn admit(
        &mut self,
        core: &mut Resolver<'_>,
        stream: Stream,
        limits: Limits,
    ) -> Result<(), Error> {
        let slot = self.rows.reserve_slot()?;
        let io = Session::new(stream, limits)?;
        self.by_client.try_reserve(1).map_err(|_| Error::Capacity)?;
        self.ready.reserve(slot.offset())?;
        let deadline = if let Some(idle) = &mut self.idle {
            idle.reserve(slot, self.rows.limit())?;
            Some(idle.after(Instant::now())?)
        } else {
            None
        };
        self.rows.insert_reserved_with(|slot| {
            let wake = self.ready.install(slot.offset())?;
            let client = match core.connect() {
                Ok(client) => client,
                Err(error) => {
                    self.ready.remove(slot.offset());
                    return Err(error);
                }
            };
            let old = self.by_client.insert(client.resource_id().index, slot);
            debug_assert!(old.is_none());
            if let Some(idle) = &mut self.idle {
                idle.set(slot, deadline);
            }
            Ok(Local { client, io, wake })
        })?;
        Ok(())
    }

    fn slot(&self, client: ClientId) -> Option<PackedSlot> {
        let slot = *self.by_client.get(&client.resource_id().index)?;
        (self.rows.get(slot)?.client == client).then_some(slot)
    }

    pub(super) fn get(&self, client: ClientId) -> Option<&Session> {
        Some(&self.rows.get(self.slot(client)?)?.io)
    }

    pub(super) fn get_mut(&mut self, client: ClientId) -> Option<&mut Session> {
        Some(&mut self.rows.get_mut(self.slot(client)?)?.io)
    }

    pub(super) fn has_output_credit(&self, client: ClientId, limits: Limits) -> bool {
        // Offer all frames the session could ever accept. The same answer
        // for every output in this pass keeps the client's FIFO intact.
        let max_frame = limits.max_frame_bytes.min(limits.max_pending_bytes);
        self.get(client)
            .is_none_or(|io| io.pending() <= limits.max_pending_bytes - max_frame)
    }

    pub(super) fn queue(&mut self, output: &Output<'_>, limits: Limits) -> Result<(), Error> {
        let slot = self.slot(output.client).ok_or(Error::StaleGeneration)?;
        let io = &mut self.rows.get_mut(slot).ok_or(Error::StaleGeneration)?.io;
        let was_empty = io.pending() == 0;
        io.queue(output, limits)?;
        if was_empty {
            // A reader that had no TX has not registered a write wake.
            self.ready.schedule(slot.offset());
        }
        Ok(())
    }

    pub(super) fn remove(&mut self, client: ClientId) -> bool {
        let Some(slot) = self.slot(client) else {
            return false;
        };
        self.ready.remove(slot.offset());
        drop(self.rows.remove(slot));
        let old = self.by_client.remove(&client.resource_id().index);
        debug_assert_eq!(old, Some(slot));
        if let Some(idle) = &mut self.idle {
            idle.remove(slot, self.rows.extent());
        }
        let len = self.rows.len();
        if len == 0 {
            self.by_client = HashMap::new();
        } else {
            self.rows.reclaim_sparse_capacity();
            if len <= self.by_client.capacity() / 4 {
                self.by_client.shrink_to(len * 2);
            }
        }
        true
    }

    pub(super) fn clear(&mut self) {
        self.ready.clear();
        self.rows.clear();
        self.by_client = HashMap::new();
        if let Some(idle) = &mut self.idle {
            *idle = IdleDeadlines::new(idle.timeout);
        }
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn pending_bytes(&self) -> usize {
        self.rows.values().map(|local| local.io.pending()).sum()
    }

    pub(super) fn next_idle(&self) -> Option<(Instant, ClientId)> {
        let (at, slot) = self.idle.as_ref()?.first()?;
        Some((at, self.rows.get(slot)?.client))
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>, io_bytes: usize) -> Poll<Event> {
        if self.rows.is_empty() {
            return Poll::Pending;
        }
        self.ready.begin(cx.waker());
        while let Some(slot) = self.ready.pop().and_then(PackedSlot::from_offset) {
            let Some(local) = self.rows.get_mut(slot) else {
                continue;
            };
            let client = local.client;
            let step = match local
                .io
                .poll(&mut Context::from_waker(&local.wake), io_bytes)
            {
                Poll::Ready(step) => step,
                Poll::Pending => continue,
            };
            return Poll::Ready(match step {
                Ok(Step::Progress { frame_ready }) => {
                    if let Some(idle) = &mut self.idle {
                        let Ok(at) = idle.after(Instant::now()) else {
                            return Poll::Ready(Event::Closed(client));
                        };
                        idle.set(slot, Some(at));
                    }
                    self.ready.schedule(slot.offset());
                    if frame_ready {
                        Event::Frame(client)
                    } else {
                        Event::Activity
                    }
                }
                Ok(Step::BufferedFrame) => {
                    // Dispatch may fail before consuming the retained frame.
                    self.ready.schedule(slot.offset());
                    Event::Frame(client)
                }
                Ok(Step::Eof) | Err(_) => Event::Closed(client),
            });
        }
        if self.ready.is_pending() {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

#[derive(Default)]
struct Deadline {
    at: Option<Instant>,
    rank: Cell,
}

struct IdleDeadlines {
    timeout: Duration,
    entries: Vec<Deadline>,
    heap: Heap,
}

impl IdleDeadlines {
    fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            entries: Vec::new(),
            heap: Heap::default(),
        }
    }

    fn after(&self, now: Instant) -> Result<Instant, Error> {
        now.checked_add(self.timeout).ok_or(Error::Overflow)
    }

    fn reserve(&mut self, slot: PackedSlot, limit: usize) -> Result<(), Error> {
        let additional = slot.after().saturating_sub(self.entries.len());
        try_reserve_bounded(&mut self.entries, limit, additional)
    }

    fn set(&mut self, slot: PackedSlot, at: Option<Instant>) {
        if slot.after() > self.entries.len() {
            self.entries.resize_with(slot.after(), Deadline::default);
        }
        let offset = slot.offset();
        if self.entries[offset].at == at {
            return;
        }
        self.entries[offset].at = at;
        self.heap.update(
            &mut self.entries,
            offset,
            |entry| &mut entry.rank,
            |entry, _| entry.at,
        );
    }

    fn remove(&mut self, slot: PackedSlot, extent: usize) {
        self.set(slot, None);
        self.entries.truncate(extent);
        if extent == 0 {
            self.entries = Vec::new();
        } else if extent <= self.entries.capacity() / 4 {
            self.entries.shrink_to(extent * 2);
        }
    }

    fn first(&self) -> Option<(Instant, PackedSlot)> {
        let offset = self.heap.first(&self.entries, |entry| &entry.rank)?;
        Some((self.entries[offset].at?, PackedSlot::from_offset(offset)?))
    }
}
