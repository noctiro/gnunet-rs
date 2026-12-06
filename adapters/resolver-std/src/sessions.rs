//! Physical IPC ownership and readiness, independent of the core's slot geometry.

use crate::{
    Limits,
    io::{Session, Step, Stream, StreamLimits},
};
use gnunet_resolver_service_core::owner::{ClientId, Output, Resolver};
use gnunet_resources::{PackedSlot, PackedSlotHeap};
use gnunet_service_runtime::readiness::ReadySources;
use gnunet_types::Error;
use std::{
    collections::HashMap,
    task::{Context, Poll},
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
    due: Option<Instant>,
}

struct Idle {
    timeout: Duration,
    index: PackedSlotHeap,
}

impl Idle {
    fn deadline(&self) -> Result<Instant, Error> {
        Instant::now()
            .checked_add(self.timeout)
            .ok_or(Error::Overflow)
    }
}

pub(super) struct Sessions {
    stream_limits: StreamLimits,
    sources: ReadySources<Local>,
    // Core indices may differ from native slots, for instance while a close
    // effect still owns an index. The locator only covers live sockets.
    by_client: HashMap<u32, PackedSlot>,
    idle: Option<Idle>,
}

impl Sessions {
    pub(super) fn new(limits: Limits) -> Result<Self, Error> {
        if limits.max_connections == 0 {
            return Err(Error::InvalidInput);
        }
        let stream_limits = StreamLimits::new(
            limits.max_frame_bytes,
            limits.max_pending_bytes,
            limits.io_slice_bytes,
        )?;
        Ok(Self {
            stream_limits,
            sources: ReadySources::new(limits.max_connections)?,
            by_client: HashMap::new(),
            idle: (limits.idle_timeout != Duration::MAX).then(|| Idle {
                timeout: limits.idle_timeout,
                index: PackedSlotHeap::default(),
            }),
        })
    }

    pub(super) fn admit(&mut self, core: &mut Resolver<'_>, stream: Stream) -> Result<(), Error> {
        let limit = self.sources.rows().limit();
        let idle = &mut self.idle;
        let by_client = &mut self.by_client;
        let bounds = self.stream_limits;
        let slot = self.sources.insert(|slot| {
            by_client.try_reserve(1).map_err(|_| Error::Capacity)?;
            let due = if let Some(idle) = idle {
                idle.index.reserve(slot, limit)?;
                Some(idle.deadline()?)
            } else {
                None
            };
            let client = core.connect()?;
            let old = by_client.insert(client.resource_id().index, slot);
            debug_assert!(old.is_none());
            Ok(Local {
                client,
                io: Session::new(stream, bounds),
                due,
            })
        })?;
        if let Some(idle) = idle {
            idle.index.update(self.sources.rows(), slot, |row| row.due);
        }
        Ok(())
    }

    fn slot(&self, client: ClientId) -> Option<PackedSlot> {
        let slot = *self.by_client.get(&client.resource_id().index)?;
        (self.sources.rows().get(slot)?.client == client).then_some(slot)
    }

    pub(super) fn get(&self, client: ClientId) -> Option<&Session> {
        Some(&self.sources.rows().get(self.slot(client)?)?.io)
    }

    pub(super) fn get_mut(&mut self, client: ClientId) -> Option<&mut Session> {
        Some(&mut self.sources.get_mut(self.slot(client)?)?.io)
    }

    pub(super) fn has_output_credit(&self, client: ClientId) -> bool {
        self.get(client)
            .is_none_or(|io| self.stream_limits.has_output_credit(io.pending()))
    }

    pub(super) fn queue(&mut self, output: &Output<'_>) -> Result<(), Error> {
        let slot = self.slot(output.client).ok_or(Error::StaleGeneration)?;
        let io = &mut self.sources.get_mut(slot).ok_or(Error::StaleGeneration)?.io;
        let was_empty = io.pending() == 0;
        io.queue(output, self.stream_limits)?;
        if was_empty {
            // A reader that had no TX has not registered a write wake.
            self.sources.schedule(slot);
        }
        Ok(())
    }

    pub(super) fn remove(&mut self, client: ClientId) -> bool {
        let Some(slot) = self.slot(client) else {
            return false;
        };
        drop(self.sources.remove(slot));
        let old = self.by_client.remove(&client.resource_id().index);
        debug_assert_eq!(old, Some(slot));
        if let Some(idle) = &mut self.idle {
            idle.index.remove(self.sources.rows(), slot, |row| row.due);
        }
        let len = self.len();
        if len == 0 {
            self.by_client = HashMap::new();
        } else if len <= self.by_client.capacity() / 4 {
            self.by_client.shrink_to(len * 2);
        }
        true
    }

    pub(super) fn clear(&mut self) {
        self.sources.clear();
        self.by_client = HashMap::new();
        if let Some(idle) = &mut self.idle {
            idle.index = PackedSlotHeap::default();
        }
    }

    pub(super) fn len(&self) -> usize {
        self.sources.rows().len()
    }

    pub(super) fn pending_bytes(&self) -> usize {
        self.sources
            .rows()
            .values()
            .map(|local| local.io.pending())
            .sum()
    }

    pub(super) fn next_idle(&self) -> Option<(Instant, ClientId)> {
        let rows = self.sources.rows();
        let (at, slot) = self.idle.as_ref()?.index.first(rows, |row| row.due)?;
        Some((at, rows.get(slot)?.client))
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Event> {
        if self.sources.rows().is_empty() {
            return Poll::Pending;
        }
        self.sources.begin(cx.waker());
        while let Some((slot, wake)) = self.sources.next_ready() {
            let Some(local) = self.sources.get_mut(slot) else {
                continue;
            };
            let client = local.client;
            let step = match local
                .io
                .poll(&mut Context::from_waker(&wake), self.stream_limits)
            {
                Poll::Ready(step) => step,
                Poll::Pending => continue,
            };
            return Poll::Ready(match step {
                Ok(Step::Progress { frame_ready }) => {
                    if let Some(idle) = &mut self.idle {
                        let Ok(at) = idle.deadline() else {
                            return Poll::Ready(Event::Closed(client));
                        };
                        if local.due.replace(at) != Some(at) {
                            idle.index.update(self.sources.rows(), slot, |row| row.due);
                        }
                    }
                    self.sources.schedule(slot);
                    if frame_ready {
                        Event::Frame(client)
                    } else {
                        Event::Activity
                    }
                }
                Ok(Step::BufferedFrame) => {
                    // Dispatch may fail before consuming the retained frame.
                    self.sources.schedule(slot);
                    Event::Frame(client)
                }
                Ok(Step::Eof) | Err(_) => Event::Closed(client),
            });
        }
        if self.sources.has_ready() {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}
