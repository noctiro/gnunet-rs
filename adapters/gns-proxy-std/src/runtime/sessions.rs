//! Original session futures, readiness and native expiry.

use super::{Fault, SessionId, SessionReport, Stop};
use crate::types::SessionInput;
use gnunet_resources::{PackedSlot, PackedSlotHeap, PackedSlots};
use gnunet_service_runtime::readiness::ReadySlots;
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::time::{Instant, Sleep};

#[cfg(test)]
mod tests;

struct Session {
    id: SessionId,
    stop: Stop,
    hard: Option<Instant>,
    wake: Waker,
    future: Pin<Box<dyn Future<Output = SessionReport>>>,
}

impl Session {
    fn deadline(&self) -> Option<(Instant, u64)> {
        Some((self.hard?, self.id.diagnostic()))
    }
}

pub(super) struct Reservation<'a> {
    sessions: &'a mut Sessions,
    slot: PackedSlot,
}

impl Reservation<'_> {
    pub(super) fn start(self, id: SessionId, input: SessionInput) -> Result<(), Fault> {
        let hard = input.context.budget.hard();
        let stop = input.context.budget.stop().clone();
        self.insert(id, hard, stop, || crate::session::run(input))
    }

    fn insert<F: Future<Output = SessionReport> + 'static>(
        self,
        id: SessionId,
        hard: Instant,
        stop: Stop,
        make_future: impl FnOnce() -> F,
    ) -> Result<(), Fault> {
        let sessions = self.sessions;
        let slot = sessions.rows.insert_reserved_with(|slot| {
            debug_assert_eq!(slot, self.slot);
            let wake = sessions.ready.install(slot.offset())?;
            Ok::<_, Fault>(Session {
                id,
                stop,
                hard: Some(hard),
                wake,
                future: Box::pin(make_future()),
            })
        })?;
        sessions.deadlines.attach(slot);
        sessions
            .deadlines
            .update(&sessions.rows, slot, Session::deadline);
        Ok(())
    }
}

pub(super) struct Sessions {
    rows: PackedSlots<Session>,
    ready: ReadySlots,
    deadlines: PackedSlotHeap,
    alarm: Option<Pin<Box<Sleep>>>,
}

impl Sessions {
    pub(super) fn new(limit: usize) -> Result<Self, Fault> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            ready: ReadySlots::new(limit)?,
            deadlines: PackedSlotHeap::default(),
            alarm: None,
        })
    }

    pub(super) fn reserve(&mut self) -> Result<Reservation<'_>, Fault> {
        let slot = self.rows.reserve_slot()?;
        self.ready.reserve(slot.offset())?;
        self.deadlines.reserve(slot, self.rows.limit())?;
        Ok(Reservation {
            sessions: self,
            slot,
        })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn poll_guard(
        &mut self,
        cx: &mut Context<'_>,
        grace: Duration,
    ) -> Option<SessionId> {
        let Some(((hard, _), slot)) = self.deadlines.first(&self.rows, Session::deadline) else {
            self.alarm = None;
            return None;
        };
        let now = Instant::now();
        if now >= hard {
            let session = self.rows.get_mut(slot)?;
            session.hard = None;
            session
                .stop
                .request_at(now.checked_add(grace).unwrap_or(now));
            let id = session.id;
            self.deadlines.update(&self.rows, slot, Session::deadline);
            self.ready.schedule(slot.offset());
            return Some(id);
        }
        let alarm = self
            .alarm
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(hard)));
        if alarm.deadline() != hard {
            alarm.as_mut().reset(hard);
        }
        if alarm.as_mut().poll(cx).is_ready() {
            cx.waker().wake_by_ref();
        }
        None
    }

    pub(super) fn poll_next(&mut self, cx: &Context<'_>) -> Option<SessionReport> {
        if self.rows.is_empty() || !self.ready.begin(cx.waker()) {
            return None;
        }
        while let Some(slot) = self.ready.pop().and_then(PackedSlot::from_offset) {
            let session = self.rows.get_mut(slot)?;
            let Poll::Ready(report) = session
                .future
                .as_mut()
                .poll(&mut Context::from_waker(&session.wake))
            else {
                continue;
            };
            self.ready.remove(slot.offset());
            drop(self.rows.remove(slot));
            self.deadlines.remove(&self.rows, slot, Session::deadline);
            self.rows.reclaim_sparse_capacity();
            if self.rows.is_empty() {
                self.alarm = None;
            }
            return Some(report);
        }
        None
    }

    pub(super) fn stop_all(&self, hard: Instant) {
        for (_, session) in self.rows.iter() {
            session.stop.request_at(hard);
        }
        self.ready.schedule_all();
    }
}
