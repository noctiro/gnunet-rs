//! Native guards are handled before the logical clock or any source poll.

use super::{Error, Event, Instant, PackedSlot, Provider, Step, minimum, poll_client, present};
use std::{
    future::Future,
    task::{Context, Poll},
    time::Duration,
};

impl<'id> Provider<'id> {
    pub(super) fn poll_inner(
        &mut self,
        cx: &mut Context<'_>,
        wait: Option<Instant>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Step, Error>> {
        let now = Instant::now();
        let mut changed = self.expire_native(now, observe)?;
        self.peers
            .schedule_due(now, self.limits.io_quantum.get(), &self.ready);
        if self
            .query_guard
            .allocation_retry
            .is_some_and(|at| at <= now)
        {
            self.query_guard.allocation_retry = None;
            self.ready.schedule(0);
        }
        // Source clocks cannot prevent a native guard from waking this owner.
        self.arm(cx, wait);
        let sample = self.clock.sample()?;
        let utc = sample.absolute().as_micros();
        if self.cache.expire(utc) {
            self.peers.cache_room(&self.ready);
            changed = true;
        }

        if self.ready.begin(cx.waker()) {
            for _ in 0..self.limits.io_quantum.get() {
                match self.ready.pop() {
                    Some(0) => changed |= self.poll_query(now, observe)?,
                    Some(index) => {
                        if let Some(slot) = PackedSlot::from_offset(index - 1) {
                            changed |= self.poll_peer(slot, now, utc, observe)?;
                        }
                    }
                    None => break,
                }
            }
        }

        // This is only a wake hint. Expiration always uses a fresh UTC sample.
        self.cache_wake = match self
            .cache
            .next_finite_expiry()
            .filter(|_| self.peers.has_cache_waiters())
        {
            Some(at) => self
                .clock
                .native_bound(sample.monotonic())?
                .checked_add(Duration::from_micros(at.saturating_sub(utc))),
            None => None,
        };
        self.arm(cx, wait);
        if changed || self.ready.is_pending() {
            cx.waker().wake_by_ref();
        }
        if changed {
            Poll::Ready(Ok(Step::Progress))
        } else if wait.is_some_and(|at| at <= Instant::now()) {
            Poll::Ready(Ok(Step::WaitDeadline))
        } else {
            Poll::Pending
        }
    }

    fn poll_query(
        &mut self,
        now: Instant,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        let result = if let Some(progress) = self.query.next_event() {
            Poll::Ready(Ok(progress))
        } else if self.query.pending() != 0 {
            let receive = self.query_held.is_none()
                && self.query_guard.allocation_retry.is_none_or(|at| at <= now);
            poll_client(
                &mut self.query,
                &mut Context::from_waker(&self.query_wake),
                receive,
            )
        } else {
            Poll::Pending
        };
        match result {
            Poll::Pending => Ok(false),
            Poll::Ready(result) => {
                self.process(None, result?, observe)?;
                self.ready.schedule(0);
                Ok(true)
            }
        }
    }

    fn poll_peer(
        &mut self,
        slot: PackedSlot,
        now: Instant,
        utc: u64,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        let mut changed = self.lifecycle(slot, now, utc, observe)?;
        if self.peers.get(slot).is_none() {
            return Ok(changed);
        }
        changed |= self.consume_held(slot, utc, observe)?;

        let p = &mut self.peers[slot];
        if p.guard.allocation_retry.is_some_and(|at| at <= now) {
            p.guard.allocation_retry = None;
        }
        let receive = p.held.is_none() && p.guard.allocation_retry.is_none();
        if let Some(client) = &mut p.client {
            let result = if let Some(progress) = client.next_event() {
                Poll::Ready(Ok(progress))
            } else if client.pending() != 0 {
                poll_client(client, &mut Context::from_waker(&p.wake), receive)
            } else {
                Poll::Pending
            };
            if let Poll::Ready(result) = result {
                self.process(Some(slot), result?, observe)?;
                self.ready.schedule(slot.after());
                changed = true;
            }
        }
        self.peers.refresh(slot, &self.query);
        Ok(changed)
    }

    fn consume_held(
        &mut self,
        slot: PackedSlot,
        utc: u64,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        let mut changed = false;
        let mut blocked = false;
        if self
            .query_held
            .as_ref()
            .is_some_and(|(row, _)| *row == slot)
            && let Some((_, held)) = self.query_held.take()
        {
            let progress = self.consume(slot, false, held, utc, observe)?;
            changed |= progress.advanced;
            blocked |= progress.cache_blocked;
            if self.query_held.is_none() {
                self.ready.schedule(0);
            }
        }
        if let Some(held) = self.peers[slot].held.take() {
            let progress = self.consume(slot, true, held, utc, observe)?;
            changed |= progress.advanced;
            blocked |= progress.cache_blocked;
        }
        self.peers.block_cache(slot, blocked);
        if changed {
            self.ready.schedule(slot.after());
        }
        Ok(changed)
    }

    fn expire_native(
        &mut self,
        now: Instant,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        let mut changed = false;
        if self.query.pending() != 0 && self.query_guard.hard().is_some_and(|at| at <= now) {
            self.expire_query(observe)?;
            changed = true;
        }
        while let Some((at, slot)) = self.peers.next_hard() {
            if at > now {
                break;
            }
            if self.peers[slot].query.is_some_and(|round| {
                present(&self.query, round.operation) && round.hard().is_some_and(|at| at <= now)
            }) {
                self.expire_query(observe)?;
                changed = true;
            }
            let p = &mut self.peers[slot];
            if p.client
                .as_ref()
                .is_some_and(|client| client.pending() != 0)
                && p.monitor_hard().is_some_and(|at| at <= now)
            {
                let progress = p.client_mut()?.reconnect()?;
                p.guard = Default::default();
                if let Some(round) = &mut p.monitor {
                    round.retiring = true;
                    round.retire_hard = None;
                }
                observe(Event::NativeDeadline {
                    source: super::Source::Monitor(p.peer),
                });
                self.process(Some(slot), progress, observe)?;
                self.ready.schedule(slot.after());
                changed = true;
            }
            self.peers.refresh(slot, &self.query);
        }
        Ok(changed)
    }

    fn expire_query(&mut self, observe: &mut impl FnMut(Event<'id>)) -> Result<(), Error> {
        let progress = self.query.reconnect()?;
        self.query_guard = Default::default();
        let mut i = 0;
        while let Some(slot) = self.peers.query_at(i) {
            if let Some(round) = &mut self.peers[slot].query {
                round.retiring = true;
                round.retire_hard = None;
            }
            i += 1;
        }
        observe(Event::NativeDeadline {
            source: super::Source::Queries,
        });
        self.process(None, progress, observe)?;
        self.ready.schedule(0);
        Ok(())
    }

    fn arm(&mut self, cx: &mut Context<'_>, wait: Option<Instant>) {
        let query_hard = (self.query.pending() != 0)
            .then(|| self.query_guard.hard())
            .flatten();
        let next = minimum(
            minimum(
                self.peers.next_timer(),
                self.peers.next_hard().map(|(at, _)| at),
            ),
            minimum(
                minimum(query_hard, self.query_guard.allocation_retry),
                minimum(wait, self.cache_wake),
            ),
        );
        let Some(next) = next else {
            self.alarm = None;
            return;
        };
        let alarm = self
            .alarm
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(next)));
        if alarm.deadline() != next {
            alarm.as_mut().reset(next);
        }
        if alarm.as_mut().poll(cx).is_ready() {
            cx.waker().wake_by_ref();
        }
    }
}
