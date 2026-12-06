use super::line::{Line, Retired};
use crate::Event;
use gnunet_service_runtime::readiness::ReadySlots;
use gnunet_types::Error;
use std::{
    mem::size_of,
    task::{Context, Poll, Waker},
};

/// Owns both a line and its wake registration until its original report is ready.
pub(super) struct Lines {
    slots: Vec<Option<Line>>,
    ready: ReadySlots,
    live: usize,
    limit: usize,
}

impl Lines {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        let ready = ReadySlots::new(limit)?;
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(limit)
            .map_err(|_| Error::Capacity)?;
        Ok(Self {
            slots,
            ready,
            live: 0,
            limit,
        })
    }

    pub(super) fn planned_storage_bytes(limit: usize) -> Result<usize, Error> {
        Self::storage_bytes(limit, limit)
    }

    pub(super) fn storage_commitment_bytes(&self) -> Result<usize, Error> {
        Self::storage_bytes(self.limit, self.slots.capacity())
    }

    fn storage_bytes(limit: usize, capacity: usize) -> Result<usize, Error> {
        let readiness = ReadySlots::storage_commitment_bytes(limit)?;
        capacity
            .checked_mul(size_of::<Option<Line>>())
            .and_then(|bytes| bytes.checked_add(readiness))
            .ok_or(Error::Overflow)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.live == 0
    }

    pub(super) fn has_room(&self) -> bool {
        self.live < self.limit
    }

    pub(super) fn insert(&mut self, line: impl FnOnce() -> Line) -> Result<(), Error> {
        if !self.has_room() {
            return Err(Error::Capacity);
        }
        let index = self
            .slots
            .iter()
            .position(Option::is_none)
            .unwrap_or(self.slots.len());
        self.ready.reserve(index)?;
        let line = line();
        drop(self.ready.install(index)?);
        if let Some(slot) = self.slots.get_mut(index) {
            *slot = Some(line);
        } else {
            self.slots.push(Some(line));
        }
        self.live += 1;
        Ok(())
    }

    pub(super) fn cancel(&self) {
        for line in self.slots.iter().flatten() {
            line.cancel();
        }
        self.ready.schedule_all();
    }

    fn take_retired(&mut self, index: usize) -> Result<Retired, Error> {
        let retired = Line::take_retired(&mut self.slots[index]).ok_or(Error::NotReady)?;
        self.ready.remove(index);
        self.live -= 1;
        while self.slots.last().is_some_and(Option::is_none) {
            self.slots.pop();
        }
        Ok(retired)
    }

    /// Ready(None) means the line made progress and still owns its slot.
    pub(super) fn poll(
        &mut self,
        cx: &mut Context<'_>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Option<Retired>, Error>> {
        if self.is_empty() {
            return Poll::Pending;
        }
        self.ready.begin(cx.waker());
        while let Some((index, wake)) = self.ready.pop_with_waker() {
            let row = self.slots[index].as_mut().ok_or(Error::Stale)?;
            if row.emit_next(observe) {
                self.ready.schedule(index);
                return Poll::Ready(Ok(None));
            }
            let ready = row.poll(&mut Context::from_waker(&wake)).is_ready();
            if row.emit_next(observe) || row.take_activity() {
                // A mailbox drained by the caller may need no native wake.
                self.ready.schedule(index);
                return Poll::Ready(Ok(None));
            }
            if ready {
                return Poll::Ready(self.take_retired(index).map(Some));
            }
        }
        if self.ready.is_pending() {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    pub(super) fn slots(&self) -> std::ops::Range<usize> {
        0..self.slots.len()
    }

    pub(super) fn retire_slot(
        &mut self,
        index: usize,
        observe: &mut impl FnMut(Event),
    ) -> Result<Option<Retired>, Error> {
        let Some(row) = self.slots.get_mut(index).and_then(Option::as_mut) else {
            return Ok(None);
        };
        // Make room for terminal call reports before synchronously stopping the line.
        while row.emit_next(observe) {}
        let ready = row.poll(&mut Context::from_waker(Waker::noop())).is_ready();
        while row.emit_next(observe) {}
        if !ready {
            // A later asynchronous poll must restore the original source waker.
            self.ready.schedule(index);
            return Err(Error::NotReady);
        }
        self.take_retired(index).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Limits, LineReport,
        run::{Control, Events, LocalEvent, Registry},
    };
    use std::{
        cell::Cell,
        future::poll_fn,
        rc::Rc,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::Wake,
    };

    #[derive(Default)]
    struct Wakes(AtomicUsize);

    impl Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn releasing_the_last_call_wakes_only_its_parked_outgoing_waiter() -> Result<(), crate::Error> {
        let limits = Limits {
            clients: 3,
            calls: 1,
            ..Limits::default()
        };
        let registry = Rc::new(Registry::new(limits, 0)?);
        let (_holding_line, holding) = registry.line(1)?;
        let held = holding.try_acquire()?;
        let (waiting_line, waiting) = registry.line(2)?;
        let events = Rc::new(Events::new(1)?);
        let mut lines = Lines::new(limits.clients)?;
        let waiter = {
            let events = events.clone();
            async move {
                let result = poll_fn(|cx| waiting.poll_acquire(cx))
                    .await
                    .and_then(|call| {
                        events.emit(LocalEvent::RegistrationAccepted)?;
                        drop(call);
                        Ok(())
                    });
                LineReport {
                    primary: result.err().map(Into::into),
                    ..LineReport::default()
                }
            }
        };
        lines.insert(|| Line::new(2, waiting_line, events, Arc::new(Control::new(0)), waiter))?;
        let (idle_line, _idle_quota) = registry.line(3)?;
        let idle_polls = Rc::new(Cell::new(0));
        let idle_control = Arc::new(Control::new(0));
        let idle = poll_fn({
            let idle_polls = idle_polls.clone();
            let control = idle_control.clone();
            move |_| {
                idle_polls.set(idle_polls.get() + 1);
                match control.reason() {
                    Some(reason) => Poll::Ready(LineReport {
                        primary: Some(reason.into()),
                        ..LineReport::default()
                    }),
                    None => Poll::Pending,
                }
            }
        });
        let events = Rc::new(Events::new(1)?);
        lines.insert(|| Line::new(3, idle_line, events, idle_control, idle))?;

        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        let mut events = Vec::new();
        let mut observe = |event| events.push(event);
        assert!(lines.poll(&mut cx, &mut observe).is_pending());
        assert_eq!(idle_polls.get(), 1);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 0);

        drop(held);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert!(matches!(
            lines.poll(&mut cx, &mut observe),
            Poll::Ready(Ok(None))
        ));
        let Poll::Ready(Ok(Some(retired))) = lines.poll(&mut cx, &mut observe) else {
            return Err(Error::NotReady.into());
        };
        assert_eq!(retired.id, 2);
        assert!(retired.report.primary.is_none());
        assert!(matches!(
            &events[..],
            [Event::RegistrationAccepted { client: 2 }]
        ));
        assert_eq!(idle_polls.get(), 1);
        drop(retired);

        lines.cancel();
        let Poll::Ready(Ok(Some(cancelled))) = lines.poll(&mut cx, &mut |_| {}) else {
            return Err(Error::NotReady.into());
        };
        assert_eq!(cancelled.id, 3);
        assert!(matches!(
            cancelled.report.primary,
            Some(crate::Error::Protocol(Error::Cancelled))
        ));
        assert_eq!(idle_polls.get(), 2);
        assert!(lines.is_empty());
        Ok(())
    }
}
