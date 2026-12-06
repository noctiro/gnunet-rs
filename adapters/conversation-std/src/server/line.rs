use crate::run::{Control, LineLease, LocalEvent, Mailbox};
use crate::{Event, LineReport};
use gnunet_types::Error as Fault;
use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

#[cfg_attr(
    target_pointer_width = "64",
    expect(
        clippy::large_enum_variant,
        reason = "The quota already covers one inline terminal report per slot; closing a line must not need an allocation"
    )
)]
enum State {
    Active {
        control: Arc<Control>,
        future: Pin<Box<dyn Future<Output = LineReport>>>,
    },
    Draining(LineReport),
}

pub(super) struct Line {
    id: u64,
    events: Mailbox,
    lease: LineLease,
    state: State,
}

pub(super) struct Retired {
    pub id: u64,
    pub report: LineReport,
    pub lease: LineLease,
}

impl Line {
    pub(super) fn new(
        id: u64,
        lease: LineLease,
        events: Mailbox,
        control: Arc<Control>,
        future: impl Future<Output = LineReport> + 'static,
    ) -> Self {
        Self {
            id,
            events,
            lease,
            state: State::Active {
                control,
                future: Box::pin(future),
            },
        }
    }

    pub(super) fn cancel(&self) {
        if let State::Active { control, .. } = &self.state {
            control.cancel(Fault::Cancelled);
        }
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if let State::Active { future, .. } = &mut self.state {
            let report = std::task::ready!(future.as_mut().poll(cx));
            // Release the completed coroutine and control before observers drain the mailbox.
            self.state = State::Draining(report);
        }
        Poll::Ready(())
    }

    pub(super) fn emit_next(&self, observe: &mut impl FnMut(Event)) -> bool {
        let Some(event) = self.events.take() else {
            return false;
        };
        self.events.take_activity();
        let client = self.id;
        observe(match event {
            LocalEvent::RegistrationAccepted => Event::RegistrationAccepted { client },
            LocalEvent::Identity { peer, epoch } => Event::Identity {
                client,
                peer,
                epoch,
            },
            LocalEvent::ChannelDestroyed {
                call,
                cid,
                channel,
                epoch,
                mq_current,
            } => Event::ChannelDestroyed {
                client,
                call,
                cid,
                channel,
                epoch,
                mq_current,
            },
            LocalEvent::CallClosed(report) => Event::CallClosed { client, report },
        });
        true
    }

    pub(super) fn take_activity(&self) -> bool {
        self.events.take_activity()
    }

    pub(super) fn take_retired(slot: &mut Option<Self>) -> Option<Retired> {
        let line = slot.take()?;
        match line.state {
            State::Draining(report) if line.events.is_empty() => Some(Retired {
                id: line.id,
                report,
                lease: line.lease,
            }),
            _ => {
                *slot = Some(line);
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Error, Limits,
        run::{Events, Registry},
    };
    use std::{cell::Cell, future::poll_fn, rc::Rc, task::Waker};

    #[test]
    fn completed_line_releases_task_before_last_event_and_quota() -> Result<(), Error> {
        let registry = Rc::new(Registry::new(Limits::default(), 0)?);
        let (lease, _quota) = registry.line(42)?;
        let events = Rc::new(Events::new(1)?);
        let control = Arc::new(Control::new(0));
        let weak_control = Arc::downgrade(&control);
        let retained = Rc::new(());
        let weak_retained = Rc::downgrade(&retained);
        let polls = Rc::new(Cell::new(0));
        let future = poll_fn({
            let polls = polls.clone();
            move |_| {
                polls.set(polls.get() + 1);
                if polls.get() == 1 {
                    return Poll::Pending;
                }
                // Keep this allocation in the coroutine even after Ready.
                let _held = &retained;
                Poll::Ready(LineReport {
                    calls_closed: 1,
                    ..LineReport::default()
                })
            }
        });
        let mut slot = Some(Line::new(42, lease, events.clone(), control, future));
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(
            slot.as_mut().ok_or(Fault::Stale)?.poll(&mut cx),
            Poll::Pending
        );
        assert!(Line::take_retired(&mut slot).is_none());
        assert!(weak_retained.upgrade().is_some());
        assert!(weak_control.upgrade().is_some());

        events.emit(LocalEvent::RegistrationAccepted)?;
        drop(events);
        assert_eq!(
            slot.as_mut().ok_or(Fault::Stale)?.poll(&mut cx),
            Poll::Ready(())
        );
        assert!(weak_retained.upgrade().is_none());
        assert!(weak_control.upgrade().is_none());
        assert!(Line::take_retired(&mut slot).is_none());
        assert_eq!(registry.pending(), 1);
        let row = slot.as_mut().ok_or(Fault::Stale)?;
        assert_eq!(row.poll(&mut cx), Poll::Ready(()));
        assert_eq!(polls.get(), 2);
        assert!(row.emit_next(&mut |event| {
            assert!(matches!(event, Event::RegistrationAccepted { client: 42 }));
        }));
        let retired = Line::take_retired(&mut slot).ok_or(Fault::NotReady)?;
        assert!(slot.is_none());
        assert_eq!(retired.id, 42);
        assert_eq!(retired.report.calls_closed, 1);
        assert_eq!(registry.pending(), 1);
        drop(retired);
        assert_eq!(registry.pending(), 0);
        Ok(())
    }
}
