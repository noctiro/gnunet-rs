//! Native subscriber slots, I/O readiness and original estimate writes.

#[cfg(test)]
mod tests;

use gnunet_nse::owner::{Notification, NotificationId, Service, SubscriberId};
use gnunet_resources::{PackedSlot, PackedSlots};
use gnunet_service_runtime::{
    connection::Connection,
    framing::{Accounting, Budget, Class, FixedFrameSpare, Framed, Limits, ReadStep},
    readiness::ReadySlots,
};
use gnunet_types::Error;
use gnunet_wire::official::{Frame, message_type, nse};
use std::task::{Context, Poll, Waker};

pub(super) enum Event {
    Activity,
    EstimateWritten,
    Closed,
}

struct Started<'a> {
    id: SubscriberId<'a>,
    refresh_after_write: Option<[u8; nse::START_LEN]>,
}

struct Subscriber<'a> {
    framed: Framed<NotificationId<'a>>,
    wake: Waker,
    started: Option<Started<'a>>,
}

impl<'a> Subscriber<'a> {
    fn receive<const P: usize, const S: usize>(
        &mut self,
        service: &mut Service<'a, P, S>,
        slot: PackedSlot,
        tolerant: bool,
    ) -> Result<(), Error> {
        let frame = self.framed.frame().ok_or(Error::NotReady)?;
        if nse::decode_start(frame).is_err() {
            if !tolerant || Frame::decode(frame)?.header().message_type() == message_type::NSE_START
            {
                return Err(Error::Malformed);
            }
        } else if let Some(started) = &mut self.started {
            if self.framed.queued_frames() == 0 {
                match service.refresh_subscription(started.id, frame) {
                    Ok(()) | Err(Error::WouldBlock) => {}
                    Err(error) => return Err(error),
                }
            } else {
                started.refresh_after_write = Some(frame.try_into().map_err(|_| Error::Malformed)?);
            }
        } else {
            self.started = Some(Started {
                id: service.subscribe_at(slot.offset(), frame)?,
                refresh_after_write: None,
            });
        }
        if !self.framed.release_frame() {
            return Err(Error::NotReady);
        }
        Ok(())
    }

    fn poll<const P: usize, const S: usize>(
        &mut self,
        service: &mut Service<'a, P, S>,
        slot: PackedSlot,
        spare: &mut FixedFrameSpare,
        tolerant: bool,
    ) -> Poll<Result<Event, Error>> {
        if self.framed.frame().is_some() {
            return Poll::Ready(Ok(if self.receive(service, slot, tolerant).is_ok() {
                Event::Activity
            } else {
                Event::Closed
            }));
        }

        let mut cx = Context::from_waker(&self.wake);
        match self.framed.poll_write_reusing(&mut cx, spare) {
            Poll::Ready(Ok(progress)) if progress.complete => {
                service.notified(progress.origin)?;
                if let Some(started) = &mut self.started
                    && let Some(start) = started.refresh_after_write.take()
                {
                    service.refresh_subscription(started.id, &start)?;
                }
                return Poll::Ready(Ok(Event::EstimateWritten));
            }
            Poll::Ready(Ok(_)) => return Poll::Ready(Ok(Event::Activity)),
            Poll::Ready(Err(_)) => return Poll::Ready(Ok(Event::Closed)),
            Poll::Pending => {}
        }

        self.framed.poll_read(&mut cx).map(|result| {
            Ok(match result {
                Ok(ReadStep::Eof) | Err(_) => Event::Closed,
                Ok(_) => Event::Activity,
            })
        })
    }

    fn retire<const P: usize, const S: usize>(&mut self, service: &mut Service<'a, P, S>) {
        self.framed.retire();
        if let Some(started) = self.started.take() {
            let _retired = service.unsubscribe(started.id);
        }
    }
}

pub(super) struct Subscribers<'a> {
    rows: PackedSlots<Subscriber<'a>>,
    ready: ReadySlots,
    spare: FixedFrameSpare,
}

impl<'a> Subscribers<'a> {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            ready: ReadySlots::new(limit)?,
            spare: FixedFrameSpare::new(nse::ESTIMATE_LEN)?,
        })
    }

    pub(super) fn is_full(&self) -> bool {
        self.rows.is_full()
    }

    pub(super) fn attach(
        &mut self,
        connection: Connection,
        io_slice_bytes: usize,
    ) -> Result<(), Error> {
        let entry = self.rows.reserve_entry()?;
        let slot = entry.slot();
        self.ready.reserve(slot.offset())?;
        let mut framed = Framed::new(
            connection,
            Limits {
                frame_bytes: nse::ESTIMATE_LEN,
                ordinary: Budget {
                    frames: 1,
                    bytes: nse::ESTIMATE_LEN,
                },
                reserved: Budget::default(),
                accounting: Accounting::Retained,
                io_slice_bytes,
            },
        )?;
        framed.reserve(nse::ESTIMATE_LEN, Class::Ordinary)?;
        let wake = self.ready.install(slot.offset())?;
        entry.insert(Subscriber {
            framed,
            wake,
            started: None,
        });
        Ok(())
    }

    pub(super) fn queue(&mut self, notification: Notification<'a>) -> Result<(), Error> {
        let id = notification.subscriber();
        let slot = PackedSlot::from_offset(id.slot()).ok_or(Error::Stale)?;
        let subscriber = self.rows.get_mut(slot).ok_or(Error::Stale)?;
        if subscriber
            .started
            .as_ref()
            .is_none_or(|started| started.id != id)
        {
            return Err(Error::Stale);
        }
        let mut output = self.spare.prepare()?;
        notification.encode(output.bytes_mut())?;
        subscriber
            .framed
            .enqueue_owned(output.freeze(), notification.id(), Class::Ordinary)
            .map_err(|failure| failure.reason)?;
        // An idle subscriber has no write readiness interest yet.
        self.ready.schedule(slot.offset());
        Ok(())
    }

    pub(super) fn poll<const P: usize, const S: usize>(
        &mut self,
        cx: &mut Context<'_>,
        service: &mut Service<'a, P, S>,
        tolerant: bool,
    ) -> Poll<Result<Event, Error>> {
        if self.rows.is_empty() {
            return Poll::Pending;
        }
        self.ready.begin(cx.waker());
        while let Some(slot) = self.ready.pop().and_then(PackedSlot::from_offset) {
            let Some(subscriber) = self.rows.get_mut(slot) else {
                continue;
            };
            let Poll::Ready(result) = subscriber.poll(service, slot, &mut self.spare, tolerant)
            else {
                continue;
            };
            if matches!(result, Ok(Event::Closed)) {
                self.ready.remove(slot.offset());
                if let Some(mut subscriber) = self.rows.remove(slot) {
                    subscriber.retire(service);
                }
                self.rows.reclaim_sparse_capacity();
            } else {
                // A positive operation may not have registered a new native wake.
                self.ready.schedule(slot.offset());
            }
            return Poll::Ready(result);
        }
        if self.ready.is_pending() {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    pub(super) fn close_all<const P: usize, const S: usize>(
        &mut self,
        service: &mut Service<'a, P, S>,
    ) -> bool {
        let had_subscribers = !self.rows.is_empty();
        self.ready.clear();
        for subscriber in self.rows.values_mut() {
            subscriber.retire(service);
        }
        self.rows.clear();
        had_subscribers
    }
}
