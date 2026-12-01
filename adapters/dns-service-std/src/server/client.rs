//! Framing and scheduling of one original DNS client connection.

use super::{Client, Effect, Error, Event, Fault, Progress, Server, core};
use core::CallbackWork;
use gnunet_service_runtime::framing::{Class, Framed, ReadStep};
use gnunet_wire::official::{Frame, FrameBuffer, message_type};
use std::task::{Context, Poll, Waker};
use tokio::time::Instant;

pub(super) type Queued<'id> = (Effect<'id>, usize, usize);

pub(super) struct App<'id> {
    pub(super) client: Client<'id>,
    io: Framed<Effect<'id>>,
    wake: Waker,
    input_until: Option<Instant>,
    read_first: bool,
}

impl<'id> App<'id> {
    pub(super) fn new(
        client: Client<'id>,
        io: Framed<Effect<'id>>,
        wake: Waker,
        init_until: Instant,
    ) -> Self {
        Self {
            client,
            io,
            wake,
            input_until: Some(init_until),
            read_first: true,
        }
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.input_until
    }

    pub(super) fn retire(&mut self) -> Option<Queued<'id>> {
        let queued = self.io.front_origin().map(|effect| {
            let written = self.io.written_prefix_bytes();
            // The DNS MQ admits one original frame, so the suffix belongs to this effect.
            (effect, written, written + self.io.remaining_bytes())
        });
        self.io.retire();
        queued
    }

    fn release_input(&mut self) -> Result<(), Fault> {
        if !self.io.release_frame() {
            return Err(Fault::Conflict);
        }
        self.input_until = None;
        Ok(())
    }
}

impl<'id> Server<'id> {
    fn consume_client_frame(
        &mut self,
        client: Client<'id>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        let app = self.apps.get_mut(client).ok_or(Fault::StaleGeneration)?;
        let bytes = app.io.frame().ok_or(Fault::Conflict)?;
        let header = Frame::decode(bytes)?.header();
        if self.options.tolerant
            && !matches!(
                header.message_type(),
                message_type::DNS_CLIENT_INIT | message_type::DNS_CLIENT_RESPONSE
            )
        {
            app.release_input()?;
            return Ok(());
        }
        let result = match core::wire::Request::decode(bytes) {
            Ok(core::wire::Request::Init { flags }) => self.core.init(client, flags),
            Ok(core::wire::Request::Reply { id, decision }) => {
                self.core.reply(client, id, decision).map(|effect| {
                    if let Some(effect) = effect {
                        self.callback_deadlines.remove(effect);
                    } else {
                        self.report.client_responses_discarded =
                            self.report.client_responses_discarded.saturating_add(1);
                    }
                })
            }
            Err(e) => Err(e),
        };
        if let Err(e) = result {
            self.close_client(client, e.into(), observe)?;
            return Ok(());
        }
        app.release_input()?;
        self.report.inputs = self.report.inputs.saturating_add(1);
        observe(Event::Input(client));
        Ok(())
    }

    pub(super) fn queue_callback(
        &mut self,
        client: Client<'id>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        let Some(app) = self.apps.get_mut(client) else {
            return Ok(false);
        };
        let Some(CallbackWork::Send(request)) = self.core.next_callback(client)? else {
            return Err(Fault::Conflict.into());
        };
        if app.io.front_origin().is_some() {
            return Err(Fault::Conflict.into());
        }
        let previous_deadline = app.deadline();
        let until = Instant::now()
            .checked_add(self.limits.callback_lifetime)
            .ok_or(Fault::Overflow)?;
        self.callback_deadlines.reserve(request)?;
        let len = self.core.client_frame_len(request, client)?;
        let mut frame = FrameBuffer::zeroed(len, 0)?;
        let (effect, used) = self
            .core
            .prepare_client(request, client, frame.bytes_mut())?;
        debug_assert_eq!(used, len);
        match app
            .io
            .enqueue_owned(frame.freeze(), effect, Class::Ordinary)
        {
            Ok(()) => {
                self.core.queued(effect)?;
                self.callback_deadlines.arm(effect, until);
                self.apps.made_progress(client, previous_deadline);
                observe(Event::Queued(effect));
                Ok(true)
            }
            Err(rejected) => {
                self.core.reject_prepared(effect)?;
                if matches!(rejected.reason, Fault::Capacity | Fault::WouldBlock) {
                    Ok(false)
                } else {
                    Err(rejected.reason.into())
                }
            }
        }
    }

    fn read_client(
        &mut self,
        client: Client<'id>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        let app = self.apps.get_mut(client).ok_or(Fault::StaleGeneration)?;
        if app.io.frame().is_some() {
            self.consume_client_frame(client, observe)?;
            return Poll::Ready(Ok(Progress::Activity));
        }
        match app.io.poll_read(&mut Context::from_waker(&app.wake)) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(ReadStep::Eof)) => {
                self.close_client(client, Fault::Closed.into(), observe)?;
            }
            Poll::Ready(Err(e)) => self.close_client(client, e.into(), observe)?,
            Poll::Ready(Ok(ReadStep::Progress { .. })) => {
                if app.input_until.is_none() {
                    app.input_until = Some(
                        Instant::now()
                            .checked_add(self.limits.input_lifetime)
                            .ok_or(Fault::Overflow)?,
                    );
                }
            }
        }
        Poll::Ready(Ok(Progress::Activity))
    }

    fn write_client(
        &mut self,
        client: Client<'id>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        let app = self.apps.get_mut(client).ok_or(Fault::StaleGeneration)?;
        if app.io.front_origin().is_none() {
            return Poll::Pending;
        }
        match app.io.poll_write(&mut Context::from_waker(&app.wake)) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => self.close_client(client, e.into(), observe)?,
            Poll::Ready(Ok(p)) => {
                self.core.exposed(p.origin)?;
                if p.complete {
                    self.core.written(p.origin)?;
                    self.report.callbacks_written = self.report.callbacks_written.saturating_add(1);
                }
                self.report.bytes_written =
                    self.report.bytes_written.saturating_add(p.bytes as u64);
                observe(Event::Written {
                    effect: p.origin,
                    bytes: p.bytes,
                    complete: p.complete,
                });
            }
        }
        Poll::Ready(Ok(Progress::Activity))
    }

    pub(super) fn poll_client_io(
        &mut self,
        client: Client<'id>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        let app = self.apps.get_mut(client).ok_or(Fault::StaleGeneration)?;
        let read_first = app.read_first;
        let previous_deadline = app.deadline();
        for read in [read_first, !read_first] {
            let result = if read {
                self.read_client(client, observe)
            } else {
                self.write_client(client, observe)
            };
            if result.is_ready() {
                if let Some(app) = self.apps.get_mut(client) {
                    app.read_first = !read;
                    self.apps.made_progress(client, previous_deadline);
                }
                return result;
            }
        }
        Poll::Pending
    }
}
