//! Canonical admission and per-original-MQ frame/output/debt ownership.
use super::*;

impl<'id> App<'id> {
    fn retire_request(
        &mut self,
        core: &mut Engine<'id, '_, '_>,
        request: Request<'id>,
    ) -> Result<Event<'id>, Fault> {
        if core.request_client(request)? != self.client {
            return Err(Fault::StaleGeneration);
        }
        let replies = self.replies.as_mut().ok_or(Fault::Conflict)?;
        let remaining = NonZeroUsize::new(replies.count.get() - 1);
        if remaining.is_none() && !matches!(replies.next, Reply::Unprepared) {
            return Err(Fault::Conflict);
        }
        let info = core.request_info(request)?;
        core.retire_request(request)?;
        if let Some(count) = remaining {
            replies.count = count;
        } else {
            self.replies = None;
        }
        Ok(Event::Retired {
            client: self.client,
            request,
            info,
        })
    }
}

impl<'id, 'store, 'bytes> Server<'id, 'store, 'bytes> {
    /// Admit an actual canonical Unix/TCP accepted stream. ACL and real Unix
    /// credentials precede pure attach_client. Any rejection closes that source.
    pub fn admit(
        &mut self,
        accepted: AcceptedConnection,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<Option<Client<'id>>, Error> {
        let (connection, address, diagnostics) = accepted.into_parts();
        for diagnostic in diagnostics {
            observe(Event::Socket(SocketEvent::Diagnostic(diagnostic)));
        }
        let allowed = match address {
            PeerAddress::Tcp(peer) => self.options.access.allows(peer.ip()),
            PeerAddress::Unix => self.unix.allows(&connection)?,
        };
        if !allowed {
            drop(connection);
            observe(Event::Rejected(address));
            return Ok(None);
        }
        if self.shutdown.is_some() {
            drop(connection);
            return Err(Fault::Closed.into());
        }
        let framing = self.framing();
        let entry = self.apps.reserve_entry()?;
        let mut io = Framed::new(connection, framing)?;
        let client = match self.core.attach_client() {
            Ok(c) => c,
            Err(e) => {
                io.retire();
                return Err(e.into());
            }
        };
        entry.insert(App {
            client,
            io,
            blocked: false,
            replies: None,
            read_hard: None,
            cursor: 0,
        });
        self.report.accepted = self.report.accepted.saturating_add(1);
        observe(Event::Accepted(client));
        Ok(Some(client))
    }
    fn retire(
        &mut self,
        slot: PackedSlot,
        request: Request<'id>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        let event = self
            .apps
            .get_mut(slot)
            .ok_or(Fault::StaleGeneration)?
            .retire_request(&mut self.core, request)?;
        Self::note_retirement(&mut self.report, event, observe);
        Ok(())
    }
    fn note_retirement(
        report: &mut Report,
        event: Event<'id>,
        observe: &mut impl FnMut(Event<'id>),
    ) {
        report.retired_requests = report.retired_requests.saturating_add(1);
        observe(event);
    }

    pub(super) fn stop(
        &mut self,
        slot: PackedSlot,
        cause: CloseCause,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        let mut app = self
            .apps
            .remove_retaining_initial_capacity(slot)
            .ok_or(Fault::StaleGeneration)?;
        // Real close before core.client_lost and before original metadata release.
        app.io.retire();
        let client = app.client;
        drop(app);
        self.apps.reclaim_sparse_capacity();
        self.accept.client_closed();
        self.report.closed = self.report.closed.saturating_add(1);
        let mut loss = match self.core.client_lost(client, cause.fault()) {
            Ok(loss) => loss,
            Err(error) => {
                observe(Event::CleanupFailed(error));
                observe(Event::Closed {
                    client,
                    cause,
                    loss: None,
                });
                return Err(error.into());
            }
        };
        observe(Event::Closed {
            client,
            cause,
            loss: Some(loss.report()),
        });
        while let Some((request, info)) = loss.retire_next()? {
            Self::note_retirement(
                &mut self.report,
                Event::Retired {
                    client,
                    request,
                    info,
                },
                observe,
            );
        }
        Ok(())
    }
    pub(super) fn hard_limits(
        &mut self,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        let now = Instant::now();
        let due = self.apps.ordered_from(0).find_map(|(slot, app)| {
            if app.deadline().is_some_and(|until| now >= until) {
                Some((slot, CloseCause::Deadline))
            } else if self.shutdown.is_some() && app.replies.is_none() {
                Some((slot, CloseCause::Shutdown))
            } else {
                None
            }
        });
        if let Some((slot, cause)) = due {
            self.stop(slot, cause, observe)?;
            return Ok(true);
        }
        Ok(false)
    }
    fn input(
        &mut self,
        slot: PackedSlot,
        now: AbsoluteTime,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        let app = self.apps.get(slot).ok_or(Fault::StaleGeneration)?;
        let Some(bytes) = app.io.frame() else {
            return Ok(false);
        };
        let client = app.client;
        let kind = Frame::decode(bytes)?.header().message_type();
        if self.options.tolerant
            && kind != mt::VPN_CLIENT_REDIRECT_TO_IP
            && kind != mt::VPN_CLIENT_REDIRECT_TO_SERVICE
        {
            let app = self.apps.get_mut(slot).ok_or(Fault::StaleGeneration)?;
            if !app.io.release_frame() {
                return Err(Fault::Conflict.into());
            }
            app.read_hard = None;
            return Ok(true);
        }
        let request = match WireRequest::decode_with_profile(bytes, self.core.ipc_af()) {
            Ok(r) => r,
            Err(e) => {
                self.stop(slot, CloseCause::Fault(e.into()), observe)?;
                return Ok(true);
            }
        };
        let (count, until) = match &app.replies {
            Some(replies) if replies.count.get() >= self.limits.requests_per_client => {
                return self.backpressure(slot, observe);
            }
            Some(replies) => (
                replies.count.checked_add(1).ok_or(Fault::Overflow)?,
                replies.until,
            ),
            None => (NonZeroUsize::MIN, Self::hard(self.limits.send_timeout)?),
        };
        // Core guarantees every Capacity/validation/overflow refusal is before
        // business mutation. Retain this complete original RX while TX drains.
        match self.core.redirect(client, request, now) {
            Ok(request) => {
                let info = self.core.request_info(request)?;
                let app = self.apps.get_mut(slot).ok_or(Fault::StaleGeneration)?;
                if let Some(replies) = &mut app.replies {
                    replies.count = count;
                } else {
                    app.replies = Some(Replies {
                        count,
                        until,
                        next: Reply::Unprepared,
                    });
                }
                if !app.io.release_frame() {
                    return Err(Fault::Conflict.into());
                }
                app.read_hard = None;
                app.blocked = false;
                self.report.inputs = self.report.inputs.saturating_add(1);
                observe(Event::Input {
                    client,
                    request,
                    request_id: info.request_id,
                });
                Ok(true)
            }
            Err(Fault::Capacity | Fault::WouldBlock) => self.backpressure(slot, observe),
            Err(e) => {
                self.stop(slot, CloseCause::Fault(e.into()), observe)?;
                Ok(true)
            }
        }
    }
    fn backpressure(
        &mut self,
        slot: PackedSlot,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        let app = self.apps.get_mut(slot).ok_or(Fault::StaleGeneration)?;
        if app.blocked {
            return Ok(false);
        }
        app.blocked = true;
        observe(Event::Backpressured(app.client));
        Ok(true)
    }
    fn output(
        &mut self,
        slot: PackedSlot,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        let app = self.apps.get_mut(slot).ok_or(Fault::StaleGeneration)?;
        let client = app.client;
        let Some(replies) = &mut app.replies else {
            return Ok(false);
        };
        let held = match std::mem::take(&mut replies.next) {
            Reply::Unprepared => {
                let Some(prepared) = self.core.prepare_client(client)? else {
                    return Ok(false);
                };
                let effect = prepared.effect;
                let request = effect.request().ok_or(Fault::Conflict)?;
                let frame = match OwnedFrame::copy_from(prepared.bytes) {
                    Ok(frame) => frame,
                    Err(e) => {
                        self.core.reject_prepared(effect)?;
                        return Err(e.into());
                    }
                };
                Held {
                    frame,
                    output: Output { effect, request },
                }
            }
            Reply::Held(held) => held,
            Reply::Queued(output) => {
                replies.next = Reply::Queued(output);
                return Ok(false);
            }
        };
        match self.core.can_queue(held.output.effect) {
            Ok(()) => {}
            Err(Fault::Closed) => {
                self.core.reject_prepared(held.output.effect)?;
                self.retire(slot, held.output.request, observe)?;
                return Ok(true);
            }
            Err(e) => {
                replies.next = Reply::Held(held);
                return Err(e.into());
            }
        }
        let output = held.output;
        match app
            .io
            .enqueue_owned(held.frame, output.effect, Class::Ordinary)
        {
            Ok(()) => {
                replies.next = Reply::Queued(output);
                self.report.queued = self.report.queued.saturating_add(1);
                observe(Event::Queued {
                    client,
                    request: output.request,
                    effect: output.effect,
                });
                self.core.queued(output.effect)?;
                Ok(true)
            }
            Err(rejected) => {
                let error = rejected.reason;
                replies.next = Reply::Held(Held {
                    frame: rejected.value.0,
                    output,
                });
                if matches!(error, Fault::Capacity | Fault::WouldBlock) {
                    Ok(false)
                } else {
                    Err(error.into())
                }
            }
        }
    }
    fn write(
        &mut self,
        cx: &mut Context<'_>,
        slot: PackedSlot,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        let app = self.apps.get_mut(slot).ok_or(Fault::StaleGeneration)?;
        let Some(replies) = &mut app.replies else {
            return Poll::Pending;
        };
        let Reply::Queued(output) = replies.next else {
            return Poll::Pending;
        };
        let client = app.client;
        let progress = match app.io.poll_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => {
                self.stop(slot, CloseCause::Fault(e.into()), observe)?;
                return Poll::Ready(Ok(Progress::Activity));
            }
            Poll::Ready(Ok(progress)) => progress,
        };
        if progress.origin != output.effect {
            return Poll::Ready(Err(Fault::StaleGeneration.into()));
        }
        self.report.written_bytes = self
            .report
            .written_bytes
            .saturating_add(progress.bytes as u64);
        if progress.complete {
            self.report.written_frames = self.report.written_frames.saturating_add(1);
        }
        observe(Event::Write {
            client,
            request: output.request,
            bytes: progress.bytes,
            complete: progress.complete,
        });
        self.core.exposed(output.effect)?;
        if progress.complete {
            self.core.written(output.effect)?;
            replies.next = Reply::Unprepared;
            self.retire(slot, output.request, observe)?;
        }
        Poll::Ready(Ok(Progress::Activity))
    }
    fn retired(
        &mut self,
        slot: PackedSlot,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        let app = self.apps.get(slot).ok_or(Fault::StaleGeneration)?;
        if app.replies.is_none() {
            return Ok(false);
        }
        if let Some(request) = self.core.settled_request(app.client)? {
            self.retire(slot, request, observe)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
    fn read(
        &mut self,
        cx: &mut Context<'_>,
        slot: PackedSlot,
        now: AbsoluteTime,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        if self.shutdown.is_some() {
            return Poll::Pending;
        }
        let app = self.apps.get_mut(slot).ok_or(Fault::StaleGeneration)?;
        if app.io.frame().is_some() {
            return if self.input(slot, now, observe)? {
                Poll::Ready(Ok(Progress::Activity))
            } else {
                Poll::Pending
            };
        }
        match app.io.poll_read(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(ReadStep::Eof)) => {
                self.stop(slot, CloseCause::Eof, observe)?;
                Poll::Ready(Ok(Progress::Activity))
            }
            Poll::Ready(Err(e)) => {
                self.stop(slot, CloseCause::Fault(e.into()), observe)?;
                Poll::Ready(Ok(Progress::Activity))
            }
            Poll::Ready(Ok(ReadStep::Progress { .. })) => {
                if app.read_hard.is_none() {
                    app.read_hard = Some(Self::hard(self.limits.input_timeout)?);
                }
                Poll::Ready(Ok(Progress::Activity))
            }
        }
    }
    fn app(
        &mut self,
        cx: &mut Context<'_>,
        slot: PackedSlot,
        now: AbsoluteTime,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        const READ: usize = 2;
        let app = self.apps.get(slot).ok_or(Fault::StaleGeneration)?;
        if app.replies.is_none() {
            let result = self.read(cx, slot, now, observe);
            if result.is_ready()
                && let Some(app) = self.apps.get_mut(slot)
            {
                app.cursor = READ + 1;
            }
            return result;
        }
        let cursor = app.cursor;
        for n in 0..4 {
            let class = (cursor + n) % 4;
            let result = match class {
                0 => self.write(cx, slot, observe),
                1 => {
                    if self.output(slot, observe)? {
                        Poll::Ready(Ok(Progress::Activity))
                    } else {
                        Poll::Pending
                    }
                }
                READ => self.read(cx, slot, now, observe),
                _ => {
                    if self.retired(slot, observe)? {
                        Poll::Ready(Ok(Progress::Activity))
                    } else {
                        Poll::Pending
                    }
                }
            };
            if result.is_ready() {
                if let Some(app) = self.apps.get_mut(slot) {
                    app.cursor = (class + 1) % 4;
                }
                return result;
            }
        }
        Poll::Pending
    }
    pub(super) fn poll_apps(
        &mut self,
        cx: &mut Context<'_>,
        now: AbsoluteTime,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        let mut round = self.apps.round_from(self.app_cursor);
        while let Some(slot) = round.next(&self.apps) {
            let result = self.app(cx, slot, now, observe);
            if result.is_ready() {
                self.app_cursor = slot.after();
                return result;
            }
        }
        Poll::Pending
    }
}
