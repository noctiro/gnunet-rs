//! Real application sockets, canonical admission and immutable bounded output.
use super::*;
impl<'id, 'slots> Server<'id, 'slots> {
    /// Admit one actual canonically initialized socket after address policy and
    /// kernel Unix credentials. No pure client exists for an unadmitted source.
    pub fn admit(
        &mut self,
        accepted: AcceptedConnection,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<Option<CoreClient>, Error> {
        let (connection, address, diagnostics) = accepted.into_parts();
        for diagnostic in diagnostics {
            observe(Event::Socket(SocketEvent::Diagnostic(diagnostic)));
        }
        let allowed = match address {
            PeerAddress::Tcp(p) => self.options.access.allows(p.ip()),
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
        let limits = self.framing();
        let entry = self.apps.reserve_entry()?;
        let mut io = Framed::new(connection, limits)?;
        let client = match self.core.connect() {
            Ok(c) => c,
            Err(e) => {
                io.retire();
                return Err(e.into());
            }
        };
        entry.insert(App {
            client: client.clone(),
            io,
            held: None,
            cursor: 0,
            read_hard: None,
        });
        self.report.accepted = self.report.accepted.saturating_add(1);
        observe(Event::Accepted(client.clone()));
        Ok(Some(client))
    }
    pub(super) fn stop_app(
        &mut self,
        slot: PackedSlot,
        cause: CloseCause,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        let mut app = self
            .apps
            .remove_retaining_initial_capacity(slot)
            .ok_or(Fault::Stale)?;
        app.io.retire();
        app.held = None;
        self.apps.reclaim_sparse_capacity();
        self.accept.client_closed();
        self.core.client_closed(&app.client)?;
        self.report.closed = self.report.closed.saturating_add(1);
        observe(Event::Closed {
            client: app.client,
            cause,
        });
        Ok(())
    }
    pub(super) fn app_slot(&self, client: &CoreClient) -> Option<PackedSlot> {
        self.apps
            .iter()
            .find_map(|(slot, app)| (app.client == *client).then_some(slot))
    }
    fn app_frame(
        &mut self,
        slot: PackedSlot,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        let Some(app) = self.apps.get(slot) else {
            return Ok(false);
        };
        let Some(bytes) = app.io.frame() else {
            return Ok(false);
        };
        let client = app.client.clone();
        // Actual CADET has no oversized-element fragmentation protocol. Reject
        // an impossible ADD at its real source before accepting set membership.
        let frame = Frame::decode(bytes)?;
        if frame.header().message_type() == mt::SETU_ADD
            && bytes.len().saturating_sub(8) > MAX_APPLICATION_MESSAGE_SIZE - 8
        {
            self.stop_app(slot, CloseCause::Fault(Fault::TooLarge.into()), observe)?;
            return Ok(true);
        }
        let now = self.now()?;
        let expires = self.expires(now)?;
        let result = self.core.receive_client(&client, bytes, now, expires);
        match result {
            Ok(_) => {
                let app = self.apps.get_mut(slot).ok_or(Fault::Stale)?;
                if !app.io.release_frame() {
                    return Err(Fault::Stale.into());
                }
                self.report.inputs = self.report.inputs.saturating_add(1);
                observe(Event::Input(client));
                Ok(true)
            }
            Err(Fault::Unsupported) if self.options.tolerant => {
                self.apps
                    .get_mut(slot)
                    .ok_or(Fault::Stale)?
                    .io
                    .release_frame();
                Ok(true)
            }
            Err(e) => {
                self.stop_app(slot, CloseCause::Fault(e.into()), observe)?;
                Ok(true)
            }
        }
    }
    fn app(
        &mut self,
        cx: &mut Context<'_>,
        slot: PackedSlot,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        for n in 0..3 {
            let class = (self.apps.get(slot).ok_or(Fault::Stale)?.cursor + n) % 3;
            let result = match class {
                0 => {
                    let written = self
                        .apps
                        .get_mut(slot)
                        .ok_or(Fault::Stale)?
                        .io
                        .poll_write(cx);
                    match written {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(Err(e)) => {
                            self.stop_app(slot, CloseCause::Fault(e.into()), observe)?;
                            Poll::Ready(Ok(Progress::Activity))
                        }
                        Poll::Ready(Ok(p)) => {
                            let app = self.apps.get(slot).ok_or(Fault::Stale)?;
                            if p.complete {
                                self.report.written_frames =
                                    self.report.written_frames.saturating_add(1);
                            }
                            self.report.written_bytes =
                                self.report.written_bytes.saturating_add(p.bytes as u64);
                            observe(Event::Write {
                                client: app.client.clone(),
                                bytes: p.bytes,
                                complete: p.complete,
                            });
                            Poll::Ready(Ok(Progress::Activity))
                        }
                    }
                }
                1 => {
                    if self
                        .apps
                        .get(slot)
                        .ok_or(Fault::Stale)?
                        .io
                        .frame()
                        .is_some()
                    {
                        if self.app_frame(slot, observe)? {
                            Poll::Ready(Ok(Progress::Activity))
                        } else {
                            Poll::Pending
                        }
                    } else {
                        match self
                            .apps
                            .get_mut(slot)
                            .ok_or(Fault::Stale)?
                            .io
                            .poll_read(cx)
                        {
                            Poll::Pending => Poll::Pending,
                            Poll::Ready(Ok(ReadStep::Progress { complete, .. })) => {
                                let hard = self.hard()?;
                                let app = self.apps.get_mut(slot).ok_or(Fault::Stale)?;
                                if complete {
                                    app.read_hard = None;
                                } else {
                                    app.read_hard.get_or_insert(hard);
                                }
                                Poll::Ready(Ok(Progress::Activity))
                            }
                            Poll::Ready(Ok(ReadStep::Eof)) => {
                                self.stop_app(slot, CloseCause::Eof, observe)?;
                                Poll::Ready(Ok(Progress::Activity))
                            }
                            Poll::Ready(Err(e)) => {
                                self.stop_app(slot, CloseCause::Fault(e.into()), observe)?;
                                Poll::Ready(Ok(Progress::Activity))
                            }
                        }
                    }
                }
                _ => {
                    let app = self.apps.get_mut(slot).ok_or(Fault::Stale)?;
                    if let Some((frame, hard)) = app.held.take() {
                        match app.io.enqueue_owned(frame, hard, Class::Ordinary) {
                            Ok(()) => {
                                observe(Event::Queued(app.client.clone()));
                                Poll::Ready(Ok(Progress::Activity))
                            }
                            Err(rejected) => {
                                let reason = rejected.reason;
                                app.held = Some(rejected.value);
                                if matches!(reason, Fault::Capacity | Fault::WouldBlock) {
                                    Poll::Pending
                                } else {
                                    return Poll::Ready(Err(reason.into()));
                                }
                            }
                        }
                    } else {
                        Poll::Pending
                    }
                }
            };
            if result.is_ready() {
                if let Some(app) = self.apps.get_mut(slot) {
                    app.cursor = (class + 1) % 3;
                }
                return result;
            }
        }
        Poll::Pending
    }
    pub(super) fn poll_apps(
        &mut self,
        cx: &mut Context<'_>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        let limit = self.apps.limit();
        for (start, end) in [(self.cursor, limit), (0, self.cursor)] {
            let mut next = start;
            while let Some(slot) = self.apps.first_slot_from(next)
                && slot.offset() < end
            {
                next = slot.after();
                let p = self.app(cx, slot, observe);
                if p.is_ready() {
                    self.cursor = next % limit;
                    return p;
                }
            }
        }
        Poll::Pending
    }
    fn queue_app(
        &mut self,
        client: &CoreClient,
        size: Result<usize, Fault>,
        encode: impl FnOnce(&mut [u8]) -> Result<usize, Fault>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        let Some(slot) = self.app_slot(client) else {
            return Ok(());
        };
        let size = match size.and_then(|size| {
            if size <= self.limits.frame_bytes {
                Ok(size)
            } else {
                Err(Fault::Capacity)
            }
        }) {
            Ok(size) => size,
            // The official wrapper must fit as one frame, even for a terminal result.
            Err(error) => return self.stop_app(slot, CloseCause::Fault(error.into()), observe),
        };
        let mut bytes = buffer(size)?;
        let n = match encode(&mut bytes) {
            Ok(n) => n,
            Err(error) => return self.stop_app(slot, CloseCause::Fault(error.into()), observe),
        };
        bytes.truncate(n);
        let hard = self.hard()?;
        let app = self.apps.get_mut(slot).ok_or(Fault::Stale)?;
        if app.held.is_some() {
            self.stop_app(slot, CloseCause::Fault(Fault::Capacity.into()), observe)?;
            return Ok(());
        }
        match app
            .io
            .enqueue_owned(OwnedFrame::new(bytes), hard, Class::Ordinary)
        {
            Ok(()) => {
                observe(Event::Queued(client.clone()));
            }
            Err(rejected) => {
                if matches!(rejected.reason, Fault::Capacity | Fault::WouldBlock) {
                    app.held = Some(rejected.value);
                } else {
                    self.stop_app(slot, CloseCause::Fault(rejected.reason.into()), observe)?;
                }
            }
        }
        Ok(())
    }
    pub(super) fn results(&mut self, observe: &mut impl FnMut(Event<'id>)) -> Result<bool, Error> {
        if let Some(incoming) = self.core.next_incoming()? {
            self.queue_app(
                &incoming.client,
                incoming.encoded_len(),
                |bytes| incoming.encode(bytes),
                observe,
            )?;
            return Ok(true);
        }
        if let Some(result) = self.core.next_result() {
            self.queue_app(
                &result.client,
                result.encoded_len(),
                |bytes| result.encode(bytes),
                observe,
            )?;
            return Ok(true);
        }
        Ok(false)
    }
}
