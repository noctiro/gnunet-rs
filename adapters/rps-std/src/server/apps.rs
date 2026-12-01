//! Original accepted sources and retained immutable response writes.
use super::*;
use gnunet_resources::try_reserve_bounded_deque;

impl App<'_> {
    fn release_input(&mut self, accepted: bool) -> Result<(), Fault> {
        if !self.io.as_mut().ok_or(Fault::Closed)?.release_frame() {
            return Err(Fault::Conflict);
        }
        self.partial = None;
        if accepted {
            self.first = None;
        }
        Ok(())
    }

    fn pop_write(&mut self) {
        if let Some(write) = self.writes.pop_front() {
            self.output_bytes -= write.charge;
        }
    }
}

impl<'id, 'slots> Server<'id, 'slots> {
    /// Admit an actual initialized source using the standard ACL and kernel
    /// credentials before creating a pure client generation.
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
            PeerAddress::Tcp(ip) => self.options.access.allows(ip.ip()),
            PeerAddress::Unix => self.unix.allows(&connection)?,
        };
        if !allowed {
            drop(connection);
            observe(Event::Rejected(address));
            return Ok(None);
        }
        if self.failed || self.shutdown.is_some() {
            drop(connection);
            return Err(Fault::Closed.into());
        }
        let framing = self.framing();
        let entry = self.apps.reserve()?;
        let first = Instant::now()
            .checked_add(self.limits.first_input)
            .ok_or(Fault::Overflow)?;
        let mut io = Framed::new(connection, framing)?;
        let client = match self.core.attach_client() {
            Ok(client) => client,
            Err(error) => {
                io.retire();
                return Err(error.into());
            }
        };
        let _slot = entry.insert(App {
            client,
            io: Some(io),
            writes: VecDeque::new(),
            output_bytes: 0,
            first: Some(first),
            partial: None,
            cursor: 0,
            retire_reason: Fault::Closed,
        });
        self.report.accepted = self.report.accepted.saturating_add(1);
        observe(Event::Accepted(client));
        Ok(Some(client))
    }
    pub(super) fn stop_app(
        &mut self,
        index: Slot,
        cause: CloseCause,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        let source = self
            .apps
            .edit(index, |app| {
                let io = app.io.take()?;
                app.first = None;
                app.partial = None;
                app.retire_reason = match &cause {
                    CloseCause::Eof => Fault::Closed,
                    CloseCause::Shutdown => Fault::Cancelled,
                    CloseCause::Deadline => Fault::Deadline,
                    CloseCause::Fault(Error::Protocol(error)) => *error,
                    CloseCause::Fault(Error::Cadet(cadet::Error::Protocol(error))) => *error,
                    CloseCause::Fault(Error::Entropy(_)) => Fault::Unavailable,
                    CloseCause::Fault(_) => Fault::Io,
                };
                Some((app.client, io))
            })
            .ok_or(Fault::Stale)?;
        if let Some((client, mut io)) = source {
            io.retire();
            drop(io);
            self.accept.client_closed();
            self.report.closed = self.report.closed.saturating_add(1);
            observe(Event::Closed { client, cause });
        }
        self.retire_app(index, observe)
    }
    fn retire_app(
        &mut self,
        index: Slot,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        let app = self.apps.get(index).ok_or(Fault::Stale)?;
        if app.io.is_some() {
            return Err(Fault::Conflict.into());
        }
        let client = app.client;
        let reason = app.retire_reason;
        while let Some(write) = self.apps.get(index).ok_or(Fault::Stale)?.writes.front() {
            let (id, admitted, outcome) = (
                write.id,
                write.admitted,
                if write.completed {
                    Completion::Written
                } else if write.written == 0 {
                    Completion::Unsent(reason)
                } else {
                    Completion::Lost(reason)
                },
            );
            self.terminal(id, outcome, admitted, observe)?;
            self.apps.edit(index, App::pop_write).ok_or(Fault::Stale)?;
        }
        match self.core.detach_client(client) {
            Ok(()) | Err(Fault::StaleGeneration) => {}
            Err(error) => return Err(error.into()),
        }
        drop(self.apps.remove(index).ok_or(Fault::Stale)?);
        Ok(())
    }
    fn app_input(
        &mut self,
        index: Slot,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        let app = self.apps.get(index).ok_or(Fault::Stale)?;
        let Some(frame) = app.io.as_ref().and_then(|io| io.frame()) else {
            return Ok(false);
        };
        let client = app.client;
        let request = match ClientRequest::decode(frame) {
            Ok(request) => request,
            Err(Fault::Unsupported) if self.options.tolerant => {
                self.apps
                    .edit(index, |app| app.release_input(false))
                    .ok_or(Fault::Stale)??;
                return Ok(true);
            }
            Err(error) => {
                self.stop_app(index, CloseCause::Fault(error.into()), observe)?;
                return Ok(true);
            }
        };
        // Reserve seed metadata before the atomic pure request transition.
        let group = self.core.client_group(client)?;
        if let ClientRequest::Seed { peers } = request {
            let mut additional = 0usize;
            for (i, peer) in peers.iter().enumerate() {
                if !peers[..i].contains(peer)
                    && !self
                        .seeds
                        .iter()
                        .any(|s| s.group == group && s.peer == *peer)
                {
                    additional = additional.checked_add(1).ok_or(Fault::Overflow)?;
                }
            }
            if self
                .seeds
                .len()
                .checked_add(additional)
                .is_none_or(|n| n > self.limits.seed_peers)
            {
                self.stop_app(index, CloseCause::Fault(Fault::Capacity.into()), observe)?;
                return Ok(true);
            }
            self.seeds
                .try_reserve(additional)
                .map_err(|_| Fault::Capacity)?;
        }
        let now = self.now()?;
        let result =
            self.core
                .client_request(client, request, now, &mut self.random, &mut self.rank);
        match result {
            Ok(()) => {
                if let ClientRequest::Seed { peers } = request {
                    for peer in peers {
                        if !self
                            .seeds
                            .iter()
                            .any(|s| s.group == group && s.peer == *peer)
                        {
                            self.seeds.push(Seed { group, peer: *peer });
                        }
                    }
                }
                self.apps
                    .edit(index, |app| app.release_input(true))
                    .ok_or(Fault::Stale)??;
                self.report.inputs = self.report.inputs.saturating_add(1);
                observe(Event::Input(client));
                Ok(true)
            }
            Err(Fault::WouldBlock | Fault::NotReady) => Ok(false),
            Err(error) => {
                let error = self
                    .core_result::<()>(Err(error))
                    .err()
                    .ok_or(Fault::Conflict)?;
                self.stop_app(index, CloseCause::Fault(error), observe)?;
                Ok(true)
            }
        }
    }
    pub(super) fn queue_client(
        &mut self,
        id: EffectId<'id>,
        client: Client<'id>,
        frame: OwnedFrame,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        let index = self
            .apps
            .iter()
            .find_map(|(slot, app)| (app.client == client && app.io.is_some()).then_some(slot));
        let Some(index) = index else {
            self.reject(id, Fault::Closed, observe)?;
            return Ok(true);
        };
        let origin = self.next_output.checked_add(1).ok_or(Fault::Overflow)?;
        let hard = self.hard()?;
        let limits = self.limits;
        let queued = self
            .apps
            .edit(index, |app| {
                let charge = frame.retained_bytes();
                let io = app.io.as_mut().ok_or(Fault::Closed)?;
                if charge > limits.output_bytes - app.output_bytes
                    || !io.capacity(frame.len(), Class::Ordinary)
                {
                    return Err(Fault::Capacity);
                }
                try_reserve_bounded_deque(&mut app.writes, limits.output_frames, 1)?;
                io.enqueue_owned(frame, origin, Class::Ordinary)
                    .map_err(|rejected| rejected.reason)?;
                app.writes.push_back(Write {
                    id,
                    origin,
                    hard,
                    charge,
                    written: 0,
                    completed: false,
                    admitted: false,
                });
                app.output_bytes += charge;
                Ok(())
            })
            .ok_or(Fault::Stale)?;
        if let Err(error) = queued {
            self.stop_app(index, CloseCause::Fault(error.into()), observe)?;
            return Ok(true);
        }
        self.next_output = origin;
        self.core.admit_effect(id)?;
        self.apps
            .edit(index, |app| {
                app.writes.back_mut().ok_or(Fault::Stale)?.admitted = true;
                Ok::<(), Fault>(())
            })
            .ok_or(Fault::Stale)??;
        observe(Event::Queued { client, effect: id });
        Ok(true)
    }
    fn app_step(
        &mut self,
        index: Slot,
        cx: &mut Context<'_>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        for offset in 0..2 {
            let selected = (self.apps.get(index).ok_or(Fault::Stale)?.cursor + offset) % 2;
            let result = if selected == 0 {
                let result = self
                    .apps
                    .edit(index, |app| app.io.as_mut().map(|io| io.poll_write(cx)))
                    .flatten()
                    .ok_or(Fault::Closed)?;
                match result {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(error)) => {
                        self.stop_app(index, CloseCause::Fault(error.into()), observe)?;
                        Poll::Ready(Ok(Progress::Activity))
                    }
                    Poll::Ready(Ok(progress)) => {
                        let (client, id) = self
                            .apps
                            .edit(index, |app| {
                                let write = app.writes.front_mut().ok_or(Fault::Stale)?;
                                if write.origin != progress.origin || !write.admitted {
                                    return Err(Fault::Conflict);
                                }
                                write.written = write
                                    .written
                                    .checked_add(progress.bytes)
                                    .ok_or(Fault::Overflow)?;
                                write.completed = progress.complete;
                                Ok((app.client, write.id))
                            })
                            .ok_or(Fault::Stale)??;
                        self.report.written_bytes = self
                            .report
                            .written_bytes
                            .saturating_add(progress.bytes as u64);
                        observe(Event::Write {
                            client,
                            effect: id,
                            bytes: progress.bytes,
                            complete: progress.complete,
                        });
                        if progress.complete {
                            self.terminal(id, Completion::Written, true, observe)?;
                            self.apps.edit(index, App::pop_write).ok_or(Fault::Stale)?;
                            self.report.written_frames =
                                self.report.written_frames.saturating_add(1);
                        }
                        Poll::Ready(Ok(Progress::Activity))
                    }
                }
            } else if self
                .apps
                .get(index)
                .and_then(|a| a.io.as_ref())
                .is_some_and(|io| io.frame().is_some())
            {
                if self.app_input(index, observe)? {
                    Poll::Ready(Ok(Progress::Activity))
                } else {
                    Poll::Pending
                }
            } else {
                let result = self
                    .apps
                    .edit(index, |app| app.io.as_mut().map(|io| io.poll_read(cx)))
                    .flatten()
                    .ok_or(Fault::Closed)?;
                match result {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Ok(ReadStep::Eof)) => {
                        self.stop_app(index, CloseCause::Eof, observe)?;
                        Poll::Ready(Ok(Progress::Activity))
                    }
                    Poll::Ready(Ok(ReadStep::Progress { bytes, complete })) => {
                        let until = Instant::now()
                            .checked_add(self.limits.partial_input)
                            .ok_or(Fault::Overflow)?;
                        self.apps
                            .edit(index, |app| {
                                if complete {
                                    app.partial = None;
                                } else if bytes > 0 {
                                    app.partial.get_or_insert(until);
                                }
                            })
                            .ok_or(Fault::Stale)?;
                        Poll::Ready(Ok(Progress::Activity))
                    }
                    Poll::Ready(Err(error)) => {
                        self.stop_app(index, CloseCause::Fault(error.into()), observe)?;
                        Poll::Ready(Ok(Progress::Activity))
                    }
                }
            };
            if result.is_ready() {
                let _updated = self.apps.edit(index, |app| app.cursor = (selected + 1) % 2);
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
        let mut from = self.app_cursor;
        for _ in 0..self.apps.len() {
            let Some(index) = self.apps.next(from).or_else(|| self.apps.next(0)) else {
                break;
            };
            from = index.after();
            if self.apps.get(index).is_some_and(|a| a.io.is_some()) {
                let result = self.app_step(index, cx, observe);
                if result.is_ready() {
                    self.app_cursor = from;
                    return result;
                }
            }
        }
        Poll::Pending
    }
}
