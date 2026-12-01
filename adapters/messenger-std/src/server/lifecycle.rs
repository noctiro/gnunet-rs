use super::*;

#[cfg(test)]
mod tests;
mod turns;
mod wake;
pub(super) use turns::RoomSchedule;

impl<'c, 'slots, 'p, E: Entropy, const O: usize> Server<'c, 'slots, 'p, E, O> {
    pub(super) fn close_app(
        &mut self,
        row: usize,
        cause: CloseCause,
        observe: &mut impl FnMut(Event),
    ) {
        if let Some(mut app) = self.apps[row].take() {
            // Physical owner first, independent of clock/Core capacity or later cleanup.
            app.io.retire();
            if let Some(out) = app.output.take() {
                if out.sent > 0 {
                    self.report.unknown = self.report.unknown.saturating_add(1)
                }
                observe(Event::OutputLost {
                    sequence: out.sequence,
                    exposed: Some(out.sent > 0),
                });
                if let Some(task) = out.task {
                    self.tasks.discard(task)
                }
            }
            if let Some(input) = app.room_input.take() {
                observe(input.failed(app.client.clone(), Fault::Closed.into()));
            }
            self.tasks.discard_lane(Lane::App(row));
            if !app.rooms.is_empty() {
                self.tasks.discard_where(|task| {
                    task.pending_requester()
                        .is_some_and(|source| app.rooms.iter().any(|lease| lease.source == source))
                });
            }
            for l in app.rooms {
                if let Some(pending) = l.pending_entry {
                    observe(Event::EntryFailed {
                        client: app.client.clone(),
                        key: pending.key,
                        door: pending.requested_door,
                        reason: Fault::Closed.into(),
                    });
                }
                if let Some(pending) = l.pending_open {
                    observe(Event::OpenFailed {
                        client: app.client.clone(),
                        key: pending.request.key,
                        reason: Fault::Closed.into(),
                    });
                }
                self.drain_events();
                match self.core.source_stopped(l.source) {
                    Err(e) => self.remember(e.into()),
                    Ok(()) if l.counted => self.statistics.closed_room(),
                    Ok(()) => {}
                }
            }
            self.accept.client_closed();
            self.report.closed = self.report.closed.saturating_add(1);
            observe(Event::Closed {
                client: app.client,
                cause,
            });
        }
    }
    pub(super) fn fail_entry(
        &mut self,
        row: usize,
        index: usize,
        reason: Error,
        observe: &mut impl FnMut(Event),
    ) {
        if let Some(app) = self.apps[row].as_mut()
            && let Some(pending) = app.rooms[index].pending_entry.take()
        {
            observe(Event::EntryFailed {
                client: app.client.clone(),
                key: pending.key,
                door: pending.requested_door,
                reason,
            });
        }
    }
    pub(super) fn fail_open(
        &mut self,
        row: usize,
        index: usize,
        reason: Error,
        observe: &mut impl FnMut(Event),
    ) {
        if let Some(app) = self.apps[row].as_mut()
            && let Some(pending) = app.rooms[index].pending_open.take()
        {
            observe(Event::OpenFailed {
                client: app.client.clone(),
                key: pending.request.key,
                reason,
            });
        }
    }
    pub(super) fn fail_room_input(
        &mut self,
        row: usize,
        reason: Error,
        observe: &mut impl FnMut(Event),
    ) {
        if let Some(app) = self.apps[row].as_mut()
            && let Some(input) = app.room_input.take()
        {
            observe(input.failed(app.client.clone(), reason));
        }
    }
    fn is_additional_input(&self, app: &App<'c>, input: &RoomInput) -> bool {
        let key = match input {
            RoomInput::Open(input) => &input.key,
            RoomInput::Entry(input) => &input.key,
        };
        app.rooms.iter().any(|lease| {
            let eligible = match input {
                RoomInput::Open(_) => !lease.phase.is_closing(),
                RoomInput::Entry(_) => lease.phase.is_active(),
            };
            eligible
                && self
                    .core
                    .room_key(lease.room)
                    .is_ok_and(|actual| actual == key)
        })
    }
    fn complete_additional_input(&self, app: &App<'c>) -> Option<RoomInput> {
        if app.room_input.is_some() || app.rooms.is_empty() {
            return None;
        }
        let until = app.input_until?;
        let core::LocalRequest::AdmitRoom(request) =
            core::LocalRequest::decode(app.io.frame()?).ok()?
        else {
            return None;
        };
        let input = match request {
            core::LocalRoomAdmission::Open { room, .. } => RoomInput::Open(OpenInput {
                key: *room.key,
                until,
            }),
            core::LocalRoomAdmission::Entry(entry) => RoomInput::Entry(EntryInput {
                key: *entry.room().key,
                door: *entry.room().door,
                target: None,
                until,
            }),
        };
        self.is_additional_input(app, &input).then_some(input)
    }
    // Only the additional room request is refused. Complete backpressured input is
    // retained until this original bound; incomplete input keeps its old MQ rule.
    fn expire_requests(&mut self, now: Instant, observe: &mut impl FnMut(Event)) -> bool {
        for row in 0..self.apps.len() {
            // A complete read is observable before process_app runs, including
            // while history is frozen. Capture real complete additional room
            // requests with their already established input hard bound. This also
            // prevents a later expiry check in this turn from closing its MQ.
            let captured = self.apps[row]
                .as_ref()
                .and_then(|app| self.complete_additional_input(app));
            if let Some(input) = captured
                && let Some(app) = self.apps[row].as_mut()
            {
                app.room_input = Some(input);
            }
            let Some(app) = self.apps[row].as_ref() else {
                continue;
            };
            if let Some(input) = &app.room_input
                && (now >= input.until() || app.input_until.is_some_and(|until| now >= until))
                && self.is_additional_input(app, input)
            {
                self.fail_room_input(row, Fault::Deadline.into(), observe);
                if let Some(app) = self.apps[row].as_mut() {
                    app.release_input();
                }
                return true;
            }
            let count = app.rooms.len();
            for index in 0..count {
                if self.apps[row].as_ref().is_some_and(|app| {
                    app.rooms[index]
                        .pending_open
                        .is_some_and(|pending| now >= pending.request.until)
                }) {
                    self.fail_open(row, index, Fault::Deadline.into(), observe);
                    return true;
                }
                if self.apps[row].as_ref().is_some_and(|app| {
                    app.rooms[index]
                        .pending_entry
                        .is_some_and(|pending| now >= pending.until)
                }) {
                    self.fail_entry(row, index, Fault::Deadline.into(), observe);
                    return true;
                }
            }
        }
        false
    }
    pub(super) fn remember(&mut self, error: Error) {
        if self.cleanup.is_none() {
            self.cleanup = Some(error)
        }
    }
    /// First independent cleanup failure. Taking it does not erase an original
    /// operational error returned by poll and does not manufacture quiescence.
    pub fn take_cleanup_error(&mut self) -> Option<Error> {
        self.cleanup.take()
    }
    /// Actually close this exact original accepted MQ. No wire CANCEL is invented.
    pub fn close_client(
        &mut self,
        client: &Client,
        observe: &mut impl FnMut(Event),
    ) -> Result<(), Error> {
        let row = self
            .apps
            .iter()
            .position(|a| a.as_ref().is_some_and(|a| a.client == *client))
            .ok_or(Fault::StaleGeneration)?;
        self.close_app(row, CloseCause::Shutdown, observe);
        Ok(())
    }
    /// Stop new room/app admission; soft drains original queued app/peer frames.
    /// A containing PROGRAM supplies a finite grace then calls close_all.
    pub fn request_shutdown(&mut self, mode: ShutdownMode) {
        if self.shutdown != Some(ShutdownMode::Immediate) {
            self.shutdown = Some(mode)
        }
    }
    /// Actual no-clock physical stop of every independent owner, before Core/source
    /// cleanup. Drop cannot claim remote delivery, durable history or wire revoke.
    pub fn close_all(&mut self, observe: &mut impl FnMut(Event)) -> Report {
        if self.closed {
            return self.report;
        }
        self.closed = true;
        self.timer = None;
        self.shutdown = Some(ShutdownMode::Immediate);
        for row in 0..self.apps.len() {
            self.close_app(row, CloseCause::Shutdown, observe)
        }
        let loss = match self.cadet.close() {
            Ok(r) => r,
            Err(e) => {
                self.remember(e.into());
                None
            }
        };
        if let Some(out) = self.peer_output.take() {
            let exposed = loss
                .and_then(|l| l.pending)
                .filter(|p| p.transmit == out.transmit)
                .map(|p| p.exposed);
            if exposed != Some(false) {
                self.report.unknown = self.report.unknown.saturating_add(1)
            }
            observe(Event::OutputLost {
                sequence: out.sequence,
                exposed,
            });
        }
        self.report.stopped_signatures = self.signs.iter().flatten().count();
        self.retire_pils();
        for r in &mut self.received {
            *r = None
        }
        self.tasks.clear();
        self.live_messages.clear();
        for s in &mut self.signs {
            *s = None
        }
        for i in 0..self.tunnels.len() {
            if let Some(t) = self.tunnels[i].take() {
                self.drain_events();
                if let Err(e) = self.core.source_stopped(t.source) {
                    self.remember(e.into())
                }
            }
        }
        for i in 0..self.rooms.len() {
            if let Some(r) = self.rooms[i].take() {
                self.drain_events();
                if let Err(e) = self.core.source_stopped(r.signer) {
                    self.remember(e.into())
                }
                self.drain_events();
                if self.history.is_none()
                    && let Err(e) = self.core.forget_room(r.room)
                {
                    self.remember(e.into())
                }
            }
        }
        self.drain_events();
        self.report
    }
    fn expired(&mut self, observe: &mut impl FnMut(Event)) -> Result<bool, Error> {
        let now = Instant::now();
        // Classify/retire complete additional room input with the same native
        // timestamp used by the generic input-expiry decision below.
        if self.expire_requests(now, observe) {
            return Ok(true);
        }
        for r in &mut self.retrievals {
            if r.as_ref().is_some_and(|r| now >= r.until) {
                *r = None
            }
        }
        for tunnel in self.tunnels.iter_mut().flatten() {
            if tunnel
                .history_reply
                .as_ref()
                .is_some_and(|reply| now >= reply.until || tunnel.closing || tunnel.remote_closed)
            {
                tunnel.history_reply = None;
            }
        }
        for row in 0..self.apps.len() {
            if let Some(app) = self.apps[row].as_ref() {
                let expired = (!app.has_request && now >= app.until)
                    || app.input_deadline().is_some_and(|u| now >= u)
                    || app.output.as_ref().is_some_and(|o| now >= o.until)
                    || app.history_reply.as_ref().is_some_and(|reply| now >= reply.until)
                    || app.rooms.iter().any(|l| {
                        l.proposal_until.is_some_and(|u| now >= u)
                            || l.sync_until.is_some_and(|u| now >= u)
                    })
                    || app.rooms.iter().any(|l| {
                        matches!(l.phase, LeasePhase::Admitting(request) if now >= request.until)
                    });
                if expired {
                    self.close_app(row, CloseCause::Deadline, observe);
                    return Ok(true);
                }
            }
        }
        self.refresh_cadet_pending(now);
        if self.peer_output.as_ref().is_some_and(|o| now >= o.until)
            || self.cadet_pending.is_some_and(|(_, until)| now >= until)
        {
            self.expire_cadet_output(observe)?;
            return Ok(true);
        }
        for i in 0..self.received.len() {
            if self.received[i].as_ref().is_some_and(|r| now >= r.until) {
                let channel = self.received[i]
                    .as_ref()
                    .ok_or(Fault::Stale)?
                    .input
                    .channel();
                self.received[i] = None;
                if let Some(t) = self
                    .tunnels
                    .iter_mut()
                    .flatten()
                    .find(|t| t.channel == channel)
                {
                    t.closing = true
                }
                return Ok(true);
            }
        }
        for i in 0..self.tunnels.len() {
            if let Some(t) = self.tunnels[i].as_ref()
                && !t.handshake.is_ready()
                && !t.closing
                && now >= t.until
                && self
                    .cadet_admission_demand(
                        CadetAdmissionTarget::Channel {
                            room: t.room,
                            peer: t.peer,
                            channel: t.channel,
                        },
                        now,
                    )
                    .is_none()
            {
                let channel = t.channel;
                self.tunnels[i].as_mut().ok_or(Fault::Stale)?.closing = true;
                self.discard_tunnel_input(channel);
                return Ok(true);
            }
        }
        if let Some(task) = self.tasks.pop_expired(now) {
            match task.destination {
                Destination::App { row, source } => {
                    if self.apps[row]
                        .as_ref()
                        .is_some_and(|app| app.can_deliver(source))
                    {
                        self.close_app(row, CloseCause::Deadline, observe)
                    }
                }
                Destination::Peer { row, channel } => {
                    if let Some(tunnel) =
                        self.tunnels[row].as_mut().filter(|t| t.channel == channel)
                    {
                        tunnel.closing = true;
                    }
                    self.discard_tunnel_input(channel);
                }
            }
            return Ok(true);
        }
        Ok(false)
    }
    fn accept_poll(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        if self.shutdown.is_some() || !self.accept.ready() || self.apps.iter().all(Option::is_some)
        {
            return Poll::Pending;
        }
        for n in 0..listeners.len() {
            let row = (self.listener_cursor + n) % listeners.len();
            match listeners[row].poll_canonical_connection(cx) {
                Poll::Pending => {}
                Poll::Ready(Err(e)) => {
                    observe(Event::Socket(self.accept.failed(e)));
                    self.listener_cursor = (row + 1) % listeners.len();
                    return Poll::Ready(Ok(Progress::Activity));
                }
                Poll::Ready(Ok(a)) => {
                    self.listener_cursor = (row + 1) % listeners.len();
                    self.admit(a, observe)?;
                    return Poll::Ready(Ok(Progress::Activity));
                }
            }
        }
        Poll::Pending
    }

    fn poll_inner(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        until: Option<Instant>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        if self.closed {
            return Poll::Ready(Ok(Progress::Closed));
        }
        if self.shutdown == Some(ShutdownMode::Immediate) {
            self.close_all(observe);
            return Poll::Ready(Ok(Progress::Closed));
        }
        let poll_started = Instant::now();
        if self
            .identity_deadline()
            .is_some_and(|hard| poll_started >= hard)
        {
            return Poll::Ready(Err(self.identity_timeout()));
        }
        if self.expire_requests(poll_started, observe) {
            return Poll::Ready(Ok(Progress::Activity));
        }
        let clock_changed = match self.subscription.poll_changed(cx, self.revision) {
            Poll::Ready(sample) => {
                sample?;
                true
            }
            Poll::Pending => false,
        };
        self.drain_events();
        let sampled_at = Instant::now();
        let sample = self.ports.clock.sample()?;
        self.last_now = sample.now.as_micros();
        self.revision = sample.revision;
        if let Some(history) = &mut self.history {
            history.expire_deletion(&self.core, self.last_now)?;
        }
        if self.expired(observe)? {
            return Poll::Ready(Ok(Progress::Activity));
        }
        if let Some(history) = &mut self.history
            && let Poll::Ready(result) = history.poll_read(cx)
        {
            result?;
            return Poll::Ready(Ok(Progress::Activity));
        }
        let mut history_wake = None;
        for n in 0..7 {
            let class = (self.class + n) % 7;
            let result = match class {
                0 => self.accept_poll(cx, listeners, observe),
                1 => {
                    let mut result = Poll::Pending;
                    for n in 0..self.apps.len() {
                        let row = (self.app_cursor + n) % self.apps.len();
                        if self.apps[row].is_none() {
                            continue;
                        }
                        match self.app_poll(cx, row, observe) {
                            Poll::Pending => {}
                            p => {
                                self.app_cursor = (row + 1) % self.apps.len();
                                result = p;
                                break;
                            }
                        }
                    }
                    result
                }
                2 => self.cadet_poll(cx, observe),
                3 => self.signer_poll(cx, observe),
                4 => match self.relay_step(observe) {
                    Ok(true) => Poll::Ready(Ok(Progress::Activity)),
                    Ok(false) => Poll::Pending,
                    Err(e) if busy(&e) => Poll::Pending,
                    Err(e) => Poll::Ready(Err(e)),
                },
                5 => match self.core_step() {
                    Ok(true) => Poll::Ready(Ok(Progress::Activity)),
                    Ok(false) => Poll::Pending,
                    Err(e) => Poll::Ready(Err(e)),
                },
                _ => self.history_poll(cx, &mut history_wake, observe),
            };
            if result.is_ready() {
                self.class = (class + 1) % 7;
                return result;
            }
        }
        if self.drain_events() {
            return Poll::Ready(Ok(Progress::Activity));
        }
        // A delivery class may have started a read after the first poll.
        // Observe its task waker before returning to sleep.
        if let Some(history) = &mut self.history
            && let Poll::Ready(result) = history.poll_read(cx)
        {
            result?;
            return Poll::Ready(Ok(Progress::Activity));
        }
        // The writer and every other work class have had a chance to free
        // resources. Report the room-local refusal before waiting for a wake.
        if self.can_advance_rooms() {
            self.room_schedule.report_blocked(observe);
        }
        let now = Instant::now();
        if until.is_some_and(|u| now >= u) {
            return Poll::Ready(Ok(Progress::WaitDeadline));
        }
        // A ready notification need not register the next wait. Re-register
        // when sleeping would otherwise lose later clock changes.
        if clock_changed
            && let Poll::Ready(sample) = self.subscription.poll_changed(cx, self.revision)
        {
            sample?;
            cx.waker().wake_by_ref();
        }
        self.poll_wake(cx, self.next_wake(sampled_at, now, until, history_wake)?);
        Poll::Pending
    }
    /// Fair bounded caller polling. Future cancellation leaves every original
    /// native cursor and signing job owned here; it never sends a fictitious ACK.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        until: Option<Instant>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        if self.yield_due {
            self.yield_due = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let result = self.poll_inner(cx, listeners, until, observe);
        if matches!(&result, Poll::Ready(Err(_))) {
            self.close_all(observe);
        }
        if matches!(&result, Poll::Ready(Ok(Progress::Activity))) {
            self.yield_due = true
        }
        result
    }
    /// Drive the same owner, without a hidden task or implicit Resolver.
    pub async fn drive(
        &mut self,
        listeners: &[Listener<'_>],
        until: Option<Instant>,
        observe: &mut impl FnMut(Event),
    ) -> Result<Progress, Error> {
        poll_fn(|cx| self.poll(cx, listeners, until, observe)).await
    }
}
impl<'c, 'slots, 'p, E: Entropy, const O: usize> Drop for Server<'c, 'slots, 'p, E, O> {
    fn drop(&mut self) {
        self.close_all(&mut |_| {});
    }
}
