//! The service's single native alarm, derived from deadlines owned by the work.
use super::*;

struct Wake {
    sampled_at: Instant,
    logical_now: u64,
    next: Option<Instant>,
}

impl Wake {
    fn native(&mut self, at: Instant) {
        self.next = Some(self.next.map_or(at, |old| old.min(at)));
    }

    fn logical(&mut self, at: u64) {
        if at == u64::MAX {
            return;
        }
        let mut delay = Duration::from_micros(at.saturating_sub(self.logical_now));
        loop {
            if let Some(wake) = self.sampled_at.checked_add(delay) {
                self.native(wake);
                return;
            }
            // A logical deadline can exceed the native Instant range. Wake
            // early and project it again without changing the original bound.
            delay /= 2;
        }
    }
}

impl App<'_> {
    fn deadline(&self) -> Option<Instant> {
        [
            (!self.has_request).then_some(self.until),
            self.input_deadline(),
            self.output.as_ref().map(|output| output.until),
            self.room_input.as_ref().map(RoomInput::until),
            self.history_reply.as_ref().map(|reply| reply.until),
        ]
        .into_iter()
        .chain(self.rooms.iter().map(Lease::deadline))
        .flatten()
        .min()
    }
}

impl Lease<'_> {
    fn deadline(&self) -> Option<Instant> {
        [
            self.pending_entry.map(|pending| pending.until),
            self.pending_open.map(|pending| pending.request.until),
            self.proposal_until,
            self.sync_until,
            match self.phase {
                LeasePhase::Admitting(request) => Some(request.until),
                LeasePhase::Active | LeasePhase::Closing => None,
            },
        ]
        .into_iter()
        .flatten()
        .min()
    }
}

impl Sign<'_, '_> {
    fn deadline(&self) -> Instant {
        match self.state {
            SignState::Cancelling(_) | SignState::Retiring { .. } => self.hard,
            _ => self.until,
        }
    }
}

impl<E: Entropy, const O: usize> Server<'_, '_, '_, E, O> {
    pub(super) fn next_wake(
        &self,
        sampled_at: Instant,
        now: Instant,
        until: Option<Instant>,
        history_wake: Option<Instant>,
    ) -> Result<Option<Instant>, Error> {
        let mut wake = Wake {
            sampled_at,
            logical_now: self.last_now,
            next: until,
        };
        for at in [
            self.identity_deadline(),
            history_wake,
            self.peer_output.as_ref().map(|output| output.until),
            self.cadet_pending.map(|(_, deadline)| deadline),
            self.tasks.deadline(),
        ]
        .into_iter()
        .chain(self.apps.iter().flatten().map(App::deadline))
        .flatten()
        .chain(self.signs.iter().flatten().map(Sign::deadline))
        .chain(self.received.iter().flatten().map(|receive| receive.until))
        .chain(
            self.tunnels
                .iter()
                .flatten()
                .filter_map(|tunnel| tunnel.history_reply.as_ref().map(|reply| reply.until)),
        )
        .chain(
            self.retrievals
                .iter()
                .flatten()
                .map(|request| request.until),
        ) {
            wake.native(at);
        }
        for tunnel in self
            .tunnels
            .iter()
            .flatten()
            .filter(|tunnel| !tunnel.closing && !tunnel.handshake.is_ready())
        {
            let requested = (tunnel.until <= now)
                .then(|| {
                    self.cadet_admission_demand(
                        CadetAdmissionTarget::Channel {
                            room: tunnel.room,
                            peer: tunnel.peer,
                            channel: tunnel.channel,
                        },
                        now,
                    )
                })
                .flatten();
            wake.native(requested.unwrap_or(tunnel.until));
        }
        if let identity::LocalIdentity::Recovering(recovery) = self.identity {
            wake.logical(recovery.deadline);
        }
        if let Some(at) = self
            .history
            .as_ref()
            .and_then(|history| history.deletion_deadline(&self.core))
        {
            wake.logical(at);
        }
        // The room class tried all due timers before reaching this wait. A
        // blocked timer retries on another wake; it cannot arm itself again.
        if self.can_advance_rooms() {
            let identity_ready = self.identity_ready();
            for room in self.core.retained_rooms() {
                if let Some(at) = self.core.next_semantic_deadline(room)?
                    && at > self.last_now
                {
                    wake.logical(at);
                }
            }
            for entry in self.rooms.iter().flatten() {
                if identity_ready
                    && !entry.closing
                    && let Some((logical, native)) = entry
                        .announcement
                        .as_ref()
                        .and_then(rooms::Announcement::bounds)
                {
                    // Elapsed announcement bounds are checked when its phase
                    // is runnable. Do not spin if an earlier room is blocked.
                    if logical > self.last_now {
                        wake.logical(logical);
                    }
                    if native > sampled_at {
                        wake.native(native);
                    }
                }
            }
        }
        Ok(wake.next)
    }

    pub(super) fn poll_wake(&mut self, cx: &mut Context<'_>, wake: Option<Instant>) {
        let Some(wake) = wake else {
            self.timer = None;
            return;
        };
        let timer = self
            .timer
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(wake)));
        if timer.deadline() != wake {
            timer.as_mut().reset(wake);
        }
        if timer.as_mut().poll(cx).is_ready() {
            cx.waker().wake_by_ref();
        }
    }
}
