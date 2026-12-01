use super::*;
use crate::history::RoomTurn;

pub(super) fn advance_room<'c>(
    core: &mut Core<'c>,
    history: &mut Option<crate::history::History>,
    room: Room<'c>,
    now: u64,
) -> Result<RoomTurn, Error> {
    match history {
        Some(history) => Ok(history.advance_room(core, room, now)?),
        None => Ok(RoomTurn::from_core(core.advance(room, now))?),
    }
}

impl<'c, 'slots, 'p, E: Entropy, const O: usize> Server<'c, 'slots, 'p, E, O> {
    pub(super) fn room_history(
        &self,
        room: Room<'c>,
    ) -> Result<Option<core::archive::CommittedRoomHistory<'_, '_>>, Error> {
        let key = self.core.room_key(room)?;
        Ok(self.history.as_ref().and_then(|history| history.room(key)))
    }

    /// Install the original recovered pair before socket polling/admission.
    /// Every failure leaves both original owners in `pending` so the caller can
    /// actually drain/join the same worker and retain its independent failure.
    /// Success alone consumes the pair, after validation and scheduler setup.
    pub fn try_install_history(
        &mut self,
        pending: &mut Option<(crate::history::History, crate::history::Restored<'c>)>,
    ) -> Result<(), Error> {
        if self.history.is_some()
            || self.current_peer().is_some()
            || self.cadet.epoch().is_some()
            || self.pils.epoch().is_some()
            || self.apps.iter().any(Option::is_some)
            || self.rooms.iter().any(Option::is_some)
        {
            return Err(Fault::NotReady.into());
        }
        let (history, restored) = pending.as_ref().ok_or(Fault::NotReady)?;
        history.check_restored(restored)?;
        if restored.profile() != self.limits.profile || history.room_limit() < self.limits.rooms {
            return Err(Fault::InvalidInput.into());
        }
        self.room_schedule.fit(history.room_limit())?;
        let (history, restored) = pending.take().ok_or(Fault::NotReady)?;
        self.core = restored.into_core();
        self.history_workspace = core::HistoryWorkspace::growable(history.workspace_limit());
        self.history = Some(history);
        Ok(())
    }
    /// Set explicit immutable producer/relay policy before original IO begins.
    pub fn set_layout_policy(&mut self, policy: crate::layout::Policy) -> Result<(), Error> {
        if self.apps.iter().any(Option::is_some)
            || self.tunnels.iter().any(Option::is_some)
            || self.rooms.iter().any(Option::is_some)
        {
            return Err(Fault::NotReady.into());
        }
        self.layouts = policy;
        Ok(())
    }
    /// Current actual history generation, absent only for explicit volatile mode.
    #[must_use]
    pub fn history_generation(&self) -> Option<u64> {
        self.history
            .as_ref()
            .map(crate::history::History::generation)
    }
    /// Actual configured history worker committed the current event cut. This
    /// is independent of live PILS authority and remains meaningful after stop.
    /// Explicit volatile mode supplies no durable receipt and returns false.
    #[must_use]
    pub fn history_committed(&self) -> bool {
        self.history
            .as_ref()
            .is_some_and(crate::history::History::ready)
    }
    /// Live-output gate: the current event cut and applied identity are durable,
    /// or the caller explicitly selected volatile operation. Physical PILS stop
    /// revokes identity readiness without undoing an actual history receipt.
    #[must_use]
    pub fn history_ready(&self) -> bool {
        self.history.as_ref().is_none_or(|history| {
            history.ready() && history.historical_peer() == self.current_peer()
        })
    }
    /// Current authority is supplied by real PILS, not by the restored image.
    /// Force its new cut before fresh output/READY can use that identity.
    pub(super) fn history_identity_changed(&mut self) -> Result<(), Error> {
        if let Some(history) = &mut self.history {
            history.identity_changed()?;
        }
        Ok(())
    }
    pub(super) fn history_frozen(&self) -> bool {
        self.history
            .as_ref()
            .is_some_and(crate::history::History::frozen)
    }

    pub(super) fn can_advance_rooms(&self) -> bool {
        self.history
            .as_ref()
            .is_none_or(|history| history.can_advance(&self.core))
    }

    pub(super) fn request_delivery_page(
        &mut self,
        task: TaskId,
        page: core::archive::GraphPageIdentity,
    ) -> Result<(), Error> {
        // Keep a completed page available for the runnable task that asked
        // for it. Other consumers can share that page or wait their turn.
        if self.history_reader.is_some_and(|reader| {
            reader != task
                && self
                    .tasks
                    .awaiting_frame(reader)
                    .is_some_and(|task| match task.destination {
                        Destination::App { row, source } => self.apps[row]
                            .as_ref()
                            .is_some_and(|app| app.output.is_none() && app.can_deliver(source)),
                        Destination::Peer { row, channel } => {
                            self.cadet.pending_transmit().is_none()
                                && self.tunnels[row].as_ref().is_some_and(|tunnel| {
                                    tunnel.channel == channel
                                        && !tunnel.closing
                                        && !tunnel.remote_closed
                                })
                        }
                    })
        }) {
            return Ok(());
        }
        let history = self.history.as_mut().ok_or(Fault::NotReady)?;
        if history.request_page(page)? {
            self.history_reader = Some(task);
        }
        Ok(())
    }

    pub(super) fn history_poll(
        &mut self,
        cx: &mut Context<'_>,
        wake: &mut Option<Instant>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        if let Some(history) = &mut self.history {
            let checked_at = Instant::now();
            let pinned = |room, hash: &Hash, id: Option<core::RetainedId<'c>>| {
                id.is_some_and(|id| {
                    self.live_messages.contains(id)
                        || self
                            .apps
                            .iter()
                            .flatten()
                            .filter_map(|app| app.history_reply.as_ref())
                            .any(|reply| reply.pins(id))
                }) || self.tasks.any(|task| task.pins(room, hash, id))
                    || self
                        .tunnels
                        .iter()
                        .flatten()
                        .filter(|tunnel| tunnel.room == room)
                        .filter_map(|tunnel| tunnel.history_reply.as_ref())
                        .any(|reply| reply.pins(hash, id))
            };
            match history.poll(cx, &mut self.core, false, pinned) {
                Poll::Pending => {
                    // Once the batch is due, preparation can only resume when
                    // Core progresses or the worker reports a real completion.
                    *wake = history.deadline().filter(|until| *until > checked_at);
                }
                Poll::Ready(Ok(p)) => {
                    observe(Event::History(p));
                    return Poll::Ready(Ok(Progress::Activity));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
            }
        }
        Poll::Pending
    }
    /// After physical MQ stop, finish original local semantics for retained actual
    /// signatures, submit the final image, drain real disk outcomes and join the
    /// sole worker. No logical clock is sampled and no fsync deadline is fabricated.
    pub async fn finish_history(
        &mut self,
        observe: &mut impl FnMut(Event),
    ) -> Result<Option<gnunet_snapshot_host::worker::Stopped>, Error> {
        if !self.closed {
            return Err(Fault::NotReady.into());
        }
        let result = self.flush_history(observe).await;
        if let Some(history) = &mut self.history {
            let stopped = history.shutdown_with_core(Some(&mut self.core)).await;
            match (result, stopped) {
                (Err(original), Err(cleanup)) => Err(Error::HistoryShutdown {
                    original: Box::new(original),
                    cleanup,
                }),
                (Err(e), Ok(_)) => Err(e),
                (Ok(()), Ok(stopped)) => Ok(Some(stopped)),
                (Ok(()), Err(e)) => Err(e.into()),
            }
        } else {
            result.map(|()| None)
        }
    }

    async fn flush_history(&mut self, observe: &mut impl FnMut(Event)) -> Result<(), Error> {
        if let Some(history) = &mut self.history
            && history.frozen()
        {
            let progress =
                poll_fn(|cx| history.poll(cx, &mut self.core, true, |_, _, _| false)).await?;
            observe(Event::History(progress));
        }
        if self.can_advance_rooms() {
            self.flush_rooms(observe).await?;
        }
        if let Some(history) = &mut self.history {
            history
                .flush(&mut self.core, &mut |p| observe(Event::History(p)))
                .await?;
        }
        Ok(())
    }

    async fn flush_rooms(&mut self, observe: &mut impl FnMut(Event)) -> Result<(), Error> {
        let mut rooms = Vec::new();
        rooms
            .try_reserve_exact(self.core.retained_rooms().count())
            .map_err(|_| Fault::Capacity)?;
        rooms.extend(self.core.retained_rooms());
        for _ in 0..self.limits.deliveries {
            if let Some(history) = &mut self.history {
                history.expire_deletion(&self.core, self.last_now)?;
            }
            let mut progress = false;
            let mut blocked = None;
            for room in &rooms {
                self.drain_events();
                match advance_room(&mut self.core, &mut self.history, *room, self.last_now)? {
                    RoomTurn::Idle => {}
                    RoomTurn::Progress => progress = true,
                    RoomTurn::Blocked(error) => {
                        blocked.get_or_insert(error);
                    }
                }
            }
            self.drain_events();
            if let Some(history) = &mut self.history
                && (history.awaiting_deletion()
                    || !progress && blocked.is_some() && !history.ready())
            {
                history
                    .flush(&mut self.core, &mut |p| observe(Event::History(p)))
                    .await?;
                progress = true;
            }
            if !progress {
                if let Some(error) = blocked {
                    return Err(error.into());
                }
                break;
            }
        }
        Ok(())
    }
}
