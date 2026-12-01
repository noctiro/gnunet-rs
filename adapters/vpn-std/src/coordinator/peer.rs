use super::*;
impl<'id, 'store, 'bytes, 'cadet, 'cstore, 'policy>
    Coordinator<'id, 'store, 'bytes, 'cadet, 'cstore, 'policy>
{
    pub(super) fn pending(
        &mut self,
        tx: cadet::Transmit<'cadet>,
        action: Action<'id>,
    ) -> Result<(), Error> {
        if self.native.is_some() {
            return Err(Fault::Conflict.into());
        }
        self.native = Some(Pending {
            transmit: tx,
            action,
            until: Self::deadline(self.limits.cadet_send_timeout)?,
        });
        Ok(())
    }
    fn mark_exposed(&mut self, observe: &mut impl FnMut(Event<'id, 'cadet>)) -> Result<(), Error> {
        if let Some(p) = self.native.as_ref()
            && let Action::Data {
                flow,
                effect,
                retired,
            } = p.action
        {
            if retired {
                // Keep actual positive-prefix facts while the original pure
                // source is retained for held input; never revive a lost source.
                if self.links.get(flow).and_then(Link::peer).is_some() {
                    self.server.engine_mut().exposed(effect)?;
                }
                observe(Event::RetiredWrite {
                    transmit: p.transmit,
                    effect,
                    complete: false,
                });
            } else {
                self.server.engine_mut().exposed(effect)?;
            }
        }
        Ok(())
    }
    fn written(
        &mut self,
        tx: cadet::Transmit<'cadet>,
        observe: &mut impl FnMut(Event<'id, 'cadet>),
    ) -> Result<(), Error> {
        let p = self.native.take().ok_or(Fault::StaleGeneration)?;
        if p.transmit != tx {
            self.native = Some(p);
            return Err(Fault::StaleGeneration.into());
        }
        let link = p.action.flow().and_then(|flow| self.links.flow_index(flow));
        match p.action {
            Action::Open(_) => {
                if let Some(a) = link.and_then(|i| self.links[i].attachment_mut())
                    && let AttachmentState::Opening { progress, .. } = &mut a.state
                    && let OpeningProgress::WritingCreate(timer) = *progress
                {
                    *progress = OpeningProgress::WaitingForCredit(timer);
                }
            }
            Action::Data {
                flow,
                effect,
                retired,
            } => {
                if retired {
                    if self.links.get(flow).and_then(Link::peer).is_some() {
                        self.server.engine_mut().exposed(effect)?;
                    }
                    observe(Event::RetiredWrite {
                        transmit: tx,
                        effect,
                        complete: true,
                    });
                } else {
                    self.server.engine_mut().exposed(effect)?;
                    self.server.engine_mut().written(effect)?;
                    self.report.peer_written = self.report.peer_written.saturating_add(1);
                    observe(Event::PeerWritten {
                        transmit: tx,
                        effect,
                    });
                }
            }
            Action::Ack(_) => {}
            Action::Destroy(_) => {
                let i = link.ok_or(Fault::StaleGeneration)?;
                self.lost_link(i, Fault::Closed, observe)?;
            }
            Action::Auxiliary => {}
        }
        if let Some(i) = link {
            self.reconsider(i)?;
        }
        Ok(())
    }
    fn lost_link(
        &mut self,
        i: usize,
        reason: Fault,
        observe: &mut impl FnMut(Event<'id, 'cadet>),
    ) -> Result<(), Error> {
        let flow = self.links[i].flow();
        self.links.clear_input(i)?;
        match self.links.detach(i)?.map(|a| a.state) {
            Some(AttachmentState::Bound(peer)) => {
                let loss = self.server.engine_mut().peer_lost(peer, reason)?;
                observe(Event::PeerLost(loss));
            }
            Some(AttachmentState::Opening { open, .. }) => {
                self.server.engine_mut().open_failed(open, reason)?;
            }
            None => self.server.engine_mut().close_flow(flow, reason)?,
        }
        if let Some(p) = self.native.as_mut()
            && let Action::Data {
                flow: pending,
                retired,
                ..
            } = &mut p.action
            && *pending == flow
        {
            *retired = true;
        }
        self.reconsider(i)?;
        Ok(())
    }
    fn remote_closed(&mut self, i: usize) -> Result<(), Error> {
        let l = &mut self.links[i];
        let flow = l.flow();
        let discard = self.stopping.is_some()
            || l.peer().is_none()
            || self.server.engine().flow_info(flow)?.phase == core::Phase::Closing;
        self.server.engine_mut().peer_ended(flow)?;
        l.attachment_mut()
            .ok_or(Fault::StaleGeneration)?
            .remote_closed = true;
        if discard {
            self.links.clear_input(i)?;
        }
        if let Some(p) = self.native.as_mut()
            && let Action::Data {
                flow: pending,
                retired,
                ..
            } = &mut p.action
            && *pending == flow
        {
            *retired = true;
        }
        self.links.schedule(i, Work::Review);
        Ok(())
    }
    pub(super) fn backend_lost(
        &mut self,
        report: cadet::Loss<'cadet>,
        reason: Fault,
        observe: &mut impl FnMut(Event<'id, 'cadet>),
    ) -> Result<(), Error> {
        if report.pending.is_some_and(|r| {
            r.exposed
                && self
                    .native
                    .as_ref()
                    .is_some_and(|p| p.transmit == r.transmit)
        }) {
            self.mark_exposed(observe)?;
        }
        // The native owner detached its original MQ before minting this report.
        for i in 0..self.links.len() {
            if self.links[i].attachment().is_some() {
                self.lost_link(i, reason, observe)?;
            }
        }
        self.native = None;
        self.report.cadet_losses = self.report.cadet_losses.saturating_add(1);
        Ok(())
    }
    fn restart_backend(
        &mut self,
        reason: Fault,
        observe: &mut impl FnMut(Event<'id, 'cadet>),
    ) -> Result<(), Error> {
        match self.cadet.reconnect()? {
            cadet::Step::Lost {
                report,
                cause,
                retry_after: _,
            } => {
                self.backend_lost(report, reason, observe)?;
                observe(Event::BackendLost { report, cause });
            }
            cadet::Step::Closed => return Err(Fault::Closed.into()),
            _ => return Err(Fault::Conflict.into()),
        }
        Ok(())
    }
    pub(super) fn poll_backend(
        &mut self,
        cx: &mut Context<'_>,
        observe: &mut impl FnMut(Event<'id, 'cadet>),
    ) -> Result<bool, Error> {
        if self
            .native
            .as_ref()
            .is_some_and(|p| Instant::now() >= p.until)
        {
            self.restart_backend(Fault::Deadline, observe)?;
            return Ok(true);
        }
        let step = match self.cadet.poll(cx, None) {
            Poll::Pending => return Ok(false),
            Poll::Ready(r) => r?,
        };
        match step {
            cadet::Step::Connected(epoch) => observe(Event::BackendConnected(epoch)),
            cadet::Step::Written(w) => self.written(w.transmit, observe)?,
            cadet::Step::Credit { channel, .. } => {
                let i = self
                    .links
                    .channel_index(channel)
                    .ok_or(Fault::StaleGeneration)?;
                self.links.notify(i);
            }
            cadet::Step::Data(frame) => {
                let Some(i) = self.links.channel_index(frame.channel()) else {
                    return Err(Fault::StaleGeneration.into());
                };
                let l = &self.links[i];
                if l.remote_closed()
                    || self.stopping.is_some()
                    || self.server.engine().flow_info(l.flow())?.phase == core::Phase::Closing
                {
                    self.links.clear_input(i)?;
                    return Ok(true);
                }
                self.links.admit_input(
                    i,
                    Input {
                        frame,
                        offset: 0,
                        processing: None,
                    },
                )?;
            }
            cadet::Step::Destroyed(channel) => {
                if let Some(i) = self.links.channel_index(channel) {
                    self.remote_closed(i)?;
                }
            }
            cadet::Step::Lost { report, cause, .. } => {
                self.backend_lost(report, Fault::Closed, observe)?;
                observe(Event::BackendLost { report, cause });
            }
            cadet::Step::ConnectRetry { error, retry_after } => {
                observe(Event::BackendRetry { error, retry_after })
            }
            cadet::Step::RejectedIncoming { transmit, .. } => {
                self.pending(transmit, Action::Auxiliary)?
            }
            cadet::Step::Incoming { .. } => {
                self.restart_backend(Fault::PermissionDenied, observe)?
            }
            cadet::Step::Blocked { reason, .. } => self.restart_backend(reason, observe)?,
            cadet::Step::Unavailable(e) => return Err(e.into()),
            cadet::Step::Activity { written_bytes, .. } => {
                if written_bytes > 0 {
                    self.mark_exposed(observe)?;
                }
            }
            cadet::Step::Ignored { .. } => {}
            cadet::Step::WaitDeadline => return Ok(false),
            cadet::Step::Closed => {
                if self.stopping.is_none() {
                    return Err(Fault::Closed.into());
                }
                return Ok(false);
            }
        }
        Ok(true)
    }
    fn offer_discovery(
        &mut self,
        i: usize,
        observe: &mut impl FnMut(Event<'id, 'cadet>),
    ) -> Result<(), Error> {
        let l = &mut self.links[i];
        if l.discovery.is_some() {
            return Ok(());
        }
        let d = self.server.engine_mut().discovery_request(l.flow())?;
        l.discovery = Some(Discovery {
            token: d.discovery,
            queued: false,
        });
        match self.limits.discovery {
            DiscoveryMode::External => observe(Event::Discovery(d)),
            DiscoveryMode::Configured => {
                self.server.engine_mut().can_queue_discovery(d.discovery)?;
                // This provider is the caller-authorized finite policy slice;
                // no automatic network discovery result is fabricated.
                let selected = self
                    .policies
                    .iter()
                    .find(|p| {
                        p.network.is_none_or(|n| n.matches(d.destination))
                            && p.protocol.is_none_or(|p| p == d.protocol)
                            && (p.ports.0..=p.ports.1).contains(&d.port)
                    })
                    .copied();
                self.server.engine_mut().discovery_queued(d.discovery)?;
                if let Some(p) = selected {
                    self.server.engine_mut().select_exit(d.discovery, p.peer)?;
                    l.select(PeerRoute {
                        identity: p.peer,
                        af: p.af,
                    })?;
                    self.report.configured = self.report.configured.saturating_add(1);
                } else {
                    self.server
                        .engine_mut()
                        .discovery_failed(d.discovery, Fault::Unavailable)?;
                }
                self.server.engine_mut().retire_discovery(d.discovery)?;
                l.discovery = None;
                self.reconsider(i)?;
            }
        }
        Ok(())
    }
    fn open_link(&mut self, i: usize) -> Result<bool, Error> {
        if self.native.is_some() || self.cadet.epoch().is_none() {
            return Ok(false);
        }
        let l = &self.links[i];
        if l.attachment().is_some() {
            return Ok(false);
        }
        let flow = l.flow();
        let selected = l.selected();
        self.links.reserve_open()?;
        let request = self.server.engine_mut().open_request(flow)?;
        let route = PeerRoute::for_open(selected, request.peer, self.profiles)?;
        self.server.engine_mut().can_queue_open(request.open)?;
        match self.cadet.open(route.identity, request.port) {
            Ok(channel) => {
                let tx = self.cadet.pending_transmit().ok_or(Fault::NotReady)?;
                self.server.engine_mut().open_queued(request.open)?;
                self.links.attach(i, channel, request.open, route)?;
                self.pending(tx, Action::Open(flow))?;
                Ok(true)
            }
            Err(cadet::Error::Protocol(Fault::WouldBlock | Fault::NotReady)) => {
                self.server.engine_mut().reject_open(request.open)?;
                self.links.schedule(i, Work::Transmit);
                Ok(false)
            }
            Err(e) => {
                self.server
                    .engine_mut()
                    .open_failed(request.open, Fault::Closed)?;
                Err(e.into())
            }
        }
    }
    fn bind_link(&mut self, i: usize) -> Result<(), Error> {
        let Some(a) = self.links[i].attachment().filter(|a| !a.remote_closed) else {
            return Ok(());
        };
        let AttachmentState::Opening {
            open,
            route,
            progress: OpeningProgress::WaitingForCredit(_),
        } = &a.state
        else {
            return Ok(());
        };
        let info = self.cadet.channel_info(a.channel())?;
        if info.closing || info.send_credit == 0 {
            return Ok(());
        }
        // This current actual service source granted real credit for this exact
        // requested endpoint. No plaintext/CID field or queued CREATE binds it.
        let peer = self
            .server
            .engine_mut()
            .bind_peer(*open, info.peer, route.af)?;
        self.links.bind(i, peer)?;
        self.links.schedule(i, Work::Transmit);
        Ok(())
    }
    fn send_link(&mut self, i: usize) -> Result<bool, Error> {
        if self.native.is_some() {
            return Ok(false);
        }
        let l = &self.links[i];
        let Some(attachment) = l.attachment().filter(|a| !a.remote_closed) else {
            return Ok(false);
        };
        let AttachmentState::Bound(peer) = attachment.state else {
            return Ok(false);
        };
        let channel = attachment.channel();
        let flow = l.flow();
        if self.cadet.channel_info(channel)?.send_credit == 0 {
            return Ok(false);
        }
        let Some(prepared) = self.server.engine_mut().prepare_peer(peer)? else {
            return Ok(false);
        };
        let effect = prepared.effect;
        let result = self.cadet.send(channel, 0, prepared.bytes);
        match result {
            Ok(tx) => {
                self.server.engine_mut().queued(effect)?;
                self.pending(
                    tx,
                    Action::Data {
                        flow,
                        effect,
                        retired: false,
                    },
                )?;
                Ok(true)
            }
            Err(cadet::Error::Protocol(Fault::WouldBlock | Fault::NotReady)) => {
                self.server.engine_mut().reject_prepared(effect)?;
                self.links.schedule(i, Work::Transmit);
                Ok(false)
            }
            Err(e) => {
                self.server.engine_mut().reject_prepared(effect)?;
                self.fail_flow(i, Fault::Closed)?;
                Err(e.into())
            }
        }
    }
    fn destroy_link(&mut self, i: usize) -> Result<bool, Error> {
        let link = &self.links[i];
        let channel = link.attachment().ok_or(Fault::StaleGeneration)?.channel();
        let flow = link.flow();
        let tx = self.cadet.destroy(channel)?;
        self.pending(tx, Action::Destroy(flow))?;
        Ok(true)
    }
    fn expire_open(&mut self, i: usize) -> Result<(), Error> {
        self.links.expire_open(i)?;
        self.fail_flow(i, Fault::Deadline)
    }
    fn review_link(
        &mut self,
        i: usize,
        now: Instant,
        observe: &mut impl FnMut(Event<'id, 'cadet>),
    ) -> Result<(), Error> {
        let link = &self.links[i];
        let flow = link.flow();
        let phase = self.server.engine().flow_info(flow)?.phase;
        if self.stopping.is_some() && phase != core::Phase::Closing {
            return self.fail_flow(i, Fault::Closed);
        }
        if self.links.open_due(i, now) {
            return self.expire_open(i);
        }
        if link.remote_closed() {
            if phase == core::Phase::Closing {
                self.links.clear_input(i)?;
            }
            if !self.links[i].has_input()
                && !self
                    .native
                    .as_ref()
                    .is_some_and(|p| p.action.flow() == Some(flow))
            {
                self.lost_link(i, Fault::Closed, observe)?;
            }
            return Ok(());
        }
        match phase {
            core::Phase::Discovering => {
                self.offer_discovery(i, observe)?;
            }
            core::Phase::Opening => {
                self.bind_link(i)?;
            }
            core::Phase::NeedOpen | core::Phase::Ready => self.links.schedule(i, Work::Transmit),
            core::Phase::Closing => {
                if link.attachment().is_some() {
                    self.links.schedule(i, Work::Transmit);
                } else if let Some(discovery) = link.discovery {
                    if !discovery.queued {
                        self.server.engine_mut().retire_discovery(discovery.token)?;
                        self.links[i].discovery = None;
                        self.reconsider(i)?;
                    }
                } else {
                    self.reconsider(i)?;
                }
            }
        }
        Ok(())
    }
    pub(super) fn work(
        &mut self,
        observe: &mut impl FnMut(Event<'id, 'cadet>),
    ) -> Result<bool, Error> {
        self.collect_closures()?;
        let mut activity = false;
        if self.links.has_openings() || self.links.has_work(Work::Review) {
            let now = Instant::now();
            if let Some(i) = self.links.expired_open(now)? {
                self.expire_open(i)?;
                activity = true;
            }
            if let Some(i) = self.links.take_work(Work::Review) {
                self.review_link(i, now, observe)?;
                activity = true;
            }
        }
        if self.native.is_none()
            && self.cadet.epoch().is_some()
            && let Some(i) = self.links.take_work(Work::Transmit)
        {
            let link = &self.links[i];
            let sent = match self.server.engine().flow_info(link.flow())?.phase {
                core::Phase::NeedOpen => self.open_link(i)?,
                core::Phase::Ready => self.send_link(i)?,
                core::Phase::Closing => self.destroy_link(i)?,
                _ => return Err(Fault::Conflict.into()),
            };
            // A candidate that had no data or credit cannot block another flow.
            // An original MQ refusal instead waits for the next native event.
            activity |= sent
                || (self.links.has_work(Work::Transmit)
                    && !self.links.is_queued_for(i, Work::Transmit));
        }
        Ok(activity)
    }
}
