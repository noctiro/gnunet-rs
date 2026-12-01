//! Actual CADET channel/source generations, delivery debts and immutable writes.
use super::*;
impl<'id, 'slots> Server<'id, 'slots> {
    fn pending_channel(&self) -> Option<cadet::Channel<'id>> {
        match self.pending.as_ref()?.kind {
            PendingKind::Open(c)
            | PendingKind::Send(c)
            | PendingKind::Destroy(c)
            | PendingKind::Ack(c) => Some(c),
            _ => None,
        }
    }
    fn mark_channel(&mut self, index: Slot) -> Result<(), Error> {
        let hard = self.hard()?;
        self.channels
            .edit(index, |channel| channel.revoke(hard))
            .ok_or(Fault::Stale)?;
        Ok(())
    }
    fn reject_peer(
        &mut self,
        index: Slot,
        error: Fault,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        let channel = self.channels.get(index).ok_or(Fault::Stale)?;
        observe(Event::PeerRefused {
            group: channel.group,
            peer: channel.peer,
            error,
        });
        self.mark_channel(index)
    }
    pub(super) fn finish_channel(
        &mut self,
        index: Slot,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        let channel = self.channels.get(index).ok_or(Fault::Stale)?;
        let (original, group, peer, qualification_retired) = (
            channel.original,
            channel.group,
            channel.peer,
            channel.state.qualification_retired(),
        );
        let mut at = 0;
        while let Some(send) = self.sends.get(at) {
            if send.channel == original {
                let id = send.id;
                self.terminal(id, Completion::Unsent(Fault::Closed), true, observe)?;
                let _removed = self.sends.remove(at);
            } else {
                at += 1;
            }
        }
        // Another original owner may still hold a pre-close PULL reply. Keep
        // that scope until its qualification actually retires, even if physical
        // Destroyed already arrived; retired old owners cannot block a fresh one.
        if !qualification_retired
            && !self
                .channels
                .peers(group, &peer)
                .any(|(i, channel)| i != index && !channel.state.qualification_retired())
        {
            match self.core.peer_lost(group, peer) {
                Ok(()) | Err(Fault::StaleGeneration) => {}
                Err(error) => return Err(error.into()),
            }
        }
        drop(self.channels.remove(index).ok_or(Fault::Stale)?);
        self.close_ready |=
            !self.closing.is_empty() && self.channels.peers(group, &peer).next().is_none();
        Ok(())
    }
    fn input(&mut self, index: Slot, observe: &mut impl FnMut(Event<'id>)) -> Result<bool, Error> {
        let channel = self.channels.get(index).ok_or(Fault::Stale)?;
        if channel.state.revoked() || channel.state.qualification_retired() {
            if channel.state.input.is_some() {
                // Local revocation or completed qualification retirement makes
                // all this old owner's remaining input ineligible. It cannot
                // match a fresh same-peer pull after the old source retired.
                self.channels
                    .edit(index, |state| state.input = None)
                    .ok_or(Fault::Stale)?;
                return Ok(true);
            }
            return Ok(false);
        }
        let Some(input) = &channel.state.input else {
            return Ok(false);
        };
        if input.at == input.packet.messages().len() {
            if channel.state.remote_closed() {
                self.channels
                    .edit(index, |state| state.input = None)
                    .ok_or(Fault::Stale)?;
                return Ok(true);
            }
            if self.cadet.pending_transmit().is_some() {
                return Ok(false);
            }
            let (delivery, original) = (input.packet.delivery(), channel.original);
            let hard = self.hard()?;
            return match self.cadet.receive_done(delivery) {
                Ok(transmit) => {
                    self.pending(transmit, None, PendingKind::Ack(original), hard)?;
                    self.channels
                        .edit(index, |state| state.input = None)
                        .ok_or(Fault::Stale)?;
                    Ok(true)
                }
                Err(error) if retry(&error) => Ok(false),
                Err(error) => Err(error.into()),
            };
        }
        let tail = input
            .packet
            .messages()
            .get(input.at..)
            .ok_or(Fault::Malformed)?;
        let parsed = (|| {
            let header = MessageHeader::decode(tail)?;
            let n = header.size();
            let frame = tail.get(..n).ok_or(Fault::Truncated)?;
            Ok::<_, Fault>((PeerMessage::decode(frame)?, n))
        })();
        let (message, n) = match parsed {
            Ok(parsed) => parsed,
            Err(error) => {
                self.reject_peer(index, error, observe)?;
                return Ok(true);
            }
        };
        let (group, peer) = (channel.group, channel.peer);
        let last_source_gone =
            channel.state.remote_closed() && self.peer_channel(group, peer).is_none();
        let retires_sender = last_source_gone && matches!(message, PeerMessage::PullReply { .. });
        let now = self.now()?;
        let result = if last_source_gone {
            match message {
                PeerMessage::PullReply { peers } => self
                    .core
                    .peer_pull_reply_after_close(group, peer, peers, now),
                // Sender-only observations cannot revive a gone peer and a
                // PULL request cannot be answered on the destroyed channel.
                _ => Ok(()),
            }
        } else {
            self.core
                .peer_message(group, peer, message, now, &mut self.random, &mut self.rank)
        };
        match self.core_result(result) {
            Ok(()) => {
                if retires_sender {
                    // The atomic core transition already removed qualification.
                    // Only these original native owners retire here; their late
                    // callbacks must not erase a subsequent fresh peer probe.
                    self.channels.retire_qualification(group, &peer);
                }
                self.channels
                    .edit(index, |state| {
                        let input = state.input.as_mut().ok_or(Fault::Stale)?;
                        input.at = input.at.checked_add(n).ok_or(Fault::Overflow)?;
                        Ok::<(), Fault>(())
                    })
                    .ok_or(Fault::Stale)??;
                Ok(true)
            }
            Err(Error::Protocol(Fault::WouldBlock | Fault::NotReady)) => Ok(false),
            Err(Error::Protocol(error)) => {
                self.reject_peer(index, error, observe)?;
                Ok(true)
            }
            Err(error) => Err(error),
        }
    }
    fn settle_closing(&mut self, observe: &mut impl FnMut(Event<'id>)) -> Result<bool, Error> {
        if !self.close_ready {
            return Ok(false);
        }
        for i in 0..self.closing.len() {
            let close = &self.closing[i];
            if self
                .channels
                .peers(close.group, &close.peer)
                .next()
                .is_some()
            {
                continue;
            }
            let (id, outcome) = (
                close.id,
                close.outcome.unwrap_or(if close.written {
                    Completion::Written
                } else {
                    Completion::Unsent(Fault::Closed)
                }),
            );
            self.terminal(id, outcome, true, observe)?;
            self.closing.remove(i);
            if self.closing.is_empty() {
                self.close_ready = false;
                if self.closing.capacity() > 4 {
                    self.closing = Vec::new();
                }
            }
            self.seed_cursor = Some(0);
            return Ok(true);
        }
        self.close_ready = false;
        Ok(false)
    }
    pub(super) fn settle_all_closing(
        &mut self,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        self.close_ready = !self.closing.is_empty();
        let count = self.closing.len();
        for _ in 0..count {
            if !self.settle_closing(observe)? {
                break;
            }
        }
        Ok(())
    }
    pub(super) fn retire_detached_ports(
        &mut self,
        reason: Fault,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        if self.cadet.epoch().is_some() {
            return Ok(false);
        }
        let Some((index, bound)) = self.retiring_port_from(0) else {
            return Ok(false);
        };
        let (port, effect) = (bound.port, bound.close_effect());
        if self.cadet.port_hash(port).is_ok() {
            match self.cadet.close_port(port) {
                Ok(None) => {}
                Ok(Some(_)) => return Err(Fault::Conflict.into()),
                Err(cadet::Error::Protocol(Fault::Closed)) => {}
                Err(error) => return Err(error.into()),
            }
        }
        if let Some(id) = effect {
            self.terminal(id, Completion::Unsent(reason), true, observe)?;
        }
        let _removed = self.ports.remove(index);
        Ok(true)
    }
    fn retiring_port_from(&self, from: usize) -> Option<(Slot, &Bound<'id>)> {
        self.ports.first(0)?;
        self.ports
            .ordered_from(from)
            .find(|(_, port)| port.retirement.is_some() && !self.channels.has_group(port.group))
    }
    pub(super) fn peer_work(
        &mut self,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        if self.settle_closing(observe)? {
            return Ok(true);
        }
        let mut from = self.peer_cursor;
        for _ in 0..self.channels.work_len() {
            let index = self.channels.work_from(from).ok_or(Fault::Stale)?;
            from = index.after();
            let channel = self.channels.get(index).ok_or(Fault::Stale)?;
            if channel.state.remote_closed() {
                let original = channel.original;
                if self.input(index, observe)? {
                    self.peer_cursor = from;
                    return Ok(true);
                }
                if self
                    .channels
                    .get(index)
                    .is_some_and(|c| c.state.input.is_some())
                {
                    continue;
                }
                if self.pending_channel() != Some(original) {
                    self.finish_channel(index, observe)?;
                    self.peer_cursor = from;
                    return Ok(true);
                }
                continue;
            }
            if self.input(index, observe)? {
                self.peer_cursor = from;
                return Ok(true);
            }
        }
        if self.cadet.pending_transmit().is_some() {
            return Ok(false);
        }
        let mut position = 0;
        while let Some(index) = self.channels.destroy_at(position) {
            position += 1;
            let original = self.channels.get(index).ok_or(Fault::Stale)?.original;
            let hard = self.hard()?;
            match self.cadet.destroy(original) {
                Ok(transmit) => {
                    self.pending(transmit, None, PendingKind::Destroy(original), hard)?;
                    return Ok(true);
                }
                Err(cadet::Error::Protocol(Fault::StaleGeneration | Fault::Stale)) => {
                    self.finish_channel(index, observe)?;
                    return Ok(true);
                }
                Err(error) if retry(&error) => {}
                Err(error) => return Err(error.into()),
            }
        }
        let mut from = 0;
        while let Some((index, bound)) = self.retiring_port_from(from) {
            from = index.after();
            let (group, port, id) = (bound.group, bound.port, bound.close_effect());
            if self.cadet.port_hash(port).is_err() {
                if let Some(id) = id {
                    self.terminal(id, Completion::Unsent(Fault::Closed), true, observe)?;
                }
                let _removed = self.ports.remove(index);
                return Ok(true);
            }
            let hard = self.hard()?;
            match self.cadet.close_port(port) {
                Ok(Some(transmit)) => {
                    // The existing ClosePort effect was admitted when this host
                    // accepted its actual retirement debt, not a second time.
                    self.pending = Some(Pending {
                        transmit,
                        effect: id,
                        admitted: true,
                        kind: PendingKind::ClosePort(group),
                        hard,
                        completion: None,
                    });
                    let _moved = self
                        .ports
                        .edit(index, Bound::take_close_effect)
                        .ok_or(Fault::Stale)?;
                    return Ok(true);
                }
                Ok(None) => {
                    if let Some(id) = id {
                        self.terminal(id, Completion::Unsent(Fault::Closed), true, observe)?;
                    }
                    let _removed = self.ports.remove(index);
                    return Ok(true);
                }
                Err(error) if retry(&error) => {}
                Err(error) => return Err(error.into()),
            }
        }
        if self.sends.is_empty() {
            return Ok(false);
        }
        let pass = self.channels.start_send_pass();
        for i in 0..self.sends.len() {
            let send = self.sends.get(i).ok_or(Fault::Stale)?;
            let Some(index) = self.channel_index(send.channel) else {
                let id = send.id;
                self.terminal(id, Completion::Unsent(Fault::Closed), true, observe)?;
                let _removed = self.sends.remove(i);
                return Ok(true);
            };
            let channel = self.channels.get(index).ok_or(Fault::Stale)?;
            if channel.state.revoked() || channel.state.remote_closed() {
                let id = send.id;
                let cause = if channel.state.remote_closed() {
                    Fault::Closed
                } else {
                    Fault::Cancelled
                };
                self.terminal(id, Completion::Unsent(cause), true, observe)?;
                let _removed = self.sends.remove(i);
                return Ok(true);
            }
            if channel.state.opening || channel.state.send_pass == pass {
                continue;
            }
            self.channels
                .edit(index, |state| state.send_pass = pass)
                .ok_or(Fault::Stale)?;
            let (id, original, hard) = (send.id, send.channel, send.hard);
            match self.cadet.send(original, 0, send.frame.bytes()) {
                Ok(transmit) => {
                    self.pending = Some(Pending {
                        transmit,
                        effect: Some(id),
                        admitted: true,
                        kind: PendingKind::Send(original),
                        hard,
                        completion: None,
                    });
                    let _removed = self.sends.remove(i);
                    return Ok(true);
                }
                Err(error) if retry(&error) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(false)
    }
    fn written(
        &mut self,
        written: cadet::Written<'id>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        if let Some(pending) = &mut self.pending {
            if pending.transmit != written.transmit {
                return Err(Fault::Stale.into());
            }
            pending.completion = Some(Completion::Written);
            self.settle_pending(observe)?;
        }
        if written.transmit.kind() == cadet::TransmitKind::PortOpen {
            // A real automatic reannouncement may have been tracked as Internal
            // while its immutable frame was partial. Both paths owe fresh
            // probes after this exact whole-write, never merely Connected.
            self.seed_cursor = Some(0);
        }
        Ok(())
    }
    pub(super) fn lost(
        &mut self,
        report: cadet::Loss<'id>,
        cause: cadet::LossCause,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        let reason = self.forced_loss.take().unwrap_or(match &cause {
            cadet::LossCause::Eof => Fault::Closed,
            cadet::LossCause::Io(_) => Fault::Io,
            cadet::LossCause::Protocol(error) => *error,
            cadet::LossCause::Requested => Fault::Cancelled,
        });
        let pending_report = report.pending;
        self.report.cadet_losses = self.report.cadet_losses.saturating_add(1);
        self.read_hard = None;
        self.seed_cursor = None;
        observe(Event::CadetLost { report, cause });
        if let Some(pending) = &mut self.pending {
            let completion = match pending_report {
                Some(retired) if retired.transmit == pending.transmit && !retired.exposed => {
                    Completion::Unsent(reason)
                }
                _ => Completion::Lost(reason),
            };
            pending.completion.get_or_insert(completion);
        }
        self.settle_pending(observe)?;
        for close in &mut self.closing {
            close.outcome.get_or_insert(Completion::Lost(reason));
        }
        let mut from = 0;
        while let Some(slot) = self.channels.next(from) {
            from = slot.after();
            self.finish_channel(slot, observe)?;
        }
        Ok(())
    }
    pub(super) fn native_event(
        &mut self,
        event: cadet::Step<'id>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        match event {
            cadet::Step::Written(written) => self.written(written, observe)?,
            cadet::Step::Incoming { channel, port } => {
                self.read_hard = None;
                if self.channels.is_full() {
                    observe(Event::AdmissionFailed(Fault::Capacity.into()));
                    self.forced_loss = Some(Fault::Capacity);
                    let event = self.cadet.reconnect()?;
                    self.native_event(event, observe)?;
                    return Ok(true);
                }
                let info = self.cadet.channel_info(channel)?;
                let Some(bound) = self
                    .ports
                    .values()
                    .find(|p| p.port == port && p.hash == info.port)
                else {
                    observe(Event::AdmissionFailed(Fault::StaleGeneration.into()));
                    self.forced_loss = Some(Fault::StaleGeneration);
                    let event = self.cadet.reconnect()?;
                    self.native_event(event, observe)?;
                    return Ok(true);
                };
                let group = bound.group;
                let closing = bound.retirement.is_some();
                let peer = info.peer;
                let entry = match self.channels.reserve(group, peer) {
                    Ok(entry) => entry,
                    Err(error) => {
                        observe(Event::AdmissionFailed(error.into()));
                        self.forced_loss = Some(error);
                        let event = self.cadet.reconnect()?;
                        self.native_event(event, observe)?;
                        return Ok(true);
                    }
                };
                let index = entry.insert(channel, false);
                if closing || self.core.group_hash(group).is_err() {
                    self.mark_channel(index)?;
                    return Ok(true);
                }
                let now = self.now()?;
                let result =
                    self.core
                        .peer_connected(group, peer, now, &mut self.random, &mut self.rank);
                match self.core_result(result) {
                    Ok(()) => {}
                    Err(Error::Protocol(error)) => self.reject_peer(index, error, observe)?,
                    Err(error) => return Err(error),
                }
            }
            cadet::Step::Data(packet) => {
                self.read_hard = None;
                let channel = packet.channel();
                let hard = Instant::now()
                    .checked_add(self.limits.partial_input)
                    .ok_or(Fault::Overflow)?;
                let Some(index) = self.channel_index(channel) else {
                    return Err(Fault::Stale.into());
                };
                self.channels
                    .edit(index, |source| {
                        if source.input.is_some() {
                            return Err(Fault::Conflict);
                        }
                        source.input = Some(Input {
                            packet,
                            at: 0,
                            hard,
                        });
                        Ok::<(), Fault>(())
                    })
                    .ok_or(Fault::Stale)??;
            }
            cadet::Step::Destroyed(channel) => {
                self.read_hard = None;
                let hard = self.hard()?;
                if let Some(index) = self.channel_index(channel) {
                    // Physical remote close is distinct from local revocation:
                    // preserve earlier input without permitting new peer IO.
                    self.channels
                        .edit(index, |source| source.destroyed(hard))
                        .ok_or(Fault::Stale)?;
                }
            }
            cadet::Step::Lost { report, cause, .. } => self.lost(report, cause, observe)?,
            cadet::Step::Connected(_) => {
                self.read_hard = None;
                self.seed_cursor = Some(0);
            }
            cadet::Step::ConnectRetry { error, retry_after } => {
                observe(Event::CadetRetry { error, retry_after })
            }
            cadet::Step::Unavailable(error) => return Err(error.into()),
            cadet::Step::Blocked { .. } => {
                let hard = Instant::now()
                    .checked_add(self.limits.partial_input)
                    .ok_or(Fault::Overflow)?;
                self.read_hard.get_or_insert(hard);
                return Ok(false);
            }
            cadet::Step::Activity { read_bytes, .. } => {
                if read_bytes > 0 {
                    let hard = Instant::now()
                        .checked_add(self.limits.partial_input)
                        .ok_or(Fault::Overflow)?;
                    self.read_hard.get_or_insert(hard);
                }
            }
            cadet::Step::Credit { .. }
            | cadet::Step::RejectedIncoming { .. }
            | cadet::Step::Ignored { .. } => self.read_hard = None,
            cadet::Step::WaitDeadline => return Ok(false),
            cadet::Step::Closed => return Err(Fault::Closed.into()),
        }
        Ok(true)
    }
    pub(super) fn poll_cadet(
        &mut self,
        cx: &mut Context<'_>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        let hard = self.hard()?;
        let result = self.cadet.poll(cx, None);
        if self.pending.is_none()
            && let Some(transmit) = self.cadet.pending_transmit()
        {
            self.pending(transmit, None, PendingKind::Internal, hard)?;
        }
        match result {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error.into())),
            Poll::Ready(Ok(event)) => {
                if self.native_event(event, observe)? {
                    Poll::Ready(Ok(Progress::Activity))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}
