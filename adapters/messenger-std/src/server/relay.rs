use super::*;
use super::{delivery::frame::ApplicationFrame, peer_request::Decision, replay::ReplayTarget};
#[cfg(test)]
#[path = "relay/recovery_tests.rs"]
mod recovery_tests;

pub(super) enum LiveStep {
    Idle,
    Progress,
    Backpressured,
}

enum PeerDelivery<'raw, 'c> {
    Discard(TaskId),
    Read(TaskId, core::archive::GraphPageIdentity),
    Send {
        id: TaskId,
        channel: cadet::Channel<'c>,
        sequence: u64,
        until: Instant,
        frame: core::carrier::Prepared<'raw>,
    },
}

impl<'c, 'slots, 'p, E: Entropy, const O: usize> Server<'c, 'slots, 'p, E, O> {
    pub(super) fn queue_peer_control(
        &mut self,
        room: Room<'c>,
        body: Body<'_>,
    ) -> Result<core::Operation<'c>, Error> {
        self.queue_peer_control_at(room, body, self.deadline()?, self.until()?)
    }
    /// Admit one control under its original parent targets. Capacity pressure
    /// does not renew either target or create another retained payload queue.
    pub(super) fn queue_peer_control_at(
        &mut self,
        room: Room<'c>,
        body: Body<'_>,
        deadline: u64,
        until: Instant,
    ) -> Result<core::Operation<'c>, Error> {
        if !self.identity_ready() {
            return Err(Fault::WouldBlock.into());
        }
        if self.last_now >= deadline || Instant::now() >= until {
            return Err(Fault::Deadline.into());
        }
        let source = self.rooms[self.room_index(room)?]
            .as_ref()
            .ok_or(Fault::Stale)?
            .signer;
        let peer = self.current_peer().ok_or(Fault::NotReady)?;
        if self.control_budgets.iter().flatten().count() + self.signs.iter().flatten().count()
            >= self.limits.signatures
        {
            return Err(Fault::WouldBlock.into());
        }
        let i = self
            .control_budgets
            .iter()
            .position(Option::is_none)
            .ok_or(Fault::Capacity)?;
        let operation = self
            .core
            .prepare_peer(source, peer, body, self.last_now, deadline)?;
        self.control_budgets[i] = Some(ControlBudget {
            room,
            kind: body.kind(),
            operation,
            until,
        });
        Ok(operation)
    }
    fn note_request(&mut self, room: Room<'c>, hash: Hash) -> Result<(), Error> {
        if self
            .retrievals
            .iter()
            .flatten()
            .any(|r| r.room == room && r.hash == hash)
        {
            return Ok(());
        }
        let i = self
            .retrievals
            .iter()
            .position(Option::is_none)
            .ok_or(Fault::Capacity)?;
        self.retrievals[i] = Some(Retrieval {
            room,
            hash,
            until: self.until()?,
        });
        Ok(())
    }
    pub(super) fn deliver_messages(&mut self) -> Result<LiveStep, Error> {
        if self.advance_peer_reply()? {
            return Ok(LiveStep::Progress);
        }
        for i in 0..self.live_messages.len() {
            let m = self.live_messages.at(i).ok_or(Fault::Stale)?;
            let original = m.original;
            let room = original.room();
            let LiveRoute { exclude, recent } = m.route;
            let Some(message) = self.core.read_retained(original)? else {
                self.live_messages.finish(i);
                return Ok(LiveStep::Progress);
            };
            let hash = *message.hash();
            if message.original().is_none() {
                self.live_messages.finish(i);
                return Ok(LiveStep::Progress);
            }
            let archive = self.room_history(room)?;
            match self.core.service_attribution(room, &hash, archive) {
                Ok(_) => {}
                Err(core::Error::Protocol(Fault::NotReady))
                    if message.phase() != core::MessagePhase::Rejected =>
                {
                    continue;
                }
                Err(_) => {
                    self.live_messages.finish(i);
                    return Ok(LiveStep::Progress);
                }
            }
            let kind = message.kind();
            let body = message.body()?;
            let info = matches!(body, Body::Info { .. });
            let target = if let Body::Request { hash } = body {
                Some(*hash)
            } else {
                None
            };
            if target.is_some()
                && let Some(channel) = exclude
            {
                let until = self.until()?;
                let key = self.core.room_key(room)?;
                let history = self.history.as_ref().and_then(|history| history.room(key));
                let decision = match self.tunnels.iter_mut().flatten().find(|tunnel| {
                    tunnel.channel == channel
                        && tunnel.room == room
                        && !tunnel.closing
                        && !tunnel.remote_closed
                }) {
                    Some(tunnel) => peer_request::select(
                        &self.core,
                        tunnel,
                        &hash,
                        until,
                        history,
                        &mut self.history_workspace,
                    )?,
                    None => Decision::Consume,
                };
                match decision {
                    Decision::Wait => continue,
                    Decision::Consume => {
                        self.live_messages.finish(i);
                        self.statistics.notified();
                        return Ok(LiveStep::Progress);
                    }
                    Decision::Forward => {}
                }
            }
            self.fanout.clear();
            let position = ReplayTarget::Application
                .includes(kind)
                .then(|| self.core.retained_position(original))
                .transpose()?;
            let mut talk_timestamp = None;
            if !info {
                for (row, app) in self.apps.iter().enumerate() {
                    let Some(app) = app else { continue };
                    for lease in &app.rooms {
                        if lease.room != room || !lease.phase.is_active() {
                            continue;
                        }
                        // Live work owns already examined slots. From the
                        // unexamined prefix, replay can admit the original
                        // once this live work is released.
                        if lease
                            .bootstrap
                            .zip(position)
                            .is_some_and(|(cursor, at)| cursor.covers(at))
                        {
                            continue;
                        }
                        if let Body::Talk { discourse, .. } = body {
                            let Some(member) = self.core.service_member(lease.source)? else {
                                continue;
                            };
                            let timestamp = if let Some(timestamp) = talk_timestamp {
                                timestamp
                            } else {
                                let original = message.original().ok_or(Fault::NotFound)?;
                                let timestamp = wire::envelope::Envelope::decode(original)?
                                    .header()?
                                    .timestamp
                                    .as_micros();
                                talk_timestamp = Some(timestamp);
                                timestamp
                            };
                            if !self.core.may_deliver_talk(member, discourse, timestamp)? {
                                continue;
                            }
                        }
                        self.fanout.push(Destination::App {
                            row,
                            source: lease.source,
                        })?;
                    }
                }
            }
            for (row, t) in self.tunnels.iter().enumerate() {
                let Some(t) = t else { continue };
                if t.room == room
                    && !t.closing
                    && !t.remote_closed
                    && Some(t.channel) != exclude
                    && (info || t.handshake.is_ready())
                    && !(ReplayTarget::Peer.includes(kind)
                        && t.bootstrap
                            .zip(position)
                            .is_some_and(|(cursor, at)| cursor.covers(at)))
                {
                    self.fanout.push(Destination::Peer {
                        row,
                        channel: t.channel,
                    })?;
                }
            }
            if let Some(target) = target {
                self.note_request(room, target)?;
            }
            if !self.fanout.is_empty() {
                let until = self.until()?;
                if !self.fanout.publish(
                    Delivery::Notification { original, recent },
                    &mut self.tasks,
                    &mut self.next_sequence,
                    until,
                )? {
                    return Ok(LiveStep::Backpressured);
                }
            }
            self.live_messages.finish(i);
            self.statistics.notified();
            return Ok(LiveStep::Progress);
        }
        Ok(LiveStep::Idle)
    }

    pub(super) fn queue_app_task(
        &mut self,
        row: usize,
        observe: &mut impl FnMut(Event),
    ) -> Result<bool, Error> {
        let app = self.apps[row].as_ref().ok_or(Fault::Stale)?;
        let serial = app.client.serial;
        let Some((id, t)) = self.tasks.lane(Lane::App(row)).next() else {
            return Ok(false);
        };
        let Destination::App { source, .. } = t.destination else {
            return Err(Fault::Conflict.into());
        };
        if t.queued {
            return Ok(false);
        }
        if !app.can_deliver(source) {
            self.tasks.discard(id);
            return Ok(true);
        }
        let (sequence, delivery, until) = (t.sequence, t.delivery, t.until);
        let requester = match delivery {
            Delivery::PeerRequest { .. } => return Err(Fault::Conflict.into()),
            Delivery::Get { requester, .. } => Some(requester),
            _ => None,
        };
        let original = delivery.original();
        let room = original.room();
        let key = self.core.room_key(room)?;
        let selected = match original {
            OutputOriginal::Resident(original) => ApplicationFrame::resident(
                &self.core,
                original,
                source,
                requester,
                self.room_history(room)?,
            )?,
            OutputOriginal::Archived(original) => {
                let history = self.history.as_ref().ok_or(Fault::NotReady)?;
                let Some(location) = history.room(key).and_then(|view| original.location(view))
                else {
                    self.tasks.discard(id);
                    return Ok(true);
                };
                let Some(view) = history.original_view(location)? else {
                    self.request_delivery_page(id, location.page())?;
                    return Ok(false);
                };
                let result = match requester {
                    Some(requester) => self.core.service_detached_get_original(
                        requester,
                        source,
                        location.hash(),
                        view,
                    ),
                    None => self.core.service_detached_app_bootstrap_original(
                        source,
                        location.hash(),
                        view,
                    ),
                };
                local_get::while_live(result)?
                    .map(ApplicationFrame::archived)
                    .transpose()?
            }
        };
        let Some(ApplicationFrame {
            hash,
            raw,
            attribution,
            sent,
        }) = selected
        else {
            self.tasks.discard(id);
            return Ok(true);
        };
        let flags = u32::from(sent)
            | if attribution.peer { 4 } else { 0 }
            | if delivery.is_recent() { 8 } else { 0 };
        let response = Response::Receive {
            key,
            sender: &attribution.sender,
            context: &attribution.context,
            hash: &hash,
            epoch: &attribution.epoch,
            flags,
            message: wire::SensitiveBytes::new(raw),
        };
        let mut prefix = [0; wire::RECV_PREFIX];
        let used = response.encode_prefix(self.limits.profile, &mut prefix)?;
        let prefix = &prefix[..used];
        let total = prefix.len() + raw.len();
        let (earlier, rest) = self.apps.split_at_mut(row);
        let (app, later) = rest.split_first_mut().ok_or(Fault::Stale)?;
        let app = app.as_mut().ok_or(Fault::Stale)?;
        app.io.reserve(total, Class::Ordinary)?;
        let shared = earlier
            .iter_mut()
            .chain(later)
            .flatten()
            .filter(|other| {
                other
                    .output
                    .as_ref()
                    .is_some_and(|out| out.task.is_some() && out.total == total)
            })
            .find_map(|other| other.io.try_share_front(prefix, raw).ok().flatten());
        // Sharing is optional. If its metadata allocation failed, admit a unique frame.
        let frame = match shared {
            Some(frame) => frame.into(),
            None => OwnedFrame::copy_from_parts(prefix, raw)?.into(),
        };
        app.io
            .enqueue_frame(
                frame,
                Origin {
                    client: serial,
                    sequence,
                },
                Class::Ordinary,
            )
            .map_err(|r| r.reason)?;
        app.output = Some(Output {
            sequence,
            total,
            sent: 0,
            until,
            action: WrittenAction::None,
            task: Some(id),
        });
        self.tasks.mark_queued(id)?;
        observe(Event::Queued {
            sequence,
            peer: false,
        });
        Ok(true)
    }
    pub(super) fn peer_task(&mut self, observe: &mut impl FnMut(Event)) -> Result<bool, Error> {
        if self.tasks.is_empty() || self.cadet.pending_transmit().is_some() || !self.history_ready()
        {
            return Ok(false);
        }
        for offset in 0..self.tunnels.len() {
            let row = (self.peer_delivery_cursor + offset) % self.tunnels.len();
            if self.peer_task_at(row, observe)? {
                self.peer_delivery_cursor = (row + 1) % self.tunnels.len();
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn peer_task_at(&mut self, row: usize, observe: &mut impl FnMut(Event)) -> Result<bool, Error> {
        let delivery = 'select: {
            let mut lane = self
                .tasks
                .lane(Lane::Peer(row))
                .filter(|(_, task)| !task.queued);
            let Some((first_id, first)) = lane.next() else {
                return Ok(false);
            };
            let Destination::Peer { channel, .. } = first.destination else {
                return Err(Fault::Conflict.into());
            };
            let Some(tunnel) = self.tunnels[row].as_ref().filter(|tunnel| {
                tunnel.channel == channel && !tunnel.closing && !tunnel.remote_closed
            }) else {
                break 'select PeerDelivery::Discard(first_id);
            };
            if self.cadet.channel_info(channel)?.send_credit == 0 {
                return Ok(false);
            }
            for (id, task) in std::iter::once((first_id, first)).chain(lane) {
                if task.destination != (Destination::Peer { row, channel }) {
                    break 'select PeerDelivery::Discard(id);
                }
                let (raw, layout, padding) = match task.delivery {
                    Delivery::Notification { .. }
                    | Delivery::PeerRequest {
                        answer: PeerAnswer::Resident(_),
                        ..
                    } => {
                        let message = match task.delivery {
                            Delivery::Notification { original, .. } => {
                                self.core.read_retained(original)?
                            }
                            Delivery::PeerRequest {
                                answer: PeerAnswer::Resident(answer),
                                ..
                            } if answer.source() == tunnel.source => {
                                let archive = self.room_history(tunnel.room)?;
                                self.core.read_service_request_answer(answer, archive)?
                            }
                            _ => return Err(Fault::Conflict.into()),
                        };
                        let Some(message) = message else {
                            break 'select PeerDelivery::Discard(id);
                        };
                        if !tunnel.handshake.is_ready() && message.kind() != Kind::INFO {
                            continue;
                        }
                        let Some(raw) = message.original() else {
                            break 'select PeerDelivery::Discard(id);
                        };
                        (raw, message.layout(), message.padding())
                    }
                    Delivery::HistoryReplay(_)
                    | Delivery::PeerRequest {
                        answer: PeerAnswer::Archived(_),
                        ..
                    } => {
                        if !tunnel.handshake.is_ready() {
                            continue;
                        }
                        let history = self.history.as_ref().ok_or(Fault::NotReady)?;
                        let key = self.core.room_key(tunnel.room)?;
                        let Some(view) = history.room(key) else {
                            break 'select PeerDelivery::Discard(id);
                        };
                        let location = match task.delivery {
                            Delivery::HistoryReplay(original) => original.location(view),
                            Delivery::PeerRequest {
                                answer: PeerAnswer::Archived(answer),
                                ..
                            } if answer.source() == tunnel.source => {
                                self.core.service_detached_answer_location(answer, view)?
                            }
                            _ => return Err(Fault::Conflict.into()),
                        };
                        let Some(location) = location else {
                            break 'select PeerDelivery::Discard(id);
                        };
                        let Some(view) = history.original_view(location)? else {
                            break 'select PeerDelivery::Read(id, location.page());
                        };
                        match task.delivery {
                            Delivery::HistoryReplay(_) => {
                                let Some(message) =
                                    self.core.service_detached_peer_bootstrap_original(
                                        tunnel.room,
                                        location.hash(),
                                        view,
                                    )?
                                else {
                                    break 'select PeerDelivery::Discard(id);
                                };
                                (message.bytes(), message.layout(), message.padding())
                            }
                            Delivery::PeerRequest {
                                answer: PeerAnswer::Archived(answer),
                                ..
                            } => {
                                let Some(message) =
                                    self.core.read_service_detached_answer(answer, view)?
                                else {
                                    break 'select PeerDelivery::Discard(id);
                                };
                                (message.bytes(), message.layout(), message.padding())
                            }
                            _ => return Err(Fault::Conflict.into()),
                        }
                    }
                    Delivery::Get { .. } => return Err(Fault::Conflict.into()),
                };
                let frame = carrier::prepare(
                    raw,
                    layout,
                    padding,
                    self.layouts.transport(&tunnel.peer).outgoing_padding,
                )?;
                break 'select PeerDelivery::Send {
                    id,
                    channel,
                    sequence: task.sequence,
                    until: task.until,
                    frame,
                };
            }
            return Ok(false);
        };
        match delivery {
            PeerDelivery::Discard(id) => self.tasks.discard(id),
            PeerDelivery::Read(id, page) => {
                self.request_delivery_page(id, page)?;
                return Ok(false);
            }
            PeerDelivery::Send {
                id,
                channel,
                sequence,
                until,
                frame,
            } => {
                let transmit = self
                    .cadet
                    .send_with(channel, 0, frame.encoded_len(), |bytes| {
                        frame.encode_into(bytes, &mut self.entropy)?;
                        Ok(())
                    })?;
                self.tasks.mark_queued(id)?;
                self.peer_output = Some(PeerOutput {
                    transmit,
                    target: PeerTarget::Channel(channel),
                    sequence,
                    task: Some(id),
                    until,
                });
                observe(Event::Queued {
                    sequence,
                    peer: true,
                });
            }
        }
        Ok(true)
    }
    fn receive_packet(&mut self, observe: &mut impl FnMut(Event)) -> Result<bool, Error> {
        let start = self.receive_cursor;
        for n in 0..self.received.len() {
            let index = (start + n) % self.received.len();
            if self.received[index].is_none() {
                continue;
            }
            self.receive_cursor = (index + 1) % self.received.len();
            match self.receive_packet_at(index, observe) {
                Ok(false) => {}
                Err(error) if busy(&error) => {}
                result => return result,
            }
        }
        Ok(false)
    }

    fn receive_packet_at(
        &mut self,
        receive_index: usize,
        observe: &mut impl FnMut(Event),
    ) -> Result<bool, Error> {
        let received = self.received[receive_index].as_ref().ok_or(Fault::Stale)?;
        let channel = received.input.channel();
        let Some(index) = self.tunnels.iter().position(|t| {
            t.as_ref().is_some_and(|t| {
                t.channel == channel
                    && t.room == received.room
                    && t.source == received.source
                    && !t.closing
            })
        }) else {
            // Local revocation/disappearing original source wins even while
            // another immutable history cut is frozen. Never retarget old bytes.
            self.received[receive_index] = None;
            return Ok(true);
        };
        if self.history_frozen() {
            return Ok(false);
        }
        if let Some(admitted) = received.admitted {
            return self.finish_carrier(receive_index, index, admitted);
        }
        if received.offset == received.input.messages().len() {
            if !self.history_ready() {
                return Ok(false);
            }
            if self.tunnels[index]
                .as_ref()
                .ok_or(Fault::Stale)?
                .remote_closed
            {
                // Raw processing and the original history cut actually completed.
                // Physical peer retirement permits local release, never a new ACK.
                self.received[receive_index] = None;
                return Ok(true);
            }
            if self.cadet.pending_transmit().is_some() {
                return Ok(false);
            }
            let delivery = received.input.delivery();
            let transmit = self.cadet.receive_done(delivery)?;
            let sequence = self.sequence()?;
            self.peer_output = Some(PeerOutput {
                transmit,
                target: PeerTarget::Channel(channel),
                sequence,
                task: None,
                until: self.until()?,
            });
            self.received[receive_index] = None;
            return Ok(true);
        }
        let offset = received.offset;
        let bytes = &received.input.messages()[offset..];
        let (frame, _) = gnunet_wire::official::Frame::decode_prefix(bytes)?;
        let next = offset
            .checked_add(frame.encoded_len())
            .ok_or(Fault::Overflow)?;
        let raw = carrier::decode(frame)?.expose();
        let (room, source, peer) = {
            let t = self.tunnels[index].as_ref().ok_or(Fault::Stale)?;
            (t.room, t.source, t.peer)
        };
        let key = self.core.room_key(room)?;
        let archive = self.history.as_ref().and_then(|history| history.room(key));
        let layout = self.layouts.incoming(
            &self.core,
            room,
            raw,
            peer,
            padding::Decode::Required,
            archive,
        )?;
        let kind = wire::envelope::Envelope::decode(raw)?.header()?.kind;
        let parsed = wire::message::Message::decode_with_profiles(
            raw,
            layout.body_profile(kind)?,
            layout.padding,
            padding::Decode::Required,
        )?;
        let hash = core::crypto::signature::message_hash(parsed);
        if !kind.is_known() {
            return Err(Fault::Unsupported.into());
        }
        if let Body::Info { version } = parsed.body()
            && version != carrier::VERSION
        {
            return Err(Fault::Unsupported.into());
        }
        let requested = self
            .retrievals
            .iter()
            .flatten()
            .any(|r| r.room == room && r.hash == hash);
        let archived = archive
            .map(|view| view.detached_layout(&hash))
            .transpose()?
            .flatten()
            .is_some();
        let pending = if kind == Kind::INFO
            || archived
            || self.core.service_attribution(room, &hash, archive).is_ok()
        {
            None
        } else {
            self.live_messages.reserve(
                self.core.retained_id(room, &hash)?,
                LiveRoute {
                    exclude: Some(channel),
                    recent: !requested,
                },
            )?
        };
        // The enclosing DATA and its credit stay on this channel through retries.
        let meta = ReceiveMeta {
            epoch: self.core.service_state(room)?.epoch,
            flags: 4,
            requested,
            sender_hash: None,
            context: None,
        };
        match archive {
            Some(archive) => self
                .core
                .receive_borrowed_with_history(source, meta, layout, raw, archive)?,
            None => self.core.receive_borrowed(source, meta, layout, raw)?,
        };
        let original = self.core.retained_id(room, &hash)?;
        if let (Some(pending), Some(original)) = (pending, original) {
            pending.commit(original);
        }
        let admitted = AdmittedCarrier {
            original,
            next,
            info: kind == Kind::INFO,
        };
        self.received[receive_index]
            .as_mut()
            .ok_or(Fault::Stale)?
            .admitted = Some(admitted);
        // A durable replay may already be settled. A newly queued frame stays
        // on this DATA cursor until Core has had its own turn.
        self.finish_carrier(receive_index, index, admitted)?;
        self.report.received = self.report.received.saturating_add(1);
        observe(Event::Received {
            peer: true,
            authenticated: kind == Kind::INFO
                || archived
                || self
                    .core
                    .message(room, &hash)
                    .is_ok_and(|message| message.original_signer().is_some()),
        });
        Ok(true)
    }

    fn finish_carrier(
        &mut self,
        receive: usize,
        tunnel: usize,
        admitted: AdmittedCarrier<'c>,
    ) -> Result<bool, Error> {
        if let Some(original) = admitted.original
            && self.core.retained_needs_turn(original)?
        {
            return Ok(false);
        }
        if admitted.info {
            // Both working admission and an exact retained replay verify
            // INFO against this tunnel's current peer.
            self.tunnels[tunnel]
                .as_mut()
                .ok_or(Fault::Stale)?
                .observe_handshake(&self.core, PeerHandshake::observe_info)?;
        }
        let receive = self.received[receive].as_mut().ok_or(Fault::Stale)?;
        receive.offset = admitted.next;
        receive.admitted = None;
        Ok(true)
    }
    /// Local abandonment for one actually revoked tunnel; no receive credit.
    pub(super) fn discard_tunnel_input(&mut self, channel: cadet::Channel<'c>) {
        for received in &mut self.received {
            if received
                .as_ref()
                .is_some_and(|r| r.input.channel() == channel)
            {
                *received = None;
            }
        }
    }
    /// Last room lease closure does not grant an old peer packet new authority.
    pub(super) fn discard_room_input(&mut self, room: Room<'c>) {
        for received in &mut self.received {
            if received.as_ref().is_some_and(|r| r.room == room) {
                *received = None;
            }
        }
    }
    pub(super) fn cadet_poll(
        &mut self,
        cx: &mut Context<'_>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        if self.reconcile_peer_output(observe)? {
            return Poll::Ready(Ok(Progress::Activity));
        }
        match self.receive_packet(observe) {
            Ok(true) => return Poll::Ready(Ok(Progress::Activity)),
            Ok(false) => {}
            Err(reason) => {
                // receive_packet rotated this exact original slot before any
                // fallible decoding. Refuse that input, never another channel's
                // earlier vector entry.
                let i = self
                    .receive_cursor
                    .checked_sub(1)
                    .unwrap_or(self.received.len() - 1);
                if self.received[i].is_some() {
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
                        t.closing = true;
                    }
                    self.discard_tunnel_input(channel);
                    observe(Event::PeerRefused { reason });
                    return Poll::Ready(Ok(Progress::Activity));
                }
                return Poll::Ready(Err(reason));
            }
        }
        if self.retire_remote_tunnel()? {
            return Poll::Ready(Ok(Progress::Activity));
        }
        if self.cadet.pending_transmit().is_none() {
            for i in 0..self.tunnels.len() {
                if let Some(t) = self.tunnels[i].as_ref()
                    && t.closing
                    && !t.remote_closed
                {
                    let channel = t.channel;
                    let transmit = self.cadet.destroy(channel)?;
                    let sequence = self.sequence()?;
                    self.peer_output = Some(PeerOutput {
                        transmit,
                        target: PeerTarget::CloseChannel(channel),
                        sequence,
                        task: None,
                        until: self.until()?,
                    });
                    return Poll::Ready(Ok(Progress::Activity));
                }
            }
            if self.peer_task(observe)? {
                return Poll::Ready(Ok(Progress::Activity));
            }
        }
        let deadline = self
            .peer_output
            .as_ref()
            .map(|out| out.until)
            .into_iter()
            .chain(self.cadet_pending.map(|(_, until)| until))
            .min();
        let mut gate_expired = false;
        let p = match self.cadet.poll_guarded(cx, None, &mut || {
            if deadline.is_some_and(|until| Instant::now() >= until) {
                gate_expired = true;
                return Err(Fault::Deadline.into());
            }
            Ok(())
        }) {
            Poll::Pending => {
                // CADET can start a port write during this poll. Arm its hard
                // bound even when the first write produces no progress.
                if self.cadet.pending_transmit() != self.cadet_pending.map(|(tx, _)| tx) {
                    self.refresh_cadet_pending(Instant::now());
                }
                return Poll::Pending;
            }
            Poll::Ready(Err(_)) if gate_expired => {
                self.expire_cadet_output(observe)?;
                return Poll::Ready(Ok(Progress::Activity));
            }
            Poll::Ready(p) => p?,
        };
        match p {
            cadet::Step::Incoming { channel, port } => {
                let entry = self
                    .rooms
                    .iter()
                    .flatten()
                    .find(|r| r.port == Some(port))
                    .ok_or(Fault::NotFound)?;
                let (room, closing) = (entry.room, entry.closing);
                let index = self
                    .tunnels
                    .iter()
                    .position(Option::is_none)
                    .ok_or(Fault::Capacity)?;
                let info = self.cadet.channel_info(channel)?;
                let source = self.core.attach_source(
                    room,
                    SourceRole::Peer(info.peer),
                    padding::Decode::Required,
                    None,
                )?;
                self.tunnels[index] = Some(Tunnel {
                    room,
                    source,
                    channel,
                    peer: info.peer,
                    handshake: PeerHandshake::default(),
                    info_queued: false,
                    closing,
                    remote_closed: false,
                    bootstrap: None,
                    history_reply: None,
                    until: self.until()?,
                });
            }
            cadet::Step::Written(w) => {
                if self
                    .peer_output
                    .as_ref()
                    .is_some_and(|p| p.transmit == w.transmit)
                {
                    let out = self.peer_output.take().ok_or(Fault::Stale)?;
                    if let Some(task) = out.task {
                        self.tasks.discard(task)
                    }
                    self.report.written = self.report.written.saturating_add(1);
                    observe(Event::Written {
                        sequence: out.sequence,
                        peer: true,
                    });
                    if let PeerTarget::CloseChannel(channel) = out.target {
                        self.retire_tunnel(channel)?
                    }
                }
            }
            cadet::Step::Data(input) => {
                let Some(tunnel) = self
                    .tunnels
                    .iter()
                    .flatten()
                    .find(|t| t.channel == input.channel() && !t.closing && !t.remote_closed)
                else {
                    // The original source no longer admits new DATA. No credit
                    // or replacement tunnel authority is manufactured by drop.
                    return Poll::Ready(Ok(Progress::Activity));
                };
                let (room, source) = (tunnel.room, tunnel.source);
                let i = self
                    .received
                    .iter()
                    .position(Option::is_none)
                    .ok_or(Fault::Capacity)?;
                self.received[i] = Some(Receive {
                    input,
                    room,
                    source,
                    offset: 0,
                    admitted: None,
                    until: self.until()?,
                });
            }
            cadet::Step::Credit { channel, .. } => {
                if let Some(tunnel) = self
                    .tunnels
                    .iter_mut()
                    .flatten()
                    .find(|t| t.channel == channel)
                {
                    tunnel.observe_handshake(&self.core, PeerHandshake::observe_credit)?;
                }
            }
            cadet::Step::Destroyed(channel) => {
                if let Some(tunnel) = self
                    .tunnels
                    .iter_mut()
                    .flatten()
                    .find(|t| t.channel == channel)
                {
                    // Physical close revokes new peer work immediately, but must
                    // not erase DATA already held across a history commit.
                    tunnel.remote_closed = true;
                }
            }
            cadet::Step::Lost { report, cause, .. } => {
                self.cadet_lost(Some(report), Some(cause), observe)?
            }
            cadet::Step::Blocked { reason, .. } => return Poll::Ready(Err(reason.into())),
            cadet::Step::Unavailable(e) => return Poll::Ready(Err(e.into())),
            cadet::Step::Closed => return Poll::Ready(Err(Fault::Closed.into())),
            _ => {}
        }
        Poll::Ready(Ok(Progress::Activity))
    }
    pub(super) fn relay_step(&mut self, observe: &mut impl FnMut(Event)) -> Result<bool, Error> {
        if self.history_frozen() {
            return Ok(false);
        }
        if self.entry_steps(observe)? || self.leases(observe)? {
            return Ok(true);
        }
        if self.room_step()? {
            return Ok(true);
        }
        if self.history_frozen() {
            return Ok(false);
        }
        // Share runnable relay turns with replay. Once a live batch needs
        // capacity, let writes release its slots before admitting more replay.
        if std::mem::take(&mut self.replay_due) && self.bootstrap()? {
            return Ok(true);
        }
        match self.deliver_messages()? {
            LiveStep::Progress => {
                self.replay_due = true;
                Ok(true)
            }
            LiveStep::Backpressured => Ok(false),
            LiveStep::Idle => self.bootstrap(),
        }
    }
}
