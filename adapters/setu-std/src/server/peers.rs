//! Real CADET port/channel/immutable write ownership on one original MQ.
use super::*;
impl<'id, 'slots> Server<'id, 'slots> {
    pub(super) fn port_slot(&self, client: &CoreClient) -> Option<PackedSlot> {
        self.ports
            .iter()
            .find_map(|(slot, port)| (port.client == *client).then_some(slot))
    }
    fn retire_port(&mut self, slot: PackedSlot) -> Result<(), Error> {
        let port = self
            .ports
            .remove_retaining_initial_capacity(slot)
            .ok_or(Fault::Stale)?;
        self.ports.reclaim_sparse_capacity();
        self.core.listener_closed(&port.client)?;
        Ok(())
    }
    pub(super) fn finish_peers(&mut self) -> Result<(), Error> {
        let mut next = 0;
        while let Some(slot) = self.peers.first_slot_from(next) {
            next = slot.after();
            self.finish_peer(slot)?;
        }
        Ok(())
    }
    pub(super) fn effect(&mut self, observe: &mut impl FnMut(Event<'id>)) -> Result<bool, Error> {
        let Some(effect) = self.core.next_effect() else {
            return Ok(false);
        };
        match effect {
            Effect::Listen { client, app } => match self.ports.reserve_entry() {
                Ok(entry) => {
                    entry.insert(Bound {
                        client,
                        app,
                        port: None,
                        ready: false,
                        closing: false,
                        hard: None,
                    });
                }
                Err(error) => {
                    self.core.listener_ready(&client, Err(error))?;
                    observe(Event::Refused {
                        operation: None,
                        error,
                    });
                }
            },
            Effect::Unlisten { client, .. } => {
                if let Some(slot) = self.port_slot(&client) {
                    let hard = self.hard()?;
                    let p = self.ports.get_mut(slot).ok_or(Fault::Stale)?;
                    p.closing = true;
                    p.hard.get_or_insert(hard);
                } else {
                    self.core.listener_closed(&client)?;
                }
            }
            Effect::Open {
                operation,
                peer,
                app,
            } => match self.opens.reserve_entry() {
                Ok(entry) => {
                    entry.insert(Opening {
                        operation,
                        peer,
                        app,
                    });
                }
                Err(error) => {
                    self.core.connect_failed(&operation, error)?;
                    observe(Event::Refused {
                        operation: Some(operation),
                        error,
                    });
                }
            },
            Effect::Send {
                operation,
                transmission,
                ..
            } => {
                if let Some(slot) = self.op_slot(&operation) {
                    let p = self.peers.get_mut(slot).ok_or(Fault::Stale)?;
                    if p.send.is_some() {
                        return Err(Fault::Conflict.into());
                    }
                    p.send = Some(transmission);
                } else {
                    self.core.abort(&operation, Fault::NotReady)?;
                }
            }
            Effect::Close { operation } => {
                if let Some(slot) = self.op_slot(&operation) {
                    self.mark_close(slot)?;
                } else {
                    let slot = self
                        .opens
                        .iter()
                        .find_map(|(slot, open)| (open.operation == operation).then_some(slot));
                    if let Some(slot) = slot {
                        drop(self.opens.remove_retaining_initial_capacity(slot));
                        self.opens.reclaim_sparse_capacity();
                    }
                    self.core.retired(&operation)?;
                }
            }
            Effect::CloseClient { client, error } => {
                if let Some(slot) = self.app_slot(&client) {
                    self.stop_app(slot, CloseCause::Fault(error.into()), observe)?;
                }
            }
        }
        Ok(true)
    }
    fn pending(
        &mut self,
        transmit: cadet::Transmit<'id>,
        action: Action<'id>,
        started: Instant,
    ) -> Result<(), Error> {
        if self.pending.is_some() {
            return Err(Fault::Conflict.into());
        }
        let hard = started
            .checked_add(self.limits.retirement_grace)
            .ok_or(Fault::Overflow)?;
        self.pending = Some(Pending {
            transmit,
            action,
            hard,
        });
        Ok(())
    }
    pub(super) fn retire_closed_ports(&mut self) -> Result<bool, Error> {
        let mut next = 0;
        while let Some(slot) = self.ports.first_slot_from(next) {
            next = slot.after();
            let p = self.ports.get(slot).ok_or(Fault::Stale)?;
            if !p.closing {
                continue;
            }
            if p.port.is_none() {
                self.retire_port(slot)?;
                return Ok(true);
            }
            let port = p.port.ok_or(Fault::Stale)?;
            if self.cadet.port_hash(port).is_err() {
                self.retire_port(slot)?;
                return Ok(true);
            }
            if self.cadet.pending_transmit().is_some() {
                continue;
            }
            let started = Instant::now();
            match self.cadet.close_port(port) {
                Ok(Some(transmit)) => {
                    self.pending(transmit, Action::PortClose(port), started)?;
                    return Ok(true);
                }
                Ok(None) => {
                    self.retire_port(slot)?;
                    return Ok(true);
                }
                Err(e) if retry(&e) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(false)
    }
    fn reconcile_ports(&mut self) -> Result<bool, Error> {
        let mut next = 0;
        while let Some(slot) = self.ports.first_slot_from(next) {
            next = slot.after();
            let p = self.ports.get(slot).ok_or(Fault::Stale)?;
            if p.closing || p.ready {
                continue;
            }
            if let Some(port) = p.port
                && self.cadet.port_announced(port).unwrap_or(false)
            {
                let p = self.ports.get_mut(slot).ok_or(Fault::Stale)?;
                p.ready = true;
                match self.core.listener_ready(&p.client, Ok(())) {
                    Ok(()) => {}
                    Err(Fault::Cancelled) => {
                        p.closing = true;
                        p.hard = Some(
                            Instant::now()
                                .checked_add(self.limits.retirement_grace)
                                .ok_or(Fault::Overflow)?,
                        );
                    }
                    Err(e) => return Err(e.into()),
                }
                return Ok(true);
            }
        }
        Ok(false)
    }
    fn input(
        &mut self,
        slot: PackedSlot,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        let Some(peer) = self.peers.get(slot) else {
            return Ok(false);
        };
        if peer.closing && !peer.remote_closed {
            return Ok(false);
        }
        let Some(input) = &peer.input else {
            return Ok(false);
        };
        // A fully received packet still belongs to the original operation when
        // a later Destroyed event retires its native channel. Do not announce a
        // new incoming operation after its source has already gone.
        if peer.remote_closed && peer.operation.is_none() {
            self.peers.get_mut(slot).ok_or(Fault::Stale)?.input = None;
            return Ok(true);
        }
        let messages = input.packet.messages();
        if input.at == messages.len() {
            if peer.remote_closed {
                // The real channel is gone: release only the local packet. Its
                // old Delivery is no longer eligible for receive_done/ACK.
                self.peers.get_mut(slot).ok_or(Fault::Stale)?.input = None;
                return Ok(true);
            }
            if self.cadet.pending_transmit().is_some() {
                return Ok(false);
            }
            let delivery = input.packet.delivery();
            let channel = peer.channel;
            let started = Instant::now();
            return match self.cadet.receive_done(delivery) {
                Ok(transmit) => {
                    self.peers.get_mut(slot).ok_or(Fault::Stale)?.input = None;
                    self.pending(transmit, Action::Ack(channel), started)?;
                    Ok(true)
                }
                Err(e) if retry(&e) => Ok(false),
                Err(e) => Err(e.into()),
            };
        }
        let tail = messages.get(input.at..).ok_or(Fault::Malformed)?;
        let header = MessageHeader::decode(tail)?;
        let n = header.size();
        let Some(frame) = tail.get(..n) else {
            self.reject_input(slot, Fault::Truncated, observe)?;
            return Ok(true);
        };
        let operation = peer.operation.clone();
        let result = if let Some(operation) = operation {
            self.core
                .receive(&operation, frame, &mut self.codec)
                .map(|()| None)
        } else {
            let listener = peer.listener.as_ref().ok_or(Fault::Stale)?.clone();
            let info = self.cadet.channel_info(peer.channel)?;
            let now = self.now()?;
            let expires = peer.expires;
            self.core
                .incoming(&listener, info.peer, frame, now, expires)
                .map(Some)
        };
        match result {
            Ok(operation) => {
                let p = self.peers.get_mut(slot).ok_or(Fault::Stale)?;
                if let Some(operation) = operation {
                    p.operation = Some(operation);
                    p.listener = None;
                }
                p.input.as_mut().ok_or(Fault::Stale)?.at += n;
                Ok(true)
            }
            Err(Fault::WouldBlock) => Ok(false),
            Err(e) => {
                self.reject_input(slot, e, observe)?;
                Ok(true)
            }
        }
    }
    fn reject_input(
        &mut self,
        slot: PackedSlot,
        error: Fault,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        let operation = self.peers.get(slot).ok_or(Fault::Stale)?.operation.clone();
        if let Some(op) = &operation {
            self.core.abort(op, error)?;
        }
        observe(Event::Refused { operation, error });
        // Rejected/cancelled input is abandoned, never credited as processed.
        // In particular, a remotely closed channel must not retry it forever.
        self.peers.get_mut(slot).ok_or(Fault::Stale)?.input = None;
        self.mark_close(slot)
    }
    pub(super) fn peer_work(
        &mut self,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        if self.reconcile_ports()? || self.retire_closed_ports()? || self.receive_peers(observe)? {
            return Ok(true);
        }
        if self.cadet.pending_transmit().is_some() {
            return Ok(false);
        }
        if self.destroy_peers()? || self.bind_ports()? || self.open_peer()? {
            return Ok(true);
        }
        self.send_peers(observe)
    }
    fn receive_peers(&mut self, observe: &mut impl FnMut(Event<'id>)) -> Result<bool, Error> {
        let limit = self.peers.limit();
        for (start, end) in [(self.peer_cursor, limit), (0, self.peer_cursor)] {
            let mut next = start;
            while let Some(slot) = self.peers.first_slot_from(next)
                && slot.offset() < end
            {
                next = slot.after();
                if self.input(slot, observe)? {
                    self.peer_cursor = next % limit;
                    return Ok(true);
                }
                let peer = self.peers.get(slot).ok_or(Fault::Stale)?;
                // A remotely closed channel must release its already-admitted
                // input and any original write debt before the terminal callback.
                if peer.remote_closed
                    && peer.input.is_none()
                    && !self
                        .pending
                        .as_ref()
                        .is_some_and(|p| Self::action_channel(&p.action) == Some(peer.channel))
                {
                    self.finish_peer(slot)?;
                    self.peer_cursor = next % limit;
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
    fn destroy_peers(&mut self) -> Result<bool, Error> {
        let mut next = 0;
        while let Some(slot) = self.peers.first_slot_from(next) {
            next = slot.after();
            let peer = self.peers.get(slot).ok_or(Fault::Stale)?;
            let channel = peer.channel;
            if peer.closing {
                let started = Instant::now();
                match self.cadet.destroy(channel) {
                    Ok(transmit) => {
                        self.pending(transmit, Action::Destroy(channel), started)?;
                        return Ok(true);
                    }
                    Err(e) if retry(&e) => {}
                    Err(cadet::Error::Protocol(Fault::StaleGeneration | Fault::Stale)) => {
                        self.finish_peer(slot)?;
                        return Ok(true);
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(false)
    }
    fn bind_ports(&mut self) -> Result<bool, Error> {
        let mut next = 0;
        while let Some(slot) = self.ports.first_slot_from(next) {
            next = slot.after();
            let port = self.ports.get(slot).ok_or(Fault::Stale)?;
            if port.port.is_none() && !port.closing {
                let hash = port.app;
                let started = Instant::now();
                match self.cadet.listen(hash) {
                    Ok(port) => {
                        self.ports.get_mut(slot).ok_or(Fault::Stale)?.port = Some(port);
                        let tx = self.cadet.pending_transmit().ok_or(Fault::Stale)?;
                        self.pending(tx, Action::PortOpen(port), started)?;
                        return Ok(true);
                    }
                    Err(e) if retry(&e) => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(false)
    }
    fn open_peer(&mut self) -> Result<bool, Error> {
        let Some(slot) = self.opens.first_slot_from(0) else {
            return Ok(false);
        };
        if self.peers.is_full() {
            // Existing channels can still send and retire to free capacity.
            return Ok(false);
        }
        let open = self.opens.get(slot).ok_or(Fault::Stale)?;
        let entry = self.peers.reserve_entry()?;
        let started = Instant::now();
        match self.cadet.open(open.peer, open.app) {
            Ok(channel) => {
                let open = self
                    .opens
                    .remove_retaining_initial_capacity(slot)
                    .ok_or(Fault::Stale)?;
                self.opens.reclaim_sparse_capacity();
                entry.insert(Peer {
                    channel,
                    operation: Some(open.operation),
                    listener: None,
                    expires: 0,
                    opening: true,
                    closing: false,
                    remote_closed: false,
                    hard: None,
                    send: None,
                    input: None,
                });
                let tx = self.cadet.pending_transmit().ok_or(Fault::Stale)?;
                self.pending(tx, Action::Open(channel), started)?;
                Ok(true)
            }
            Err(e) if retry(&e) => Ok(false),
            Err(e) => {
                let open = self
                    .opens
                    .remove_retaining_initial_capacity(slot)
                    .ok_or(Fault::Stale)?;
                self.opens.reclaim_sparse_capacity();
                self.core.connect_failed(&open.operation, Fault::Io)?;
                Err(e.into())
            }
        }
    }
    fn send_peers(&mut self, observe: &mut impl FnMut(Event<'id>)) -> Result<bool, Error> {
        let limit = self.peers.limit();
        for (start, end) in [(self.peer_cursor, limit), (0, self.peer_cursor)] {
            let mut next = start;
            while let Some(slot) = self.peers.first_slot_from(next)
                && slot.offset() < end
            {
                next = slot.after();
                let peer = self.peers.get(slot).ok_or(Fault::Stale)?;
                if peer.closing || peer.opening {
                    continue;
                }
                let Some(transmission) = &peer.send else {
                    continue;
                };
                let channel = peer.channel;
                let operation = peer.operation.as_ref().ok_or(Fault::Stale)?;
                let bytes = self.core.leased_output(operation, transmission)?;
                let started = Instant::now();
                match self.cadet.send(channel, 0, bytes) {
                    Ok(transmit) => {
                        let operation = operation.clone();
                        let transmission = self
                            .peers
                            .get_mut(slot)
                            .and_then(|peer| peer.send.take())
                            .ok_or(Fault::Stale)?;
                        self.pending(
                            transmit,
                            Action::Send {
                                channel,
                                operation,
                                transmission,
                            },
                            started,
                        )?;
                        self.peer_cursor = next % limit;
                        return Ok(true);
                    }
                    Err(cadet::Error::Protocol(Fault::WouldBlock | Fault::NotReady)) => {}
                    Err(e) => {
                        let reason = match &e {
                            cadet::Error::Protocol(reason) => *reason,
                            _ => Fault::Io,
                        };
                        let operation = operation.clone();
                        self.core.abort(&operation, reason)?;
                        self.mark_close(slot)?;
                        observe(Event::Refused {
                            operation: Some(operation),
                            error: reason,
                        });
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }
    fn action_channel(action: &Action<'id>) -> Option<cadet::Channel<'id>> {
        match action {
            Action::Open(c)
            | Action::Destroy(c)
            | Action::Ack(c)
            | Action::Send { channel: c, .. } => Some(*c),
            _ => None,
        }
    }
    fn written(&mut self, written: cadet::Written<'id>) -> Result<(), Error> {
        let Some(pending) = self.pending.take() else {
            self.reconcile_ports()?;
            return Ok(());
        };
        if pending.transmit != written.transmit {
            self.pending = Some(pending);
            return Err(Fault::Stale.into());
        }
        match pending.action {
            Action::Open(channel) => {
                if let Some(slot) = self.peer_slot(channel) {
                    let p = self.peers.get_mut(slot).ok_or(Fault::Stale)?;
                    p.opening = false;
                    if !p.closing {
                        let info = self.cadet.channel_info(channel)?;
                        let operation = p.operation.as_ref().ok_or(Fault::Stale)?;
                        if let Err(e) = self.core.connected(operation, info.peer)
                            && e != Fault::Stale
                        {
                            self.mark_close(slot)?;
                        }
                    }
                }
            }
            Action::Send {
                operation,
                transmission,
                ..
            } => {
                match self.core.sent(&operation, &transmission) {
                    Ok(()) => {}
                    Err(Fault::Stale) => {}
                    Err(e) => return Err(e.into()),
                }
                self.report.peer_frames = self.report.peer_frames.saturating_add(1);
            }
            Action::Destroy(channel) => {
                if let Some(slot) = self.peer_slot(channel) {
                    self.finish_peer(slot)?;
                }
            }
            Action::PortClose(port) => {
                let slot = self
                    .ports
                    .iter()
                    .find_map(|(slot, bound)| (bound.port == Some(port)).then_some(slot));
                if let Some(slot) = slot {
                    self.retire_port(slot)?;
                }
            }
            Action::Ack(_) => self.report.receive_done = self.report.receive_done.saturating_add(1),
            Action::PortOpen(port) => {
                let _same = self.cadet.port_announced(port)?;
            }
            Action::Internal => {}
        }
        self.reconcile_ports()?;
        Ok(())
    }
    pub(super) fn native_event(
        &mut self,
        event: cadet::Step<'id>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        match event {
            cadet::Step::Written(w) => self.written(w)?,
            cadet::Step::Incoming { channel, port } => {
                self.read_hard = None;
                let listener = self
                    .ports
                    .values()
                    .find(|p| p.port == Some(port) && !p.closing)
                    .map(|p| p.client.clone());
                let now = self.now()?;
                let expires = self.expires(now)?;
                let closing = listener.is_none();
                let hard = if closing { Some(self.hard()?) } else { None };
                let Ok(entry) = self.peers.reserve_entry() else {
                    // CADET already admitted this channel. Reconnect so the
                    // native channel cannot outlive its missing owner row.
                    let lost = self.cadet.reconnect()?;
                    self.native_event(lost, observe)?;
                    return Ok(true);
                };
                entry.insert(Peer {
                    channel,
                    operation: None,
                    listener,
                    expires,
                    opening: false,
                    closing,
                    remote_closed: false,
                    hard,
                    send: None,
                    input: None,
                });
            }
            cadet::Step::Data(packet) => {
                self.read_hard = None;
                let channel = packet.channel();
                if let Some(slot) = self.peer_slot(channel) {
                    let p = self.peers.get_mut(slot).ok_or(Fault::Stale)?;
                    if p.input.is_some() {
                        return Err(Fault::Conflict.into());
                    }
                    p.input = Some(Input { packet, at: 0 });
                } else {
                    return Err(Fault::Stale.into());
                }
            }
            cadet::Step::Destroyed(channel) => {
                self.read_hard = None;
                if let Some(slot) = self.peer_slot(channel) {
                    let hard = self.hard()?;
                    let p = self.peers.get_mut(slot).ok_or(Fault::Stale)?;
                    p.remote_closed = true;
                    p.closing = true;
                    p.send = None;
                    // Preserve earlier complete DATA for the original operation.
                    // The old channel stays physically gone and cannot send/ACK.
                    p.hard.get_or_insert(hard);
                }
            }
            cadet::Step::Lost { report, cause, .. } => {
                self.pending = None;
                self.read_hard = None;
                // The CADET client detached the physical stream before this
                // event. Original pending payloads are never rebound/replayed.
                self.finish_peers()?;
                self.report.cadet_losses = self.report.cadet_losses.saturating_add(1);
                observe(Event::CadetLost { report, cause });
                self.retire_closed_ports()?;
            }
            cadet::Step::ConnectRetry { error, retry_after } => {
                observe(Event::CadetRetry { error, retry_after })
            }
            cadet::Step::Unavailable(e) => return Err(e.into()),
            cadet::Step::Blocked { .. } => {
                let hard = self.hard()?;
                self.read_hard.get_or_insert(hard);
                return Ok(false);
            }
            cadet::Step::WaitDeadline => return Ok(false),
            cadet::Step::Closed => return Err(Fault::Closed.into()),
            cadet::Step::Connected(_) => {}
            cadet::Step::Credit { .. }
            | cadet::Step::RejectedIncoming { .. }
            | cadet::Step::Ignored { .. } => {
                self.read_hard = None;
            }
            cadet::Step::Activity { read_bytes, .. } => {
                if read_bytes > 0 {
                    let hard = self.hard()?;
                    self.read_hard.get_or_insert(hard);
                }
            }
        }
        Ok(true)
    }
    pub(super) fn poll_cadet(
        &mut self,
        cx: &mut Context<'_>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        let started = Instant::now();
        let result = self.cadet.poll(cx, None);
        // Automatic port restoration/rejection also owns one original immutable
        // MQ frame. Give it the same finite physical drain budget, no thread.
        if self.pending.is_none()
            && let Some(transmit) = self.cadet.pending_transmit()
        {
            self.pending(transmit, Action::Internal, started)?;
        }
        match result {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e.into())),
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
