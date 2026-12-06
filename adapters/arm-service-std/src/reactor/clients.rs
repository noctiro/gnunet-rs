//! Accepted source ownership and retained official frame cursors.
use super::*;
use crate::framed::{FramedConnection, Received};
use gnunet_resources::{try_reserve_bounded, try_reserve_bounded_deque, validate_array_capacity};
use gnunet_service_runtime::{
    accepted::{AcceptError, AcceptState, AcceptedConnection, SocketEvent},
    connection::Connection,
    service::PeerAddress,
};

/// Acceptance state belongs to the original control endpoints, not a Driver borrow.
pub(super) struct ControlListeners {
    bound: BoundListeners,
    accept: AcceptState,
    next: usize,
}

impl ControlListeners {
    pub(super) fn new(bound: BoundListeners) -> Self {
        Self {
            bound,
            accept: AcceptState::default(),
            next: 0,
        }
    }

    pub(super) fn ordinary_ready(&self) -> io::Result<bool> {
        if self.accept.ready() {
            for listener in self.bound.iter() {
                if listener.level_readiness()?.is_some() {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn poll_accept(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<AcceptedConnection, SocketEvent>> {
        if !self.accept.ready() {
            return Poll::Pending;
        }
        let listeners = self.bound.iter();
        let count = listeners.len();
        for (index, listener) in listeners
            .enumerate()
            .skip(self.next)
            .chain(self.bound.iter().enumerate().take(self.next))
        {
            if let Poll::Ready(result) = listener.poll_canonical_connection(cx) {
                // A rejected connection or listener error still took this turn.
                self.next = if index + 1 == count { 0 } else { index + 1 };
                return Poll::Ready(result.map_err(|error| self.accept.failed(error)));
            }
        }
        Poll::Pending
    }

    fn client_closed(&mut self) {
        self.accept.client_closed();
    }
}

struct Session<'scope> {
    id: ClientId<'scope>,
    io: FramedConnection,
    send_first: bool,
}

/// Physical control streams, whether still scheduled or already retired by the core.
pub(super) struct Sessions<'scope> {
    active: VecDeque<Session<'scope>>,
    persisted: Vec<Connection>,
    next: usize,
    limit: usize,
}

impl<'scope> Sessions<'scope> {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        validate_array_capacity::<Session<'scope>>(limit).map_err(|_| Error::Capacity)?;
        Ok(Self {
            active: VecDeque::new(),
            persisted: Vec::new(),
            next: 0,
            limit,
        })
    }

    fn connect(
        &mut self,
        io: FramedConnection,
        owner: &mut Owner<'scope, '_, '_, '_>,
    ) -> Result<(), Error> {
        try_reserve_bounded_deque(&mut self.active, self.limit - self.persisted.len(), 1)
            .map_err(|_| Error::Capacity)?;
        // Every live session may become persistent. Retirement only moves its
        // original socket into already reserved space.
        try_reserve_bounded(&mut self.persisted, self.limit, self.active.len() + 1)
            .map_err(|_| Error::Capacity)?;
        let id = owner.connect()?;
        self.active.push_back(Session {
            id,
            io,
            send_first: false,
        });
        Ok(())
    }

    /// Remove the active row after the core confirms its cleanup policy.
    /// Returns whether the original stream was physically closed.
    fn remove(
        &mut self,
        index: usize,
        retire: impl FnOnce(ClientId<'scope>) -> Result<bool, Error>,
    ) -> Result<bool, Error> {
        let id = self.active.get(index).ok_or(Error::Mapping)?.id;
        let persist = retire(id)?;
        let session = self.active.remove(index).ok_or(Error::Mapping)?;
        if self.next > index {
            self.next -= 1;
        }
        if self.next >= self.active.len() {
            self.next = 0;
        }
        if persist {
            self.persisted.push(session.io.into_connection());
        } else {
            drop(session);
        }
        // Keep a small allocation for sequential clients; release capacity
        // from a burst when the active queue empties.
        if self.active.is_empty() {
            if self.active.capacity() > RETAINED_IDLE_ROWS {
                self.active = VecDeque::new();
            }
            if self.persisted.is_empty() && self.persisted.capacity() > RETAINED_IDLE_ROWS {
                self.persisted = Vec::new();
            }
        }
        Ok(!persist)
    }

    pub(super) fn len(&self) -> usize {
        self.active.len()
    }

    pub(super) fn persisted_count(&self) -> usize {
        self.persisted.len()
    }

    pub(super) fn clear(&mut self) {
        self.active = VecDeque::new();
        self.persisted = Vec::new();
        self.next = 0;
    }

    pub(super) fn position(&self, id: ClientId<'scope>) -> Option<usize> {
        self.active.iter().position(|session| session.id == id)
    }

    pub(super) fn ordinary_ready(&self) -> io::Result<bool> {
        for session in &self.active {
            if session.io.ordinary_ready()? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl<'view, 'scope, 'spec, 'slots, 'bytes, C: Clock>
    Driver<'view, 'scope, 'spec, 'slots, 'bytes, C>
{
    /// Admit an externally accepted connection using its original socket to check peer policy.
    /// Returns false when access is denied, or an I/O error when the peer cannot be checked.
    pub fn admit(&mut self, stream: Connection) -> Result<bool, Error> {
        let peer = stream
            .tcp_peer_address()
            .map_err(Error::Io)?
            .map_or(PeerAddress::Unix, PeerAddress::Tcp);
        self.admit_peer(stream, peer)
    }

    fn admit_peer(&mut self, stream: Connection, peer: PeerAddress) -> Result<bool, Error> {
        let allowed = match peer {
            PeerAddress::Unix => self
                .state
                .access
                .unix_access()
                .allows(&stream)
                .map_err(Error::Io)?,
            PeerAddress::Tcp(address) => self.state.access.tcp.allows(address.ip()),
        };
        if !allowed {
            return Ok(false);
        }
        let l = self.state.limits;
        let io = FramedConnection::new(stream, l.frame_bytes, l.tx_bytes, l.tx_frames, l.io_slice)
            .map_err(|_| Error::Capacity)?;
        self.state.sessions.connect(io, self.owner)?;
        self.state.counters.accepted = self.state.counters.accepted.saturating_add(1);
        Ok(true)
    }
    pub(super) fn close(&mut self, index: usize, resource: bool) -> Result<(), Error> {
        let closed = self.state.sessions.remove(index, |id| {
            let persist = self.owner.client_persisted(id)?;
            self.owner.disconnect(id)?;
            Ok(persist)
        })?;
        if closed {
            // Only a physical close can resume EMFILE acceptance.
            if let Some(control) = &mut self.state.control {
                control.client_closed();
            }
            self.state.counters.closed = self.state.counters.closed.saturating_add(1);
            self.state.counters.resource_closes = self
                .state
                .counters
                .resource_closes
                .saturating_add(u64::from(resource));
        }
        Ok(())
    }

    pub(super) fn close_runtime_streams(&mut self) -> Result<(), Error> {
        drop(self.state.control.take());
        while !self.state.sessions.active.is_empty() {
            let closed = self
                .state
                .sessions
                .remove(0, |id| self.owner.client_persisted(id).map_err(Error::from))?;
            if closed {
                self.state.counters.closed = self.state.counters.closed.saturating_add(1);
            }
        }
        self.state.sessions.active = VecDeque::new();
        if self.state.sessions.persisted.is_empty() {
            self.state.sessions.persisted = Vec::new();
        }
        Ok(())
    }

    pub(super) fn handoff(&mut self) -> Result<bool, Error> {
        let Some(frame) = self.owner.frame() else {
            return Ok(false);
        };
        let id = frame.client;
        let ticket = frame.ticket;
        let index = self.state.sessions.position(id).ok_or(Error::Mapping)?;
        let handoff = match self.state.sessions.active[index].io.reserve(frame.bytes) {
            Ok(slot) => match self.owner.take_frame(ticket) {
                Ok(bytes) => {
                    slot.commit(bytes);
                    Ok(())
                }
                Err(gnunet_arm_service_core::Error::Capacity) => Err(framed::Error::Capacity),
                Err(error) => return Err(error.into()),
            },
            Err(error) => Err(error),
        };
        if let Err(error) = handoff {
            self.state.diagnostic(Diagnostic::Peer(error));
            self.close(index, true)?;
        } else {
            self.state.counters.handed_off = self.state.counters.handed_off.saturating_add(1);
            self.owner
                .set_mq_length(id, self.state.sessions.active[index].io.mq_length())?;
        }
        Ok(true)
    }
    pub(super) fn poll_accept(&mut self, cx: &mut Context<'_>) -> Poll<Result<bool, Error>> {
        let Some(control) = &mut self.state.control else {
            return Poll::Pending;
        };
        let accepted = match control.poll_accept(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(accepted)) => accepted,
            Poll::Ready(Err(event)) => {
                match event {
                    SocketEvent::Failed(AcceptError::Initialization(error)) => self
                        .state
                        .diagnostic(Diagnostic::AcceptedSocketFailure(error)),
                    SocketEvent::Failed(error @ AcceptError::Accept(_)) if error.is_emfile() => {}
                    SocketEvent::Failed(AcceptError::Accept(error)) => {
                        self.state.diagnostic(Diagnostic::Accept(error))
                    }
                    SocketEvent::Failed(AcceptError::Credentials(error)) => {
                        self.state.diagnostic(Diagnostic::Credentials(error))
                    }
                    SocketEvent::Diagnostic(diagnostic) => self
                        .state
                        .diagnostic(Diagnostic::AcceptedSocket(diagnostic)),
                }
                return Poll::Ready(Ok(true));
            }
        };
        let (stream, peer, diagnostics) = accepted.into_parts();
        for diagnostic in diagnostics {
            self.state
                .diagnostic(Diagnostic::AcceptedSocket(diagnostic));
        }
        Poll::Ready(match self.admit_peer(stream, peer) {
            Ok(_admitted) => Ok(true),
            // The original accept supplied the address; only a credential query can fail here.
            Err(Error::Io(error)) => {
                self.state.diagnostic(Diagnostic::Credentials(error));
                Ok(true)
            }
            Err(
                Error::Capacity
                | Error::Core(
                    gnunet_arm_service_core::Error::Capacity
                    | gnunet_arm_service_core::Error::Exhausted,
                ),
            ) => Ok(true),
            Err(error) => Err(error),
        })
    }
    pub(super) fn receive_session(
        &mut self,
        index: usize,
        cx: &mut Context<'_>,
    ) -> Result<bool, Error> {
        let session = &mut self.state.sessions.active[index];
        let buffered = session.io.buffered_bytes();
        match session.io.poll_receive(cx) {
            Poll::Ready(Ok(Received::Frame(bytes))) => {
                // Timestamp dispatch, not socket readiness. A failed clock
                // read leaves the complete frame available on the next poll.
                let now = self.clock.utc().map_err(Error::Clock)?;
                match self.owner.receive(session.id, bytes, now, self.rows) {
                    Ok(()) => {
                        if let Err(error) = session.io.consume_frame() {
                            self.state.diagnostic(Diagnostic::Peer(error));
                            self.close(index, false)?;
                        }
                        self.state.counters.received =
                            self.state.counters.received.saturating_add(1);
                    }
                    Err(gnunet_arm_service_core::Error::Busy) => {
                        return Ok(session.io.buffered_bytes() != buffered);
                    }
                    Err(gnunet_arm_service_core::Error::Malformed) => self.close(index, false)?,
                    Err(
                        gnunet_arm_service_core::Error::Capacity
                        | gnunet_arm_service_core::Error::Exhausted,
                    ) => self.close(index, true)?,
                    Err(error) => return Err(error.into()),
                }
                Ok(true)
            }
            Poll::Ready(Ok(Received::Eof { partial })) => {
                if partial {
                    self.state
                        .diagnostic(Diagnostic::Peer(framed::Error::Malformed));
                }
                self.close(index, false)?;
                Ok(true)
            }
            Poll::Ready(Err(error)) => {
                self.state.diagnostic(Diagnostic::Peer(error));
                self.close(index, false)?;
                Ok(true)
            }
            Poll::Pending => Ok(session.io.buffered_bytes() != buffered),
        }
    }
    pub(super) fn send_session(
        &mut self,
        index: usize,
        cx: &mut Context<'_>,
    ) -> Result<bool, Error> {
        let session = &mut self.state.sessions.active[index];
        match session.io.poll_send(cx) {
            Poll::Ready(Ok(true)) => {
                self.owner
                    .set_mq_length(session.id, session.io.mq_length())?;
                Ok(true)
            }
            Poll::Ready(Err(error)) => {
                self.state.diagnostic(Diagnostic::Peer(error));
                self.close(index, false)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }
    pub(super) fn poll_sessions(&mut self, cx: &mut Context<'_>) -> Result<bool, Error> {
        let count = self.state.sessions.len();
        let first = self.state.sessions.next;
        for index in (first..count).chain(0..first) {
            let id = self.state.sessions.active[index].id;
            let send_first = self.state.sessions.active[index].send_first;
            for receive in [!send_first, send_first] {
                let progress = if receive {
                    self.receive_session(index, cx)?
                } else {
                    self.send_session(index, cx)?
                };
                if progress {
                    let sessions = &mut self.state.sessions;
                    let count = sessions.len();
                    sessions.next = if count == 0 {
                        0
                    } else if let Some(session) =
                        sessions.active.get_mut(index).filter(|s| s.id == id)
                    {
                        session.send_first = receive;
                        if index + 1 == count { 0 } else { index + 1 }
                    } else {
                        index % count
                    };
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
}
