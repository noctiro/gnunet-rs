//! Bounded native host for the official STATISTICS service core.
//!
//! GNUnet v0.29.1's `gnunet-service-statistics.c:415,589,732,800` dispatches
//! GET, SET, WATCH and DISCONNECT respectively. DISCONNECT is a processing
//! barrier, not EOF or a durable commit. This adapter adds no wire protocol.
//! The application binds and removes the socket and owns persistent storage.

use crate::IpcError;
use gnunet_resources::reclaim_sparse;
use gnunet_service_runtime::acl::AccessPolicy;
use gnunet_service_runtime::connection::Connection;
use gnunet_service_runtime::framing::{
    BufferedReadStep, FrameReadError, FramedRx, ReadBounds, ReceiveAhead,
};
use gnunet_service_runtime::local::Listener as LocalListener;
use gnunet_service_runtime::readiness::ReadySlots;
/// Shared host-owned listener and service policy types used by this IPC adapter.
pub use gnunet_service_runtime::service::{Listener, PeerAddress, ServiceOptions, ShutdownMode};
use gnunet_service_runtime::{clock::RuntimeClock, credentials::UnixAccess};
use gnunet_statistics::{
    ClientId, Notification, Reply, Request, SnapshotId, Statistics, encode_disconnect_confirmation,
};
use gnunet_types::{Error, slot_heap};
use gnunet_wire::official::{HEADER_LEN, MAX_MESSAGE_SIZE};
use std::{
    collections::VecDeque,
    future::{Future, poll_fn},
    io,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::Instant;

mod output;
use output::Output;

use gnunet_service_runtime::accepted::{AcceptError, AcceptState, AcceptedConnection, SocketEvent};

// Keep a small amount of send storage warm per idle connection. A burst may
// use the full service budget while active but cannot reserve it while idle.
const IDLE_SEND_REUSE_BYTES: usize = 4 * 1024;
const EVENTS_PER_YIELD: usize = 8;
const RECEIVE_AHEAD_BYTES: usize = 96;

/// Explicit host resource and inactivity limits, in addition to core capacities.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Simultaneously admitted sockets, between one and the core client capacity.
    pub max_connections: usize,
    /// Complete incoming or encoded outgoing frame bytes, between 4 and 65535.
    pub max_frame_bytes: usize,
    /// Pending outgoing bytes per socket, including partially written frames
    /// and the encoded size of deferred WATCH frames.
    /// While a GET is active, a deferred WATCH must leave room for its largest
    /// reply frame; that frame reuses the space freed by writing earlier frames.
    /// A streamed GET is not limited by its aggregate encoded listing size;
    /// its frozen metadata is charged to the core's retained-byte quota.
    pub max_pending_bytes: usize,
    /// Maximum interval without successful socket read/write progress.
    /// `Duration::MAX` disables this optional resource policy, as in the
    /// reference service's indefinite monitoring connections.
    pub idle_timeout: Duration,
}

/// Why an individual socket was closed; other clients continue to run.
#[derive(Debug)]
pub enum CloseReason {
    /// Orderly EOF between complete requests.
    Eof,
    /// Rejected by the configured official address policy, before core admission.
    AccessDenied(PeerAddress),
    /// Actual I/O, protocol, frame or queue capacity failure.
    Failure(IpcError),
    /// No successful socket progress before its inactivity deadline.
    IdleTimeout,
    /// The caller's explicit shutdown future completed.
    Shutdown,
}

impl From<FrameReadError> for CloseReason {
    fn from(error: FrameReadError) -> Self {
        Self::Failure(match error {
            FrameReadError::MalformedLength => Error::InvalidInput.into(),
            FrameReadError::FrameLimit | FrameReadError::Allocation => Error::Capacity.into(),
            FrameReadError::Truncated => Error::Truncated.into(),
            FrameReadError::Io(error) => error.into(),
        })
    }
}

/// A synchronous, unqueued closure notification supplied to the application.
#[derive(Debug)]
pub struct SessionClosed {
    /// Core generation, or none when the incoming socket was never admitted.
    pub client: Option<ClientId>,
    /// Actual outcome; a failed peer is never reported as a successful operation.
    pub reason: CloseReason,
}

/// Synchronous physical socket or service-client lifetime observation.
#[derive(Debug)]
pub enum ServiceEvent {
    /// An admitted client or refused admission was physically closed.
    Closed(SessionClosed),
    /// Native acceptance diagnostics, before any core client is allocated.
    Socket(SocketEvent),
    /// Original soft-shutdown grace elapsed; remaining original sockets were
    /// actually closed. No unprocessed request was acknowledged.
    ForcedShutdown,
}

/// Exact checked counters returned after explicit shutdown.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Report {
    /// Accepted OS sockets, including sockets refused admission.
    pub accepted: u64,
    /// Sockets admitted to the core.
    pub admitted: u64,
    /// Sockets refused admission without allocating a core client ID.
    pub rejected: u64,
    /// Previously admitted sockets released, including shutdown.
    pub closed: u64,
    /// Complete requests successfully dispatched to the core.
    pub requests: u64,
    /// WATCH_VALUE effects admitted to bounded host send queues.
    pub notifications: u64,
    /// Accepted relative SETs with the reference C service's overflow diagnostic.
    pub positive_relative_overflows: u64,
}

fn increment(value: &mut u64) -> Result<(), IpcError> {
    *value = value.checked_add(1).ok_or(Error::Overflow)?;
    Ok(())
}
fn idle_deadline(timeout: Duration) -> Result<Option<Instant>, IpcError> {
    if timeout == Duration::MAX {
        Ok(None)
    } else {
        Instant::now()
            .checked_add(timeout)
            .map(Some)
            .ok_or_else(|| Error::Overflow.into())
    }
}

fn replacement_limit<
    const R: usize,
    const N: usize,
    const C: usize,
    const W: usize,
    const E: usize,
>(
    core: &Statistics<R, N, C, W, E>,
    existing: usize,
) -> Result<usize, Error> {
    let others = core
        .retained_bytes()?
        .checked_sub(existing)
        .ok_or(Error::Overflow)?;
    Ok(core.limits().max_retained_bytes.saturating_sub(others))
}

struct Session {
    input: FramedRx<ReceiveAhead<RECEIVE_AHEAD_BYTES>>,
    client: ClientId,
    output: Output,
    deadline: Option<Instant>,
    monitor: bool,
    get: Option<SnapshotId>,
    deferred: VecDeque<Notification>,
}
impl Session {
    fn check_output_budget(
        &self,
        buffered_bytes: usize,
        deferred_count: usize,
        limits: Limits,
    ) -> Result<(), Error> {
        let get_frame = self.get.map_or(0, SnapshotId::max_frame_bytes);
        let non_watch_bytes = buffered_bytes.max(get_frame);
        if deferred_count
            > limits
                .max_pending_bytes
                .checked_sub(non_watch_bytes)
                .ok_or(Error::Capacity)?
                / Notification::ENCODED_LEN
        {
            return Err(Error::Capacity);
        }
        Ok(())
    }

    fn retained_bytes(&self) -> Result<usize, IpcError> {
        self.input
            .reader()
            .retained_bytes()
            .checked_add(self.output.capacity())
            .and_then(|n| {
                self.deferred
                    .capacity()
                    .checked_mul(core::mem::size_of::<Notification>())
                    .and_then(|m| n.checked_add(m))
            })
            .ok_or_else(|| Error::Overflow.into())
    }
    fn progress(&mut self, idle_timeout: Duration) -> Result<(), IpcError> {
        self.deadline = idle_deadline(idle_timeout)?;
        Ok(())
    }

    fn trim_idle_output(&mut self) {
        if !self.output.pending().is_empty() || self.get.is_some() || !self.deferred.is_empty() {
            return;
        }
        self.output.trim_empty(IDLE_SEND_REUSE_BYTES);
        let reuse = IDLE_SEND_REUSE_BYTES - self.output.capacity();
        if self.deferred.capacity() > reuse / size_of::<Notification>() {
            self.deferred = VecDeque::new();
        }
    }

    fn poll(
        &mut self,
        context: &mut Context<'_>,
        idle_timeout: Duration,
        input_storage_limit: impl FnOnce() -> Result<usize, CloseReason>,
    ) -> Poll<Result<bool, CloseReason>> {
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Poll::Ready(Err(CloseReason::IdleTimeout));
        }
        if !self.output.pending().is_empty() {
            match self.input.poll_write(context, self.output.pending()) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(CloseReason::Failure(
                        io::Error::from(io::ErrorKind::WriteZero).into(),
                    )));
                }
                Poll::Ready(Ok(count)) => {
                    self.output.advance(count);
                    return Poll::Ready(
                        self.progress(idle_timeout)
                            .map(|()| false)
                            .map_err(CloseReason::Failure),
                    );
                }
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(CloseReason::Failure(error.into())));
                }
                Poll::Pending => {}
            }
        }
        if self.get.is_some() || !self.deferred.is_empty() {
            return Poll::Pending;
        }
        match std::task::ready!(self.input.poll_read_bounded(context, input_storage_limit))? {
            BufferedReadStep::Progress {
                native_bytes,
                complete,
            } => {
                if native_bytes != 0 {
                    self.progress(idle_timeout).map_err(CloseReason::Failure)?;
                }
                Poll::Ready(Ok(complete))
            }
            BufferedReadStep::Eof => Poll::Ready(Err(CloseReason::Eof)),
        }
    }
}

enum Event {
    Accept(AcceptedConnection),
    AcceptFailure(AcceptError),
    Activity,
    Frame(usize),
    Close(usize, CloseReason),
    Tick,
    Shutdown,
    ForceShutdown,
    SourceFailure(IpcError),
}

struct State<'a, const R: usize, const N: usize, const C: usize, const W: usize, const E: usize> {
    core: &'a mut Statistics<R, N, C, W, E>,
    sessions: Vec<Option<Session>>,
    session_search_start: usize,
    idle: slot_heap::Heap,
    idle_ranks: Vec<slot_heap::Cell>,
    limits: Limits,
    ready: ReadySlots,
    listeners_left: std::ops::Range<usize>,
    report: Report,
    accepting: AcceptState,
    tolerant: bool,
    unix_access: UnixAccess,
    external: usize,
    baseline: usize,
}
impl<const R: usize, const N: usize, const C: usize, const W: usize, const E: usize> Drop
    for State<'_, R, N, C, W, E>
{
    fn drop(&mut self) {
        // The owned state lives inside the serve future. External cancellation
        // therefore retires every socket and generation without detached tasks.
        for session in self.sessions.iter_mut().filter_map(Option::take) {
            match self.core.disconnect(session.client) {
                Ok(()) | Err(_) => {}
            }
        }
        match self.core.set_external_retained_bytes(self.baseline) {
            Ok(()) | Err(_) => {}
        }
    }
}
impl<const R: usize, const N: usize, const C: usize, const W: usize, const E: usize>
    State<'_, R, N, C, W, E>
{
    fn new(
        core: &mut Statistics<R, N, C, W, E>,
        limits: Limits,
        tolerant: bool,
        unix_access: UnixAccess,
    ) -> Result<State<'_, R, N, C, W, E>, IpcError> {
        let baseline = core.external_retained_bytes();
        let external = baseline
            .checked_add(ReadySlots::storage_commitment_bytes(0)?)
            .ok_or(Error::Overflow)?;
        let ready = ReadySlots::new(limits.max_connections)?;
        core.set_external_retained_bytes(external)?;
        Ok(State {
            core,
            sessions: Vec::new(),
            session_search_start: 0,
            idle: slot_heap::Heap::default(),
            idle_ranks: Vec::new(),
            limits,
            ready,
            listeners_left: 0..0,
            report: Report::default(),
            accepting: AcceptState::default(),
            tolerant,
            unix_access,
            external,
            baseline,
        })
    }

    fn unregister(&mut self, index: usize) -> Result<(), IpcError> {
        let old = self.ready.retained_bytes()?;
        self.ready.remove(index);
        self.account(old, self.ready.retained_bytes()?)
    }

    fn connect(&mut self, index: usize) -> Result<ClientId, IpcError> {
        let old = self.ready.retained_bytes()?;
        let limit = replacement_limit(self.core, old)?;
        drop(self.ready.register_bounded(index, limit)?);
        self.account(old, self.ready.retained_bytes()?)?;
        match self.core.connect() {
            Ok(client) => Ok(client),
            Err(error) => {
                self.unregister(index)?;
                Err(error.into())
            }
        }
    }

    fn close(
        &mut self,
        index: usize,
        reason: CloseReason,
        closed: &mut impl FnMut(ServiceEvent),
    ) -> Result<(), IpcError> {
        let session = self.sessions[index].take().ok_or(Error::Stale)?;
        self.update_idle(index);
        let client = session.client;
        self.core.disconnect(client)?;
        let bytes = session.retained_bytes()?;
        drop(session);
        self.unregister(index)?;
        self.account(bytes, 0)?;
        self.release_slot(index)?;
        increment(&mut self.report.closed)?;
        self.accepting.client_closed();
        closed(ServiceEvent::Closed(SessionClosed {
            client: Some(client),
            reason,
        }));
        Ok(())
    }
    fn close_all(&mut self, closed: &mut impl FnMut(ServiceEvent)) -> Result<(), IpcError> {
        for index in 0..self.sessions.len() {
            if self.sessions.get(index).is_some_and(Option::is_some) {
                self.close(index, CloseReason::Shutdown, closed)?;
            }
        }
        Ok(())
    }
    fn release_slot(&mut self, index: usize) -> Result<(), IpcError> {
        self.session_search_start = self.session_search_start.min(index);
        if index + 1 != self.sessions.len() {
            return Ok(());
        }
        let old = self.slot_bytes();
        while self.sessions.last().is_some_and(Option::is_none) {
            self.sessions.pop();
        }
        self.idle_ranks.truncate(self.sessions.len());
        reclaim_sparse(&mut self.sessions);
        reclaim_sparse(&mut self.idle_ranks);
        let new = self.slot_bytes();
        if old != new {
            self.account(old, new)?;
        }
        Ok(())
    }
    fn slot_bytes(&self) -> usize {
        self.sessions.capacity() * size_of::<Option<Session>>()
            + self.idle_ranks.capacity() * size_of::<slot_heap::Cell>()
    }
    fn account(&mut self, old: usize, new: usize) -> Result<(), IpcError> {
        let total = self
            .external
            .checked_sub(old)
            .and_then(|n| n.checked_add(new))
            .ok_or(Error::Overflow)?;
        self.core.set_external_retained_bytes(total)?;
        self.external = total;
        Ok(())
    }
    fn reserve_host<T>(
        &mut self,
        old: usize,
        needed: usize,
        maximum: usize,
        spare: usize,
    ) -> Result<Vec<T>, IpcError> {
        if needed > maximum {
            return Err(Error::Capacity.into());
        }
        let element = core::mem::size_of::<T>();
        let old_bytes = old.checked_mul(element).ok_or(Error::Overflow)?;
        let storage_limit = replacement_limit(self.core, old_bytes)?;
        let geometric = old
            .saturating_mul(2)
            .max(needed.saturating_add(spare))
            .min(maximum);
        for (attempt, target) in [geometric, needed].into_iter().enumerate() {
            if attempt != 0 && geometric == needed {
                break;
            }
            if target.checked_mul(element).ok_or(Error::Overflow)? > storage_limit {
                continue;
            }
            let mut replacement = Vec::new();
            if replacement.try_reserve_exact(target).is_err() {
                continue;
            }
            let new_bytes = replacement
                .capacity()
                .checked_mul(core::mem::size_of::<T>())
                .ok_or(Error::Overflow)?;
            match self.account(old_bytes, new_bytes) {
                Ok(()) => return Ok(replacement),
                Err(IpcError::Protocol(Error::Capacity)) => {}
                Err(error) => return Err(error),
            }
        }
        Err(Error::Capacity.into())
    }
    fn session_slot(&mut self) -> Result<usize, IpcError> {
        let start = self.session_search_start;
        if let Some(offset) = self.sessions[start..].iter().position(Option::is_none) {
            return Ok(start + offset);
        }
        if self.sessions.len() >= self.limits.max_connections {
            return Err(Error::Capacity.into());
        }
        let needed = self.sessions.len().checked_add(1).ok_or(Error::Overflow)?;
        if needed > self.sessions.capacity() {
            let mut replacement = self.reserve_host(
                self.sessions.capacity(),
                needed,
                self.limits.max_connections,
                0,
            )?;
            replacement.append(&mut self.sessions);
            self.sessions = replacement;
        }
        if self.limits.idle_timeout != Duration::MAX {
            if needed > self.idle_ranks.capacity() {
                let mut replacement = self.reserve_host(
                    self.idle_ranks.capacity(),
                    needed,
                    self.limits.max_connections,
                    0,
                )?;
                replacement.append(&mut self.idle_ranks);
                self.idle_ranks = replacement;
            }
            self.idle_ranks.push(slot_heap::Cell::EMPTY);
        }
        self.sessions.push(None);
        Ok(needed - 1)
    }
    fn poll_session(
        &mut self,
        index: usize,
        cx: &mut Context<'_>,
    ) -> Poll<Result<bool, CloseReason>> {
        self.outbound(index).map_err(CloseReason::Failure)?;
        let core = &*self.core;
        let session = self.sessions[index]
            .as_mut()
            .ok_or_else(|| CloseReason::Failure(Error::Stale.into()))?;
        let old = session.retained_bytes().map_err(CloseReason::Failure)?;
        let old_input = session.input.reader().retained_bytes();
        let deadline = session.deadline;
        let result = session.poll(cx, self.limits.idle_timeout, || {
            replacement_limit(core, old_input).map_err(|error| CloseReason::Failure(error.into()))
        });
        if result.is_pending() {
            session.trim_idle_output();
        }
        let new = session.retained_bytes().map_err(CloseReason::Failure)?;
        if session.deadline != deadline {
            self.update_idle(index);
        }
        if old != new {
            self.account(old, new).map_err(CloseReason::Failure)?;
        }
        result
    }
    fn append_output(
        &mut self,
        index: usize,
        size: usize,
        encode: impl FnOnce(&Statistics<R, N, C, W, E>, &mut [u8]) -> Result<usize, Error>,
    ) -> Result<(), IpcError> {
        if size > self.limits.max_frame_bytes {
            return Err(Error::Capacity.into());
        }
        let session = self.sessions[index].as_ref().ok_or(Error::Stale)?;
        let needed = session
            .output
            .required(size, self.limits.max_pending_bytes)?;
        session.check_output_budget(needed, session.deferred.len(), self.limits)?;
        self.encode_output(index, size, needed, encode)
    }

    // Only called after admission, including for a WATCH already counted
    // in the deferred queue. Retained buffer capacity is charged separately.
    fn encode_output(
        &mut self,
        index: usize,
        size: usize,
        needed: usize,
        encode: impl FnOnce(&Statistics<R, N, C, W, E>, &mut [u8]) -> Result<usize, Error>,
    ) -> Result<(), IpcError> {
        let session = self.sessions[index].as_mut().ok_or(Error::Stale)?;
        let old = session.output.capacity();
        if needed <= old {
            session
                .output
                .append(size, |tail| encode(self.core, tail))?;
        } else {
            let end_space = if session.get.is_some() && size > HEADER_LEN {
                HEADER_LEN
            } else {
                0
            };
            let backing =
                self.reserve_host(old, needed, self.limits.max_pending_bytes, end_space)?;
            let session = self.sessions[index].as_mut().ok_or(Error::Stale)?;
            let mut replacement = session.output.replacement(backing);
            if let Err(error) = replacement.append(size, |tail| encode(self.core, tail)) {
                let reserved = replacement.capacity();
                drop(replacement);
                self.account(reserved, old)?;
                return Err(error.into());
            }
            session.output = replacement;
        }
        Ok(())
    }
    fn append_notification(
        &mut self,
        index: usize,
        notification: Notification,
    ) -> Result<(), IpcError> {
        self.append_output(index, Notification::ENCODED_LEN, |_, tail| {
            notification.encode(tail)
        })
    }
    fn defer(&mut self, index: usize, notification: Notification) -> Result<(), IpcError> {
        if Notification::ENCODED_LEN > self.limits.max_frame_bytes {
            return Err(Error::Capacity.into());
        }
        let session = self.sessions[index].as_ref().ok_or(Error::Stale)?;
        let needed = session
            .deferred
            .len()
            .checked_add(1)
            .ok_or(Error::Overflow)?;
        session.check_output_budget(session.output.pending().len(), needed, self.limits)?;
        if needed > session.deferred.capacity() {
            let old = session.deferred.capacity();
            let mut replacement = self.reserve_host(
                old,
                needed,
                self.limits.max_pending_bytes / Notification::ENCODED_LEN,
                0,
            )?;
            let session = self.sessions[index].as_mut().ok_or(Error::Stale)?;
            replacement.extend(session.deferred.iter().copied());
            replacement.push(notification);
            session.deferred = VecDeque::from(replacement);
        } else {
            self.sessions[index]
                .as_mut()
                .ok_or(Error::Stale)?
                .deferred
                .push_back(notification);
        }
        Ok(())
    }
    fn outbound(&mut self, index: usize) -> Result<(), IpcError> {
        let session = self.sessions[index].as_ref().ok_or(Error::Stale)?;
        if !session.output.pending().is_empty() {
            return Ok(());
        }
        if let Some(get) = session.get {
            let size = self.core.next_snapshot_reply(get)?.encoded_len()?;
            self.append_output(index, size, |core, tail| core.snapshot_reply(get, tail))?;
            if self.core.consume_snapshot_reply(get)? || self.append_end(index, get)? {
                self.sessions[index].as_mut().ok_or(Error::Stale)?.get = None;
            }
        } else if let Some(notification) = session.deferred.front().copied() {
            self.encode_output(
                index,
                Notification::ENCODED_LEN,
                Notification::ENCODED_LEN,
                |_, tail| notification.encode(tail),
            )?;
            let session = self.sessions[index].as_mut().ok_or(Error::Stale)?;
            if session.deferred.pop_front() != Some(notification) {
                return Err(Error::Stale.into());
            }
        }
        Ok(())
    }
    fn append_end(&mut self, index: usize, get: SnapshotId) -> Result<bool, IpcError> {
        let session = self.sessions[index].as_ref().ok_or(Error::Stale)?;
        if session.output.capacity() - session.output.pending().len() < HEADER_LEN
            || !matches!(self.core.next_snapshot_reply(get)?, Reply::End)
        {
            return Ok(false);
        }
        match self.append_output(index, HEADER_LEN, |core, tail| {
            core.snapshot_reply(get, tail)
        }) {
            Ok(()) => Ok(self.core.consume_snapshot_reply(get)?),
            Err(IpcError::Protocol(Error::Capacity)) => Ok(false),
            Err(error) => Err(error),
        }
    }
    fn accept(
        &mut self,
        stream: Connection,
        peer: PeerAddress,
        access: &AccessPolicy,
        closed: &mut impl FnMut(ServiceEvent),
    ) -> Result<(), IpcError> {
        increment(&mut self.report.accepted)?;
        let allowed = match peer {
            PeerAddress::Unix => self.unix_access.allows(&stream),
            PeerAddress::Tcp(address) => Ok(access.allows(address.ip())),
        };
        let allowed = match allowed {
            Ok(allowed) => allowed,
            Err(error) => {
                increment(&mut self.report.rejected)?;
                drop(stream);
                closed(ServiceEvent::Closed(SessionClosed {
                    client: None,
                    reason: CloseReason::Failure(error.into()),
                }));
                return Ok(());
            }
        };
        if !allowed {
            increment(&mut self.report.rejected)?;
            drop(stream);
            closed(ServiceEvent::Closed(SessionClosed {
                client: None,
                reason: CloseReason::AccessDenied(peer),
            }));
            return Ok(());
        }
        let index = match self.session_slot() {
            Ok(value) => value,
            Err(error) => {
                increment(&mut self.report.rejected)?;
                drop(stream);
                closed(ServiceEvent::Closed(SessionClosed {
                    client: None,
                    reason: CloseReason::Failure(error),
                }));
                return Ok(());
            }
        };
        let deadline = idle_deadline(self.limits.idle_timeout)?;
        let input = FramedRx::with_read_ahead(
            stream,
            ReadBounds::new(
                HEADER_LEN..=self.limits.max_frame_bytes,
                self.limits.max_frame_bytes,
            )?,
        )?;
        let client = match self.connect(index) {
            Ok(client) => client,
            Err(error) => {
                increment(&mut self.report.rejected)?;
                drop(input);
                self.release_slot(index)?;
                closed(ServiceEvent::Closed(SessionClosed {
                    client: None,
                    reason: CloseReason::Failure(error),
                }));
                return Ok(());
            }
        };
        self.sessions[index] = Some(Session {
            input,
            client,
            output: Output::default(),
            deadline,
            monitor: false,
            get: None,
            deferred: VecDeque::new(),
        });
        self.session_search_start = index + 1;
        self.update_idle(index);
        increment(&mut self.report.admitted)
    }
    fn dispatch(&mut self, index: usize) -> Result<(), IpcError> {
        let session = self.sessions[index].as_mut().ok_or(Error::Stale)?;
        let request = match Request::decode(session.input.reader().frame().ok_or(Error::Stale)?) {
            Ok(request) => request,
            Err(Error::Unsupported) if self.tolerant => {
                session.input.release();
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        match request {
            Request::Set(update) => {
                let outcome = self.core.set(session.client, update)?;
                if outcome.positive_overflow {
                    increment(&mut self.report.positive_relative_overflows)?;
                }
            }
            Request::Watch(selector) => {
                self.core.watch(session.client, selector)?;
                session.monitor = true;
            }
            Request::Get(selector) => {
                let frame_limit = self
                    .limits
                    .max_frame_bytes
                    .min(self.limits.max_pending_bytes);
                session.get = Some(self.core.snapshot_with_frame_limit(
                    session.client,
                    selector,
                    frame_limit,
                )?);
            }
            Request::Disconnect => {
                self.append_output(index, HEADER_LEN, |_, tail| {
                    encode_disconnect_confirmation(tail)
                })?;
            }
        }
        let session = self.sessions[index].as_mut().ok_or(Error::Stale)?;
        session.input.release();
        increment(&mut self.report.requests)
    }
    fn session_for(&self, client: ClientId) -> Result<usize, Error> {
        let matches = |slot: &Option<Session>| {
            slot.as_ref()
                .is_some_and(|session| session.client == client)
        };
        let index = client.resource_id().index as usize;
        if self.sessions.get(index).is_some_and(matches) {
            return Ok(index);
        }
        self.sessions
            .iter()
            .position(matches)
            .ok_or(Error::StaleGeneration)
    }

    fn notifications(&mut self, closed: &mut impl FnMut(ServiceEvent)) -> Result<(), IpcError> {
        while let Some(notification) = self.core.notification() {
            let index = self.session_for(notification.client)?;
            let pending = self.sessions[index].as_ref().ok_or(Error::Stale)?;
            let result = if pending.get.is_some() || !pending.deferred.is_empty() {
                self.defer(index, notification)
            } else {
                self.append_notification(index, notification)
            };
            if let Err(error) = result {
                self.close(index, CloseReason::Failure(error), closed)?;
                continue;
            }
            if self.core.consume_notification() != Some(notification) {
                return Err(Error::Stale.into());
            }
            self.ready.schedule(index);
            increment(&mut self.report.notifications)?;
        }
        Ok(())
    }
    fn update_idle(&mut self, index: usize) {
        if !self.idle_ranks.is_empty() {
            self.idle.update(
                &mut self.idle_ranks,
                index,
                |cell| cell,
                |_, slot| self.sessions[slot].as_ref()?.deadline,
            );
        }
    }
    fn next_idle(&self) -> Option<(Instant, usize)> {
        let index = self.idle.first(&self.idle_ranks, |cell| cell)?;
        Some((self.sessions[index].as_ref()?.deadline?, index))
    }
    fn poll(
        &mut self,
        listeners: &[Listener<'_>],
        context: &mut Context<'_>,
        accepting: bool,
    ) -> Poll<Event> {
        if let Poll::Ready(event) = self.poll_turn(listeners, context, accepting) {
            return Poll::Ready(event);
        }
        self.ready.begin(context.waker());
        self.listeners_left = 0..listeners.len();
        self.poll_turn(listeners, context, accepting)
    }

    fn poll_turn(
        &mut self,
        listeners: &[Listener<'_>],
        context: &mut Context<'_>,
        accepting: bool,
    ) -> Poll<Event> {
        while let Some((slot, waker)) = self.ready.pop_with_waker() {
            match self.poll_session(slot, &mut Context::from_waker(&waker)) {
                Poll::Ready(Ok(complete)) => {
                    self.ready.schedule(slot);
                    return Poll::Ready(if complete {
                        Event::Frame(slot)
                    } else {
                        Event::Activity
                    });
                }
                Poll::Ready(Err(reason)) => return Poll::Ready(Event::Close(slot, reason)),
                Poll::Pending => {}
            }
        }
        if accepting && self.accepting.ready() {
            for index in self.listeners_left.by_ref() {
                match listeners[index].poll_canonical_connection(context) {
                    Poll::Ready(Ok(connection)) => return Poll::Ready(Event::Accept(connection)),
                    Poll::Ready(Err(error)) => return Poll::Ready(Event::AcceptFailure(error)),
                    Poll::Pending => {}
                }
            }
        }
        Poll::Pending
    }
}

/// Serve official STATISTICS requests using one task and bounded host buffers.
///
/// The core must initially have no connected clients or queued effects; stored
/// rows may already have been restored. The core is exclusively borrowed until
/// shutdown/cancellation. No tasks or channels are created. The host yields
/// after a bounded batch of events and sleeps on readiness
/// or the next idle deadline when no connection can progress.
/// A failed/capacity-limited peer is closed and synchronously reported through
/// `closed`. Native acceptance diagnostics are reported synchronously too;
/// EMFILE pauses all listeners until a live client physically closes. Other
/// accept errors retain the listeners. Internal state failures are returned.
///
/// Completing `shutdown`, or dropping this future after it was polled, closes
/// all clients and releases their watches. Values remain in the caller's core.
/// DISCONNECT_CONFIRM acknowledges processing only; no persistence is performed.
pub async fn serve_statistics<
    const R: usize,
    const N: usize,
    const C: usize,
    const W: usize,
    const E: usize,
>(
    listener: &LocalListener,
    core: &mut Statistics<R, N, C, W, E>,
    limits: Limits,
    shutdown: impl Future<Output = ()>,
    closed: impl FnMut(ServiceEvent),
) -> Result<Report, IpcError> {
    serve_statistics_on(
        &[Listener::Unix(listener)],
        core,
        limits,
        &ServiceOptions::default(),
        shutdown,
        closed,
    )
    .await
}

/// Serve with the reference STATISTICS service's SOFT_SHUTDOWN policy.
///
/// Once shutdown is requested, stop accepting new connections and continue
/// processing existing non-monitor clients until they disconnect (or their
/// configured idle limits expire). A successful WATCH marks its connection as
/// a monitor. When no non-monitor clients remain, close all remaining monitors
/// and return the owned core to the caller for persistence. This follows
/// `service.c:service_shutdown/have_non_monitor_clients/client_mark_monitor`.
/// Dropping this future still cancels immediately and releases every client.
pub async fn serve_statistics_soft<
    const R: usize,
    const N: usize,
    const C: usize,
    const W: usize,
    const E: usize,
>(
    listener: &LocalListener,
    core: &mut Statistics<R, N, C, W, E>,
    limits: Limits,
    shutdown: impl Future<Output = ()>,
    closed: impl FnMut(ServiceEvent),
) -> Result<Report, IpcError> {
    serve_statistics_on(
        &[Listener::Unix(listener)],
        core,
        limits,
        &ServiceOptions {
            shutdown: ShutdownMode::Soft,
            ..ServiceOptions::default()
        },
        shutdown,
        closed,
    )
    .await
}

/// Serve a bounded set of Unix/TCP listeners with the same official request and
/// lifecycle owner. Listener acceptance and every connected session share one
/// fair round robin. Address policies run before allocating core IDs or buffers.
/// Dropping this future retires every admitted connection and WATCH generation.
pub async fn serve_statistics_on<
    const R: usize,
    const N: usize,
    const C: usize,
    const W: usize,
    const E: usize,
>(
    listeners: &[Listener<'_>],
    core: &mut Statistics<R, N, C, W, E>,
    limits: Limits,
    options: &ServiceOptions,
    shutdown: impl Future<Output = ()>,
    closed: impl FnMut(ServiceEvent),
) -> Result<Report, IpcError> {
    serve_statistics_controlled(
        listeners,
        core,
        limits,
        ServeContext {
            options,
            unix_access: UnixAccess::default(),
            clock: None,
            shutdown_grace: None,
        },
        shutdown,
        || Ok(()),
        closed,
    )
    .await
}
/// Concrete per-source policy for the existing STATISTICS loop. No implicit
/// clock, Resolver, task, credential provider or durable store is created.
pub struct ServeContext<'a> {
    /// Original address/tolerance/shutdown policy.
    pub options: &'a ServiceOptions,
    /// Actual kernel Unix admission before any core generation/buffer allocation.
    pub unix_access: UnixAccess,
    /// Original canonical process clock. None preserves legacy embedding APIs;
    /// the production SERVICE always supplies its actual shared clock.
    pub clock: Option<Arc<dyn RuntimeClock>>,
    /// Fixed native grace after the first soft stop. None preserves legacy
    /// indefinite soft-drain behavior; forced close never acknowledges requests.
    pub shutdown_grace: Option<Duration>,
}
/// Same real wire/session owner, with explicit startup callback, canonical clock,
/// Unix credentials and bounded soft-stop. The ready callback runs only after
/// host accounting is initialized and the actual listener owner is polled.
/// Dropping/error retires all original client generations before returning core.
pub fn serve_statistics_controlled<
    const R: usize,
    const N: usize,
    const C: usize,
    const W: usize,
    const E: usize,
>(
    listeners: &[Listener<'_>],
    core: &mut Statistics<R, N, C, W, E>,
    limits: Limits,
    context: ServeContext<'_>,
    shutdown: impl Future<Output = ()>,
    ready: impl FnOnce() -> Result<(), IpcError>,
    closed: impl FnMut(ServiceEvent),
) -> impl Future<Output = Result<Report, IpcError>> {
    serve_statistics_controlled_with_async_ready(
        listeners,
        core,
        limits,
        context,
        shutdown,
        move || std::future::ready(ready()),
        closed,
    )
}
/// Serve the same original sources while awaiting native asynchronous startup.
/// Ready errors and cancellation retire admitted sessions and restore core byte
/// accounting. The callback is invoked only after actual listener polling;
/// borrowed listening sockets remain owned by the caller.
pub async fn serve_statistics_controlled_with_async_ready<
    const R: usize,
    const N: usize,
    const C: usize,
    const W: usize,
    const E: usize,
    Ready: Future<Output = Result<(), IpcError>>,
>(
    listeners: &[Listener<'_>],
    core: &mut Statistics<R, N, C, W, E>,
    limits: Limits,
    context: ServeContext<'_>,
    shutdown: impl Future<Output = ()>,
    ready: impl FnOnce() -> Ready,
    mut closed: impl FnMut(ServiceEvent),
) -> Result<Report, IpcError> {
    let ServeContext {
        options,
        unix_access,
        clock,
        shutdown_grace,
    } = context;
    if shutdown_grace.is_some_and(|d| {
        d.is_zero() || d == Duration::MAX || Instant::now().checked_add(d).is_none()
    }) {
        return Err(Error::InvalidInput.into());
    }
    let mut clock_state = match &clock {
        Some(clock) => {
            let sub = clock.subscribe()?;
            let sample = clock.sample()?;
            Some((sub, sample.revision))
        }
        None => None,
    };
    if listeners.is_empty()
        || limits.max_connections == 0
        || limits.max_connections > core.limits().max_clients
        || !(HEADER_LEN..=MAX_MESSAGE_SIZE).contains(&limits.max_frame_bytes)
        || limits.max_pending_bytes < HEADER_LEN
        || limits.idle_timeout.is_zero()
        || core.client_count() != 0
        || core.notification_count_queued() != 0
        || idle_deadline(limits.idle_timeout).is_err()
    {
        return Err(Error::InvalidInput.into());
    }
    limits
        .max_connections
        .checked_mul(
            limits
                .max_frame_bytes
                .checked_add(limits.max_pending_bytes)
                .ok_or(Error::Overflow)?,
        )
        .ok_or(Error::Overflow)?;
    let mut state = State::new(core, limits, options.tolerant, unix_access)?;
    tokio::pin!(shutdown);
    let timer = tokio::time::sleep(Duration::from_secs(1));
    tokio::pin!(timer);
    let mut draining = false;
    let mut stop_at = None;
    let mut first_event = poll_fn(|cx| {
        if let Some((subscription, revision)) = &mut clock_state {
            match subscription.poll_changed(cx, *revision) {
                Poll::Ready(Err(e)) => return Poll::Ready(Err(IpcError::from(e))),
                Poll::Ready(Ok(s)) => *revision = s.revision,
                Poll::Pending => {}
            }
            if let Some(clock) = &clock {
                match clock.sample() {
                    Ok(s) => *revision = s.revision,
                    Err(e) => return Poll::Ready(Err(e.into())),
                }
            }
        }
        Poll::Ready(Ok(match state.poll(listeners, cx, true) {
            Poll::Ready(event) => Some(event),
            Poll::Pending => None,
        }))
    })
    .await?;
    ready().await?;
    let mut events = 0;
    loop {
        if draining
            && !state
                .sessions
                .iter()
                .flatten()
                .any(|session| !session.monitor)
        {
            state.close_all(&mut closed)?;
            return Ok(state.report);
        }
        let idle = state.next_idle();
        let next_deadline = idle.map(|(at, _)| at).into_iter().chain(stop_at).min();
        if let Some(deadline) = next_deadline
            && timer.deadline() != deadline
        {
            timer.as_mut().reset(deadline);
        }
        let event = poll_fn(|context| {
            // Native original stop target is checked/armed before clock waits.
            if stop_at.is_some_and(|at| Instant::now() >= at) {
                return Poll::Ready(Event::ForceShutdown);
            }
            let expired = next_deadline.is_some() && timer.as_mut().poll(context).is_ready();
            if let Some((subscription, revision)) = &mut clock_state {
                match subscription.poll_changed(context, *revision) {
                    Poll::Ready(Err(e)) => return Poll::Ready(Event::SourceFailure(e.into())),
                    Poll::Ready(Ok(s)) => *revision = s.revision,
                    Poll::Pending => {}
                }
                if let Some(clock) = &clock {
                    match clock.sample() {
                        Ok(s) => *revision = s.revision,
                        Err(e) => return Poll::Ready(Event::SourceFailure(e.into())),
                    }
                }
            }
            if let Some(event) = first_event.take() {
                return Poll::Ready(event);
            }
            if !draining && shutdown.as_mut().poll(context).is_ready() {
                return Poll::Ready(Event::Shutdown);
            }
            if expired && let Some((_, index)) = idle {
                state.ready.schedule(index);
            }
            if let Poll::Ready(event) = state.poll(listeners, context, !draining) {
                return Poll::Ready(event);
            }
            if expired {
                return Poll::Ready(Event::Tick);
            }
            Poll::Pending
        })
        .await;
        match event {
            Event::Accept(connection) => {
                let (stream, peer, diagnostics) = connection.into_parts();
                for diagnostic in diagnostics {
                    closed(ServiceEvent::Socket(SocketEvent::Diagnostic(diagnostic)));
                }
                state.accept(stream, peer, &options.access, &mut closed)?;
            }
            Event::AcceptFailure(failure) => {
                if matches!(&failure, AcceptError::Initialization(_)) {
                    increment(&mut state.report.accepted)?;
                    increment(&mut state.report.rejected)?;
                }
                closed(ServiceEvent::Socket(state.accepting.failed(failure)));
            }
            Event::Frame(index) => {
                if let Err(error) = state.dispatch(index) {
                    state.close(index, CloseReason::Failure(error), &mut closed)?;
                }
                state.notifications(&mut closed)?;
            }
            Event::Close(index, reason) => state.close(index, reason, &mut closed)?,
            Event::Shutdown => {
                if options.shutdown == ShutdownMode::Soft {
                    draining = true;
                    stop_at = shutdown_grace
                        .map(|d| Instant::now().checked_add(d).ok_or(Error::Overflow))
                        .transpose()?;
                    continue;
                }
                state.close_all(&mut closed)?;
                return Ok(state.report);
            }
            Event::ForceShutdown => {
                state.close_all(&mut closed)?;
                closed(ServiceEvent::ForcedShutdown);
                return Ok(state.report);
            }
            Event::SourceFailure(error) => return Err(error),
            Event::Activity | Event::Tick => {}
        }
        events += 1;
        if events == EVENTS_PER_YIELD {
            events = 0;
            tokio::task::yield_now().await;
        }
    }
}

#[cfg(all(test, unix))]
mod unix_tests;
