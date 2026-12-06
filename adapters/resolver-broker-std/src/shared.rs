//! Shared core authority, coherent selection and callback return leases.
use crate::{
    BrokerError, ClockSample, Family, FamilyProfile, Limits, LiveConfiguration,
    Reply as PublicReply, RuntimeClock,
    mq::{Admission, Mq},
};
use gnunet_client::{
    resolver::{RESPONSE_LEN, Request},
    resolver_handle::{
        Completion, Event as CoreEvent, HeapResolverHandle as Core, Hostname, RequestId,
    },
};
use gnunet_config::Configuration;
use gnunet_service_runtime::framing::{FrameReader, OwnedFrame};
use gnunet_types::{AbsoluteTime, Duration, Error, GenerationalId};
use std::{
    fmt,
    future::poll_fn,
    marker::PhantomData,
    net::IpAddr,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU8, Ordering},
    },
    task::{Context as TaskContext, Poll, Waker},
};
use tokio::io::AsyncRead;
const ACTIVE: u8 = 0;
const DONE: u8 = 1;
const CANCELLED: u8 = 2;
const LOST: u8 = 3;
struct Identity;
/// An original-owner callback capability; never serialized in a resolver frame.
#[derive(Clone)]
pub struct Token {
    pub(crate) id: RequestId,
    identity: Arc<Identity>,
}
impl Token {
    /// Generation/index in this original broker, useful for local correlation only.
    #[must_use]
    pub fn resource_id(&self) -> GenerationalId {
        self.id.resource_id()
    }
}
impl PartialEq for Token {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id && Arc::ptr_eq(&self.identity, &other.identity)
    }
}
impl Eq for Token {}
impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Token")
            .field("resource", &self.resource_id())
            .finish_non_exhaustive()
    }
}
pub(crate) struct Receipt {
    status: AtomicU8,
    waker: Mutex<Option<Waker>>,
}
impl Receipt {
    fn new() -> Self {
        Self {
            status: AtomicU8::new(ACTIVE),
            waker: Mutex::new(None),
        }
    }
    pub(crate) fn wake(&self) {
        if let Ok(mut slot) = self.waker.lock()
            && let Some(waker) = slot.take()
        {
            drop(slot);
            waker.wake();
        }
    }
}
pub(crate) struct Route {
    pub(crate) id: RequestId,
    pub(crate) receipt: Arc<Receipt>,
    pub(crate) inline: bool,
    pub(crate) auto_drain: bool,
    pub(crate) remote: bool,
}
pub(crate) enum Value {
    Address(IpAddr),
    Name(ReceivedName),
    Numeric(IpAddr),
    Complete(Completion),
}

pub(crate) struct ReceivedName {
    frame: OwnedFrame,
    end: usize,
}

impl ReceivedName {
    pub(crate) fn retain<R: AsyncRead + Unpin>(
        stream: &mut FrameReader<R>,
        length: usize,
    ) -> Result<Self, Error> {
        let end = RESPONSE_LEN.checked_add(length).ok_or(Error::Overflow)?;
        let prefix_len = end.checked_add(1).ok_or(Error::Overflow)?;
        let prefix = stream
            .frame()
            .and_then(|frame| frame.get(..prefix_len))
            .filter(|prefix| prefix.last() == Some(&0))
            .ok_or(Error::Stale)?;
        // The reader rounds cached capacity to a power of two. Keep it when
        // that same size class serves the name, including its header and NUL.
        let limit = prefix_len.next_power_of_two();
        let frame = if stream.retained_bytes() <= limit {
            stream.take_cached_frame(limit).ok_or(Error::Stale)?
        } else {
            let compact = OwnedFrame::copy_from(prefix)?;
            if compact.retained_bytes() > limit {
                return Err(Error::Capacity);
            }
            stream.release();
            stream.trim_idle();
            compact
        };
        Ok(Self { frame, end })
    }

    fn bytes(&self) -> &[u8] {
        &self.frame[RESPONSE_LEN..self.end]
    }
}

#[cfg(test)]
mod name_tests {
    use super::*;
    use gnunet_service_runtime::framing::{ReadBounds, ReadStep};

    #[test]
    fn callback_moves_a_compact_reply_and_copies_only_the_name_prefix_of_a_padded_reply()
    -> Result<(), Error> {
        const NAME: &[u8] = b"fixture.local\0";
        let prefix_len = RESPONSE_LEN + NAME.len();
        for size in [prefix_len, 8192] {
            let mut bytes = vec![b'x'; size];
            bytes[..2].copy_from_slice(&(size as u16).to_be_bytes());
            bytes[RESPONSE_LEN..prefix_len].copy_from_slice(NAME);
            let mut reader = ReadBounds::new(RESPONSE_LEN..=8192, 8192)?.bind(bytes.as_slice());
            let mut cx = TaskContext::from_waker(Waker::noop());
            assert!(matches!(
                reader.poll_read(&mut cx),
                Poll::Ready(Ok(ReadStep::Progress {
                    complete: false,
                    ..
                }))
            ));
            assert!(matches!(
                reader.poll_read(&mut cx),
                Poll::Ready(Ok(ReadStep::Progress { complete: true, .. }))
            ));
            let original = reader.frame().ok_or(Error::Stale)?.as_ptr();
            let name = ReceivedName::retain(&mut reader, NAME.len() - 1)?;
            assert_eq!(name.bytes(), &NAME[..NAME.len() - 1]);
            assert!(name.frame.retained_bytes() <= prefix_len.next_power_of_two());
            assert_eq!(name.frame.as_ptr() == original, size == prefix_len);
            assert_eq!(reader.retained_bytes(), 0);
            assert!(reader.frame().is_none());
        }
        Ok(())
    }
}

enum CallbackKind {
    Value(Value),
    NameLen(usize),
}

pub(crate) struct Callback {
    request: RequestId,
    kind: CallbackKind,
}

impl From<CoreEvent<'_>> for Callback {
    fn from(event: CoreEvent<'_>) -> Self {
        let (request, kind) = match event {
            CoreEvent::Address { request, address } => {
                (request, CallbackKind::Value(Value::Address(address)))
            }
            CoreEvent::Hostname {
                request,
                hostname: Hostname::Numeric(address),
            } => (request, CallbackKind::Value(Value::Numeric(address))),
            CoreEvent::Hostname {
                request,
                hostname: Hostname::Resolved(name),
            } => (request, CallbackKind::NameLen(name.len())),
            CoreEvent::Complete { request, reason } => {
                (request, CallbackKind::Value(Value::Complete(reason)))
            }
        };
        Self { request, kind }
    }
}
pub(crate) struct Pending {
    pub(crate) id: RequestId,
    pub(crate) serial: u64,
    pub(crate) value: Option<Value>,
    pub(crate) block_process: bool,
}
pub(crate) struct State<const R: usize, const N: usize> {
    pub(crate) core: Core<R, N>,
    pub(crate) mq: Mq,
    pub(crate) pending_error: Option<Error>,
    pub(crate) selected: LiveConfiguration,
    pub(crate) routes: Vec<Route>,
    pub(crate) pending: Option<Pending>,
    pub(crate) driver_waker: Option<Waker>,
    pub(crate) alive: bool,
    pub(crate) serial: u64,
    pub(crate) last_now: AbsoluteTime,
}
impl<const R: usize, const N: usize> State<R, N> {
    pub(crate) fn reconcile_credits(&mut self) {
        let core = &self.core;
        self.mq.reconcile(|request| core.owns_request(request));
    }
    pub(crate) fn clear_mq(&mut self) {
        self.mq.clear();
        self.reconcile_credits();
    }
    pub(crate) fn pump(&mut self, now: AbsoluteTime) {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.block_process)
            || self.core.terminal_callbacks_pending()
        {
            return;
        }
        let Some(epoch) = self.core.connection_epoch() else {
            if let Err(error) = self.core.reconnect_inline(now) {
                self.pending_error = Some(error);
            }
            return;
        };
        if let Err(error) = self
            .core
            .next_request_inline(epoch, |request| self.mq.output(request))
            .and_then(|frame| self.mq.submit(frame))
            && error != Error::WouldBlock
        {
            self.pending_error = Some(error);
        }
    }
}

pub(crate) struct Shared<const R: usize, const N: usize> {
    pub(crate) state: Mutex<State<R, N>>,
    pub(crate) clock: Arc<dyn RuntimeClock>,
    identity: Arc<Identity>,
    pub(crate) limits: Limits,
}
/// Cloning shares the actual process FIFO and MQ; connect never opens a socket.
pub struct Context<const R: usize, const N: usize> {
    pub(crate) shared: Arc<Shared<R, N>>,
}
impl<const R: usize, const N: usize> Clone for Context<R, N> {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
        }
    }
}
pub(crate) fn check_config(config: &Configuration) -> bool {
    crate::profile::check_config(config)
}
fn local(name: &[u8], family: Family) -> bool {
    name.eq_ignore_ascii_case(b"localhost")
        || name.eq_ignore_ascii_case(b"ip6-localnet")
        || std::str::from_utf8(name)
            .ok()
            .and_then(|s| s.parse::<IpAddr>().ok())
            .is_some_and(|a| family.accepts(a))
}
impl<const R: usize, const N: usize> Context<R, N> {
    pub(crate) fn build(
        selected: LiveConfiguration,
        limits: Limits,
        profile: FamilyProfile,
        clock: Arc<dyn RuntimeClock>,
    ) -> Result<Self, BrokerError> {
        let configured = check_config(&selected.snapshot()?);
        let last_now = clock.sample()?.now;
        let mut routes = Vec::new();
        routes.try_reserve_exact(R).map_err(|_| Error::Capacity)?;
        Ok(Self {
            shared: Arc::new(Shared {
                state: Mutex::new(State {
                    core: Core::new_heap(profile, configured)?,
                    mq: Mq::new(limits.max_queued_frames)?,
                    pending_error: None,
                    selected,
                    routes,
                    pending: None,
                    driver_waker: None,
                    alive: true,
                    serial: 0,
                    last_now,
                }),
                clock,
                identity: Arc::new(Identity),
                limits,
            }),
        })
    }
    pub(crate) fn lock(&self) -> Result<MutexGuard<'_, State<R, N>>, BrokerError> {
        self.shared.state.lock().map_err(|_| BrokerError::Poisoned)
    }
    pub(crate) fn sample(&self) -> Result<ClockSample, BrokerError> {
        let sample = self.shared.clock.sample()?;
        self.lock()?.last_now = sample.now;
        Ok(sample)
    }
    fn token(&self, id: RequestId) -> Token {
        Token {
            id,
            identity: self.shared.identity.clone(),
        }
    }
    /// Select an owned configuration and reset resolver backoff to1ms. Existing
    /// MQ/attempt/Unix identity, FIFO/IDs and original deadlines remain untouched.
    /// No I/O or driver wake is performed by this PROGRAM read-point operation.
    pub fn connect(&self, configuration: Configuration) -> Result<(), BrokerError> {
        self.connect_live(LiveConfiguration::new(configuration))
    }
    /// Select a mutable caller-owned cfg identity. Existing MQs retain their old
    /// identity; mutations of either store do not implicitly wake or reconnect.
    pub fn connect_live(&self, configuration: LiveConfiguration) -> Result<(), BrokerError> {
        let configured = check_config(&configuration.snapshot()?);
        let mut state = self.lock()?;
        if !state.alive {
            return Err(BrokerError::OwnerLost);
        }
        state.selected = configuration;
        state.core.connect(configured);
        Ok(())
    }
    fn admit(
        &self,
        operation: impl FnOnce(&mut Core<R, N>, AbsoluteTime) -> Result<RequestId, Error>,
        needs_config: bool,
        remote_size: Option<usize>,
        inline: bool,
    ) -> Result<Query<R, N>, BrokerError> {
        let now = self.sample()?.now;
        let receipt = Arc::new(Receipt::new());
        let (id, waker) = {
            let mut state = self.lock()?;
            if !state.alive {
                return Err(BrokerError::OwnerLost);
            }
            state.reconcile_credits();
            let remote = remote_size.is_some();
            let inline_live = state
                .routes
                .iter()
                .any(|route| route.inline && state.core.owns_request(route.id));
            let slot_limit = R - usize::from(!inline && !inline_live);
            if state.routes.len() >= R || state.core.pending_requests() >= slot_limit {
                return Err(Error::Capacity.into());
            }
            if needs_config {
                let configured = check_config(&state.selected.snapshot()?);
                state.core.update_configuration_admissibility(configured);
            }
            let State { core, mq, .. } = &mut *state;
            let id = match remote_size {
                Some(size) => {
                    let class = if inline {
                        Admission::Inline
                    } else {
                        Admission::External
                    };
                    mq.admit(size, class, || operation(core, now))?
                }
                None => operation(core, now)?,
            };
            state.routes.push(Route {
                id,
                receipt: receipt.clone(),
                inline,
                auto_drain: false,
                remote,
            });
            if remote {
                state.pump(now);
            }
            (id, state.driver_waker.take())
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        Ok(Query {
            context: self.clone(),
            token: self.token(id),
            receipt,
            ended: false,
        })
    }
    /// Admit an official forward query synchronously. Timeout includes all queue,
    /// callback-return and reconnect delay. Numeric/loopback tasks bypass cfg check.
    pub fn ip_get(
        &self,
        name: &[u8],
        family: Family,
        timeout: Duration,
    ) -> Result<Query<R, N>, BrokerError> {
        self.client_query_family(name, timeout, false, family)
    }
    pub(crate) fn client_query(
        &self,
        name: &[u8],
        timeout: Duration,
        inline: bool,
    ) -> Result<Query<R, N>, BrokerError> {
        self.client_query_family(name, timeout, inline, Family::Any)
    }
    pub(crate) fn client_query_family(
        &self,
        name: &[u8],
        timeout: Duration,
        inline: bool,
        family: Family,
    ) -> Result<Query<R, N>, BrokerError> {
        let size = if local(name, family) {
            None
        } else {
            let bytes = Request::forward_encoded_len(name.len()).map_err(|_| Error::Capacity)?;
            if name.len() > N || bytes > self.shared.limits.max_frame_bytes {
                return Err(Error::Capacity.into());
            }
            Some(bytes)
        };
        self.admit(
            |core, now| core.ip_get(name, family, timeout, now),
            size.is_some(),
            size,
            inline,
        )
    }
    /// Admit numeric or resolving reverse query. Native check_config applies even
    /// for numeric-only reverse; all names still come from official type5 replies.
    pub fn hostname_get(
        &self,
        address: IpAddr,
        resolve: bool,
        timeout: Duration,
    ) -> Result<Query<R, N>, BrokerError> {
        let size = resolve.then_some(Request::reverse_encoded_len(address));
        if size.is_some_and(|bytes| bytes > self.shared.limits.max_frame_bytes) {
            return Err(Error::Capacity.into());
        }
        self.admit(
            |core, now| core.hostname_get(address, resolve, timeout, now),
            true,
            size,
            false,
        )
    }
    /// Read only the actual native hostname and follow the ordinary shared forward
    /// path. This does not call native DNS, FQDN or change Resolver selection.
    pub fn hostname_resolve(
        &self,
        family: Family,
        timeout: Duration,
    ) -> Result<Query<R, N>, BrokerError> {
        let hostname = gnunet_native::hostname()?;
        #[cfg(unix)]
        let bytes = {
            use std::os::unix::ffi::OsStrExt;
            hostname.as_bytes()
        };
        #[cfg(windows)]
        let bytes = hostname
            .to_str()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "hostname contains invalid Unicode",
                )
            })?
            .as_bytes();
        self.ip_get(bytes, family, timeout)
    }
    /// Cancel before the next callback. Sent requests retain the original drain
    /// tombstone; no cancel wire frame or terminal callback is manufactured.
    pub fn request_cancel(&self, token: &Token) -> Result<(), BrokerError> {
        self.cancel(token, false)
    }
    fn cancel(&self, token: &Token, abandon: bool) -> Result<(), BrokerError> {
        if !Arc::ptr_eq(&token.identity, &self.shared.identity) {
            return Err(Error::StaleGeneration.into());
        }
        // Explicit cleanup and Drop must not acquire a new clock capability.
        // Only ordinary request_cancel samples; cleanup uses this shared core's
        // last successful timestamp under the same lock as its state mutation.
        let ordinary_now = if abandon {
            None
        } else {
            Some(self.sample()?.now)
        };
        let (wake, receipt) = {
            let mut state = self.lock()?;
            let now = ordinary_now.unwrap_or(state.last_now);
            let route = state.routes.iter().position(|route| route.id == token.id);
            if !abandon && !state.core.callbacks_enabled(token.id) {
                return Err(Error::StaleGeneration.into());
            }
            if state.core.callbacks_enabled(token.id) {
                state.core.request_cancel(token.id, now)?;
            }
            let receipt = route.map(|index| state.routes.swap_remove(index).receipt);
            if let Some(receipt) = &receipt {
                receipt.status.store(CANCELLED, Ordering::Release);
            }
            if state
                .pending
                .as_ref()
                .is_some_and(|p| p.id == token.id && p.value.is_some())
            {
                state.pending = None;
            }
            state.reconcile_credits();
            (state.driver_waker.take(), receipt)
        };
        if let Some(receipt) = receipt {
            receipt.wake();
        }
        if let Some(waker) = wake {
            waker.wake();
        }
        Ok(())
    }
    /// Count reserved core slots, including canceled transmitted drains.
    pub fn pending_requests(&self) -> Result<usize, BrokerError> {
        Ok(self.lock()?.core.pending_requests())
    }
    pub(crate) fn publish_local(&self, event: CoreEvent<'static>) -> Result<(), BrokerError> {
        self.publish(event.into(), |_| Err(Error::Stale))
    }

    pub(crate) fn publish(
        &self,
        callback: Callback,
        retain_name: impl FnOnce(usize) -> Result<ReceivedName, Error>,
    ) -> Result<(), BrokerError> {
        let mut state = self.lock()?;
        state.reconcile_credits();
        if state.pending.is_some() {
            return Err(Error::WouldBlock.into());
        }
        let Callback { request: id, kind } = callback;
        let complete = matches!(kind, CallbackKind::Value(Value::Complete(_)));
        let Some(route) = state.routes.iter().find(|route| route.id == id) else {
            return Ok(());
        };
        if route.auto_drain {
            if complete {
                let receipt = route.receipt.clone();
                receipt.status.store(DONE, Ordering::Release);
                let remote = route.remote;
                state.routes.retain(|route| route.id != id);
                if remote {
                    let now = state.last_now;
                    state.pump(now);
                }
                drop(state);
                receipt.wake();
            }
            return Ok(());
        }
        let receipt = route.receipt.clone();
        let remote = route.remote;
        let next_serial = state.serial.wrapping_add(1);
        let value = match kind {
            CallbackKind::Value(value) => value,
            CallbackKind::NameLen(len) => Value::Name(retain_name(len)?),
        };
        state.serial = next_serial;
        state.pending = Some(Pending {
            id,
            serial: state.serial,
            value: Some(value),
            block_process: remote && complete,
        });
        drop(state);
        receipt.wake();
        Ok(())
    }
    pub(crate) fn inline_pending(&self) -> Result<bool, BrokerError> {
        let state = self.lock()?;
        Ok(state.pending.as_ref().is_some_and(|pending| {
            state
                .routes
                .iter()
                .any(|route| route.id == pending.id && route.inline)
        }))
    }
    pub(crate) fn owner_lost(&self) {
        if let Ok(mut state) = self.lock() {
            state.alive = false;
            state.driver_waker = None;
            let routes = std::mem::take(&mut state.routes);
            let cleanup_now = state.last_now;
            for route in &routes {
                if state.core.callbacks_enabled(route.id) {
                    let _result = state.core.request_cancel(route.id, cleanup_now);
                }
                route.receipt.status.store(LOST, Ordering::Release);
            }
            let _result = state.core.disconnect();
            state.clear_mq();
            state.pending = None;
            drop(state);
            for route in routes {
                route.receipt.wake();
            }
        }
    }
}
/// One actual callback value. A complete event is distinct from canceled/closed
/// query iteration; no successful DNS END is inferred from channel closure.
#[derive(Clone, Copy, Debug)]
pub enum Reply<'a> {
    /// One native address value, without requested-family postfiltering.
    Address(IpAddr),
    /// One resolved raw C-string prefix or numeric reverse fallback.
    Hostname(Hostname<'a>),
    /// Actual core terminal callback and its local reason.
    Complete(Completion),
}
/// Unique callback subscription. Drop suppresses future callbacks and cancels
/// its original request; the one shared MQ is not replaced or privately closed.
pub struct Query<const R: usize, const N: usize> {
    context: Context<R, N>,
    token: Token,
    receipt: Arc<Receipt>,
    ended: bool,
}
impl<const R: usize, const N: usize> Query<R, N> {
    /// Clone the original owner capability for explicit callback-time cancellation.
    #[must_use]
    pub fn token(&self) -> Token {
        self.token.clone()
    }
    /// Cancel this subscription before a future callback. Completion tokens are stale.
    pub fn cancel(&mut self) -> Result<(), BrokerError> {
        self.context.request_cancel(&self.token)?;
        self.ended = true;
        Ok(())
    }
    /// Revoke only this original callback subscription without sampling time.
    /// The local receipt is permanently fenced even if shared cleanup fails;
    /// that original error is returned independently. The same foreground's
    /// Driver still owns any old wire/tombstone/partial IO debt, so this is not
    /// a remote cancellation, queue-drain or whole-source retirement receipt.
    /// An outstanding public Delivery borrows this Query and prevents this
    /// method from being called until that original lease is returned.
    pub fn cancel_clock_free(&mut self) -> Result<(), BrokerError> {
        self.receipt.status.store(CANCELLED, Ordering::Release);
        self.receipt.wake();
        self.ended = true;
        self.context.cancel(&self.token, true)
    }
    /// Await one callback return lease. Dropping only this waiting future leaves the
    /// original query and partial MQ I/O intact. Drop the returned lease before
    /// polling another callback; its borrow makes that sequencing compiler-checked.
    pub async fn next(&mut self) -> Result<Option<Delivery<'_, R, N>>, BrokerError> {
        let value = poll_fn(|cx| self.poll_value(cx)).await?;
        Ok(value.map(|(value, serial)| Delivery {
            context: self.context.clone(),
            token: self.token.clone(),
            receipt: self.receipt.clone(),
            value: Some(value),
            serial,
            _borrow: PhantomData,
        }))
    }
    pub(crate) fn poll_client_callback(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<Option<ClientCallback<R, N>>, BrokerError>> {
        // This is only the internal CLIENT upcall. Do not dispatch unrelated
        // scheduler work, another query, or public Query/Delivery effects.
        let continuation = {
            let mut state = self.context.lock()?;
            if state.pending.is_none() && state.core.callback_continuation_is(self.token.id) {
                let now = state.last_now;
                state.core.next_event(now)
            } else {
                None
            }
        };
        if let Some(event) = continuation {
            self.context.publish_local(event)?;
        }
        match self.poll_value(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(None)) => Poll::Ready(Ok(None)),
            Poll::Ready(Ok(Some((value, serial)))) => Poll::Ready(Ok(Some(ClientCallback {
                context: self.context.clone(),
                token: self.token.clone(),
                receipt: self.receipt.clone(),
                serial,
                value: Some(value),
            }))),
        }
    }
    pub(crate) fn into_drain(mut self) -> Result<Drain<R, N>, BrokerError> {
        let mut state = self.context.lock()?;
        if !state.alive {
            return Err(BrokerError::OwnerLost);
        }
        if let Some(route) = state
            .routes
            .iter_mut()
            .find(|route| route.id == self.token.id)
        {
            route.auto_drain = true;
        }
        let mut returned_remote_terminal = false;
        if state
            .pending
            .as_ref()
            .is_some_and(|pending| pending.id == self.token.id)
            && let Some(pending) = state.pending.take()
        {
            returned_remote_terminal = pending.block_process;
            if matches!(pending.value, Some(Value::Complete(_))) {
                state.routes.retain(|route| route.id != self.token.id);
                self.receipt.status.store(DONE, Ordering::Release);
            }
        }
        if returned_remote_terminal {
            let now = state.last_now;
            state.pump(now);
        }
        let wake = state.driver_waker.take();
        drop(state);
        if let Some(waker) = wake {
            waker.wake();
        }
        self.ended = true;
        Ok(Drain {
            context: self.context.clone(),
            token: self.token.clone(),
        })
    }
    pub(crate) fn poll_value(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<Option<(Value, u64)>, BrokerError>> {
        if self.ended {
            return Poll::Ready(Ok(None));
        }
        let mut state = match self.context.lock() {
            Ok(s) => s,
            Err(e) => return Poll::Ready(Err(e)),
        };
        match self.receipt.status.load(Ordering::Acquire) {
            DONE | CANCELLED => {
                self.ended = true;
                return Poll::Ready(Ok(None));
            }
            LOST => {
                self.ended = true;
                return Poll::Ready(Err(BrokerError::OwnerLost));
            }
            _ => {}
        }
        if let Some(pending) = &mut state.pending
            && pending.id == self.token.id
            && let Some(value) = pending.value.take()
        {
            return Poll::Ready(Ok(Some((value, pending.serial))));
        }
        match self.receipt.waker.lock() {
            Ok(mut waker) => {
                *waker = Some(cx.waker().clone());
                Poll::Pending
            }
            Err(_) => Poll::Ready(Err(BrokerError::Poisoned)),
        }
    }
}
impl<const R: usize, const N: usize> Drop for Query<R, N> {
    fn drop(&mut self) {
        if !self.ended {
            let _result = self.context.cancel(&self.token, true);
        }
    }
}
/// Callback-duration return lease. It owns copied name bytes and blocks the
/// broker's next callback effect until Drop, like returning from a C callback.
/// Configuration/cancellation through another Context clone is safe during it.
///
/// The original query cannot be dropped while its callback lease is live:
/// ```compile_fail
/// use gnunet_resolver_broker::{BrokerError, Query};
/// async fn wrong(mut query: Query<2, 64>) -> Result<(), BrokerError> {
///     let lease = query.next().await?;
///     drop(query);
///     if let Some(lease) = lease { let _reply = lease.reply()?; }
///     Ok(())
/// }
/// ```
/// Return the callback lease before releasing its original query instead:
/// ```no_run
/// use gnunet_resolver_broker::{BrokerError, Query};
/// async fn correct(mut query: Query<2, 64>) -> Result<(), BrokerError> {
///     {
///         let lease = query.next().await?;
///         if let Some(lease) = lease { let _reply = lease.reply()?; drop(lease); }
///     }
///     drop(query);
///     Ok(())
/// }
/// ```
pub struct Delivery<'q, const R: usize, const N: usize> {
    context: Context<R, N>,
    token: Token,
    receipt: Arc<Receipt>,
    value: Option<Value>,
    serial: u64,
    _borrow: PhantomData<&'q mut Query<R, N>>,
}
impl<const R: usize, const N: usize> Delivery<'_, R, N> {
    /// Original callback authority; this is not the opaque wire counter.
    #[must_use]
    pub fn token(&self) -> &Token {
        &self.token
    }
    /// Borrow the current callback value until this lease returns.
    pub fn reply(&self) -> Result<PublicReply<'_>, Error> {
        Ok(match self.value.as_ref() {
            Some(Value::Address(a)) => Reply::Address(*a),
            Some(Value::Name(name)) => Reply::Hostname(Hostname::Resolved(name.bytes())),
            Some(Value::Numeric(a)) => Reply::Hostname(Hostname::Numeric(*a)),
            Some(Value::Complete(reason)) => Reply::Complete(*reason),
            None => return Err(Error::NotReady),
        })
    }
}
fn return_callback<const R: usize, const N: usize>(
    context: &Context<R, N>,
    token: &Token,
    receipt: &Arc<Receipt>,
    serial: u64,
    value: &mut Option<Value>,
) {
    let complete = matches!(&*value, Some(Value::Complete(_)));
    *value = None;
    let sample = context.shared.clock.sample().ok();
    if let Ok(mut state) = context.lock() {
        let mut returned_remote_terminal = false;
        if state
            .pending
            .as_ref()
            .is_some_and(|pending| pending.serial == serial && pending.id == token.id)
        {
            returned_remote_terminal = state.pending.as_ref().is_some_and(|p| p.block_process);
            state.pending = None;
            if complete {
                state.routes.retain(|route| route.id != token.id);
                if receipt.status.load(Ordering::Acquire) == ACTIVE {
                    receipt.status.store(DONE, Ordering::Release);
                }
            }
        }
        if let Some(sample) = sample {
            state.last_now = sample.now;
        }
        if returned_remote_terminal {
            let now = state.last_now;
            state.pump(now);
        }
        let wake = state.driver_waker.take();
        drop(state);
        receipt.wake();
        if let Some(waker) = wake {
            waker.wake();
        }
    }
}
impl<const R: usize, const N: usize> Drop for Delivery<'_, R, N> {
    fn drop(&mut self) {
        return_callback(
            &self.context,
            &self.token,
            &self.receipt,
            self.serial,
            &mut self.value,
        );
    }
}
/// Internal CLIENT callback hold. Unlike public Delivery it is owned by the
/// unique lookup, so a native socket effect can occur before callback return.
/// It never escapes the crate or borrows its containing Query/self.
pub(crate) struct ClientCallback<const R: usize, const N: usize> {
    context: Context<R, N>,
    token: Token,
    receipt: Arc<Receipt>,
    serial: u64,
    value: Option<Value>,
}
impl<const R: usize, const N: usize> ClientCallback<R, N> {
    pub(crate) fn address(&self) -> Result<Option<IpAddr>, Error> {
        match &self.value {
            Some(Value::Address(address)) => Ok(Some(*address)),
            Some(Value::Complete(_)) => Ok(None),
            _ => Err(Error::Malformed),
        }
    }
}
impl<const R: usize, const N: usize> Drop for ClientCallback<R, N> {
    fn drop(&mut self) {
        return_callback(
            &self.context,
            &self.token,
            &self.receipt,
            self.serial,
            &mut self.value,
        );
    }
}

/// Original DNS subscription retained after a CLIENT TCP probe succeeds.
/// Drop cancels only this original request; it never closes the service socket.
pub struct Drain<const R: usize, const N: usize> {
    context: Context<R, N>,
    token: Token,
}
impl<const R: usize, const N: usize> Drop for Drain<R, N> {
    fn drop(&mut self) {
        let _result = self.context.cancel(&self.token, true);
    }
}
impl<const R: usize, const N: usize> gnunet_service_runtime::connection::ConnectionLease
    for Drain<R, N>
{
}
