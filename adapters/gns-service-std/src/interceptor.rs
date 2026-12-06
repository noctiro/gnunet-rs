//! DNS PRE_RESOLUTION callbacks resolved by the service's GNS manager.
use crate::{Bounds, Manager, RefreshProvider, manager};
use callbacks::{Callbacks, Delivery, QueryNotice, State};
use gnunet_config::Configuration;
use gnunet_dns::MAX_NATIVE_NAME_BYTES;
use gnunet_dns_client_host as dns;
use gnunet_gns::ZoneKey;
use gnunet_service_runtime::clock::RuntimeClock;
use gnunet_types::{AbsoluteTime, Error as Fault};
use std::{
    error::Error as StdError,
    fmt,
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};
mod callbacks;
mod packet;
#[cfg(test)]
mod tests;
mod work;
pub use dns::{Cause as SourceCause, Progress as SourceProgress};

/// Independent finite callback, packet and actual source queue budgets.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Original callbacks, including queued output and retiring GNS operations.
    pub requests: usize,
    /// Maximum DNS payload before adding the official IPC frame prefix.
    pub packet_bytes: usize,
    /// Maximum parsed/projected records for one packet.
    pub records: usize,
    /// Maximum actual GNS value/header bytes considered for one response.
    pub record_bytes: usize,
    /// Maximum temporary shared DNS parser/name arena.
    pub arena_bytes: usize,
    /// Maximum shared DNS reader work per complete packet.
    pub work: usize,
    /// Aggregate immutable DNS-client output bytes.
    pub source_bytes: usize,
    /// One original callback lifetime, never renewed when GNS gains capacity.
    pub timeout: Duration,
    /// Original INIT and partial-frame lifetime.
    pub input_timeout: Duration,
    /// Existing DNS client's original finite drop drain.
    pub drain_grace: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        let resolver = crate::Limits::default();
        Self {
            requests: 64,
            packet_bytes: 65507,
            records: resolver.records,
            record_bytes: resolver.record_bytes,
            arena_bytes: 2 * 1024 * 1024,
            work: 8 * 1024 * 1024,
            source_bytes: 4 * 1024 * 1024,
            timeout: Duration::from_secs(60),
            input_timeout: Duration::from_secs(10),
            drain_grace: Duration::from_secs(2),
        }
    }
}
impl Limits {
    fn packet(self) -> packet::Limits {
        packet::Limits {
            packet_bytes: self.packet_bytes,
            records: self.records,
            record_bytes: self.record_bytes,
            arena_bytes: self.arena_bytes,
            work: self.work,
        }
    }
    pub(crate) fn validate(self) -> Result<(), Fault> {
        self.packet().validate()?;
        if self.requests == 0
            || self.requests > 4096
            || self.packet_bytes > dns::ipc::ReplyLimit::MAXIMUM.answer_bytes()
            || self.source_bytes < dns::ipc::CLIENT_MESSAGE_PREFIX_BYTES
            || self.source_bytes > 64 * 1024 * 1024
        {
            return Err(Fault::InvalidInput);
        }
        for value in [self.timeout, self.input_timeout, self.drain_grace] {
            if value.is_zero()
                || u64::try_from(value.as_micros()).is_err()
                || Instant::now().checked_add(value).is_none()
            {
                return Err(Fault::InvalidInput);
            }
        }
        Ok(())
    }
}
/// Actual original interceptor errors, without packet/name/payload diagnostics.
#[derive(Debug)]
pub enum Error {
    /// Original native CLIENT configuration/channel failure.
    Source(dns::Error),
    /// Original local capacity/protocol/clock failure.
    Protocol(Fault),
    /// Selected administrator namespace mapping is invalid; never DNS fallback.
    Mapping(Fault),
    /// Original DNS response conversion refusal.
    Response(Fault),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source(e) => e.fmt(f),
            Self::Protocol(e) => write!(f, "GNS interception: {e}"),
            Self::Mapping(e) => write!(f, "GNS interception configured namespace: {e}"),
            Self::Response(e) => write!(f, "GNS interception DNS projection: {e}"),
        }
    }
}
impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(match self {
            Self::Source(e) => e as _,
            Self::Protocol(e) | Self::Mapping(e) | Self::Response(e) => e as _,
        })
    }
}
impl From<Fault> for Error {
    fn from(e: Fault) -> Self {
        Self::Protocol(e)
    }
}
/// Local reply admission facts, independent of whole-write or IP delivery.
#[derive(Clone, Copy, Debug)]
pub enum Action {
    /// Preserve the DNS service's original packet and ordinary resolver path.
    Forward,
    /// Explicit original callback drop.
    Drop,
    /// Actual GNS-result projection, with its real bounded packing observations.
    Answer {
        /// Actual DNS return code.
        rcode: u8,
        /// Original projection did not fit the selected response bound.
        truncated: bool,
        /// GNS values without a DNS representation.
        omitted: usize,
    },
}
/// One original observation. Sources and all owned causes are transferred once.
pub enum Event<'d> {
    /// Actual original DNS CLIENT event, including full-write, loss and retry.
    Source(SourceProgress<'d>),
    /// A real callback was retained within its original finite lifetime.
    Received(dns::Request<'d>),
    /// The same Manager admitted the original explicit-zone lookup.
    Lookup(dns::Request<'d>),
    /// A response was admitted to the actual original DNS callback queue.
    Admitted {
        /// Original physical-source callback.
        request: dns::Request<'d>,
        /// Actual selected decision.
        action: Action,
    },
    /// Original callback and GNS cleanup ownership have both retired.
    Retired(dns::Request<'d>),
    /// Original failure; an intentional forwarding decision may still be made.
    Failed {
        /// Original callback if the error belongs to one.
        request: Option<dns::Request<'d>>,
        /// Actual retained cause.
        error: Error,
    },
    /// Actual DNS source closed and every original Manager query was taken.
    Stopped,
}
struct Route {
    zone: ZoneKey,
    name: String,
}

impl Route {
    fn new(zone: ZoneKey, name: &str) -> Result<Self, Fault> {
        let name = if name.is_empty() { "@" } else { name };
        let mut relative = String::new();
        relative
            .try_reserve_exact(name.len())
            .map_err(|_| Fault::Capacity)?;
        relative.push_str(name);
        Ok(Self {
            zone,
            name: relative,
        })
    }
}

enum Decision {
    Forward,
    Drop,
    Answer(packet::Reply),
}
/// Bounded caller-driven composition; all lookup work belongs to the same Manager.
pub(super) struct Interceptor<'d, 'q> {
    client: dns::Client<'d>,
    configuration: Configuration,
    limits: Limits,
    callbacks: Callbacks<'d, 'q>,
    read_first: bool,
    start_first: bool,
    stopping: bool,
    closed: bool,
    stopped: bool,
    pending: Option<SourceProgress<'d>>,
    reconnect_error: Option<dns::Error>,
    retry: Option<Pin<Box<Sleep>>>,
}
impl<'d, 'q> Interceptor<'d, 'q> {
    /// Configure the actual PRE_RESOLUTION CLIENT; construction performs no IO.
    pub(super) fn new(
        domain: &'d dns::Instance,
        source: dns::EndpointSource,
        clock: &Arc<dyn RuntimeClock>,
        configuration: Configuration,
        limits: Limits,
    ) -> Result<Self, Error> {
        limits.validate()?;
        if !Arc::ptr_eq(clock, &source.clock()) {
            return Err(Fault::Conflict.into());
        }
        let frame_bytes = limits.packet_bytes + dns::ipc::CLIENT_MESSAGE_PREFIX_BYTES;
        let client = dns::Client::new(
            domain,
            source,
            dns::ipc::PRE_RESOLUTION,
            dns::Limits {
                requests: limits.requests,
                frame_bytes,
                source_bytes: limits.source_bytes,
                io_slice_bytes: frame_bytes,
                request_timeout: limits.timeout,
                input_timeout: limits.input_timeout,
                drain_grace: limits.drain_grace,
            },
        )
        .map_err(Error::Source)?;
        Ok(Self {
            client,
            configuration,
            limits,
            callbacks: Callbacks::new(limits.requests)?,
            read_first: false,
            start_first: false,
            stopping: false,
            closed: false,
            stopped: false,
            pending: None,
            reconnect_error: None,
            retry: None,
        })
    }
    /// Actual complete local retirement, not merely a requested stop.
    pub(super) fn is_stopped(&self) -> bool {
        self.closed && self.callbacks.is_empty() && self.pending.is_none()
    }

    pub(super) fn manager_event<E, R>(&mut self, event: &manager::Event<'q, E, R>) {
        match event {
            manager::Event::Ready { query } => {
                self.callbacks.observe_query(*query, QueryNotice::Ready)
            }
            // Cleanup can run without a canonical sample. Retirement may be
            // the final manager event for this query on the clock-free path.
            manager::Event::Retired { query, .. } => {
                self.callbacks.observe_query(*query, QueryNotice::Retired)
            }
            _ => {}
        }
    }

    fn invalidate<P: RefreshProvider>(&mut self, manager: &mut Manager<'q, P>) {
        self.callbacks
            .end_source(Delivery::Gone, |query| manager.cancel(query));
    }
    /// Fence new work and cancel only original lookups. Soft drains admitted
    /// decisions; immediate physically closes this MQ before discarding suffixes.
    pub(super) fn begin_close<P: RefreshProvider>(
        &mut self,
        manager: &mut Manager<'q, P>,
        immediate: bool,
    ) {
        self.stopping = true;
        self.retry = None;
        if immediate && !self.closed {
            let closed = self.client.close();
            // A prior explicit retirement already owns the real old epoch and
            // callback count. Escalation closes IO without overwriting it with
            // a second empty-source close observation.
            if self.pending.is_none() {
                self.pending = Some(closed);
            }
            self.closed = true;
            self.invalidate(manager);
        } else if !self.closed {
            self.callbacks
                .end_source(Delivery::Drop, |query| manager.cancel(query));
        }
    }
    fn source<P: RefreshProvider>(
        &mut self,
        progress: SourceProgress<'d>,
        manager: &mut Manager<'q, P>,
    ) -> Event<'d> {
        match &progress {
            SourceProgress::Written(token) => {
                if let Some(slot) = self.callbacks.request(*token) {
                    self.callbacks
                        .end(slot, Delivery::Gone, |query| manager.cancel(query));
                }
                self.callbacks.release_output();
            }
            SourceProgress::Dropping(token) => {
                if let Some(slot) = self.callbacks.request(*token) {
                    self.callbacks
                        .end(slot, Delivery::Queued, |query| manager.cancel(query));
                }
                // Expiry can replace a larger unwritten answer with a drop.
                self.callbacks.release_output();
            }
            SourceProgress::Lost { .. } => {
                self.invalidate(manager);
                if self.stopping {
                    let _close = self.client.close();
                    self.closed = true;
                } else if let Err(error) = self.client.reconnect() {
                    self.reconnect_error = Some(error);
                }
            }
            SourceProgress::Closed => {
                self.closed = true;
                self.invalidate(manager);
            }
            SourceProgress::Unavailable(_) => {
                self.retry = Some(Box::pin(tokio::time::sleep_until(
                    Instant::now() + Duration::from_secs(1),
                )));
            }
            _ => {}
        }
        Event::Source(progress)
    }
    /// Original DNS native deadlines precede any canonical clock capability use.
    pub(super) fn poll_native_guard<P: RefreshProvider>(
        &mut self,
        cx: &mut Context<'_>,
        manager: &mut Manager<'q, P>,
    ) -> Option<Event<'d>> {
        if let Some(progress) = self.pending.take() {
            return Some(self.source(progress, manager));
        }
        self.client
            .poll_native_guard(cx)
            .map(|p| self.source(p, manager))
    }
    fn receive(&mut self, n: dns::Notification<'d>) -> Result<Event<'d>, Error> {
        let token = n.request();
        let bounds = Bounds::new(AbsoluteTime::from_micros(n.expires()), n.hard())?;
        if self.callbacks.is_full() {
            return Err(Fault::Capacity.into());
        }
        let mut failure = None;
        let state = if self.stopping {
            State::Reply(Decision::Drop)
        } else {
            let mut workspace = gnunet_idna::Workspace::new();
            let idna = gnunet_idna::Backend::new(
                &mut workspace,
                gnunet_idna::Limits::GNUNET,
                gnunet_idna::NativeProfile::Libunistring1_5Unicode18_0,
            );
            let mut name = [0; MAX_NATIVE_NAME_BYTES];
            match packet::Question::parse(n.dns(), self.limits.packet(), &idna, &mut name) {
                Err(_) => State::Reply(Decision::Forward),
                Ok((question, name)) => match route(&self.configuration, name) {
                    Ok(Some(route)) => State::Start { route, question },
                    Ok(None) => State::Reply(Decision::Forward),
                    Err(error) => {
                        failure = Some(Error::Mapping(error));
                        State::Reply(Decision::Drop)
                    }
                },
            }
        };
        self.callbacks.insert(token, bounds, state)?;
        Ok(match failure {
            Some(error) => Event::Failed {
                request: Some(token),
                error,
            },
            None => Event::Received(token),
        })
    }
    /// One fair source or business turn; the server routes manager observations.
    pub(super) fn poll<P: RefreshProvider>(
        &mut self,
        cx: &mut Context<'_>,
        manager: &mut Manager<'q, P>,
        now: Option<AbsoluteTime>,
    ) -> Poll<Event<'d>> {
        if let Some(event) = self.poll_native_guard(cx, manager) {
            return Poll::Ready(event);
        }
        if let Some(error) = self.reconnect_error.take() {
            return Poll::Ready(Event::Failed {
                request: None,
                error: Error::Source(error),
            });
        }
        if self.stopping && !self.closed && self.callbacks.source_is_empty() {
            self.closed = true;
            let progress = self.client.close();
            return Poll::Ready(self.source(progress, manager));
        }
        if self.is_stopped() {
            if !self.stopped {
                self.stopped = true;
                return Poll::Ready(Event::Stopped);
            }
            return Poll::Pending;
        }
        self.read_first = !self.read_first;
        for offset in 0..2 {
            if (usize::from(self.read_first) + offset) % 2 == 0 {
                match self.work(manager, now) {
                    Ok(Some(event)) => return Poll::Ready(event),
                    Ok(None) => {}
                    Err(error) => {
                        let progress = self.client.retire(SourceCause::Cancelled);
                        self.invalidate(manager);
                        self.pending = Some(progress);
                        return Poll::Ready(Event::Failed {
                            request: None,
                            error,
                        });
                    }
                }
            } else if now.is_some() && !self.closed {
                if let Some(retry) = self.retry.as_mut() {
                    if retry.as_mut().poll(cx).is_pending() {
                        continue;
                    }
                    self.retry = None;
                }
                match self.client.poll(cx, None) {
                    Poll::Pending => {}
                    Poll::Ready(Ok(SourceProgress::Request(n))) => match self.receive(n) {
                        Ok(event) => return Poll::Ready(event),
                        Err(error) => {
                            let progress = self.client.retire(SourceCause::Cancelled);
                            self.invalidate(manager);
                            self.pending = Some(progress);
                            return Poll::Ready(Event::Failed {
                                request: None,
                                error,
                            });
                        }
                    },
                    Poll::Ready(Ok(progress)) => {
                        return Poll::Ready(self.source(progress, manager));
                    }
                    Poll::Ready(Err(error)) => {
                        let progress = self.client.retire(SourceCause::Cancelled);
                        self.invalidate(manager);
                        self.pending = Some(progress);
                        return Poll::Ready(Event::Failed {
                            request: None,
                            error: Error::Source(error),
                        });
                    }
                }
            }
        }
        Poll::Pending
    }
}
fn route(configuration: &Configuration, name: &str) -> Result<Option<Route>, Fault> {
    let (relative, last) = name.rsplit_once('.').unwrap_or(("", name));
    if let Ok(zone) = ZoneKey::from_ztld(last) {
        return Route::new(zone, relative).map(Some);
    }
    let mut scratch = [0; MAX_NATIVE_NAME_BYTES + 1];
    let keys = scratch.get_mut(..=name.len()).ok_or(Fault::TooLarge)?;
    keys[0] = b'.';
    keys[1..].copy_from_slice(name.as_bytes());
    let mut offset = 0;
    loop {
        let suffix = &name[offset..];
        // Each suffix starts just after the dot that prefixes its config key.
        if let Some(value) = configuration.get(b"gns", &keys[offset..]) {
            let zone =
                ZoneKey::from_ztld(std::str::from_utf8(value).map_err(|_| Fault::Malformed)?)?;
            let relative = if suffix.len() == name.len() {
                ""
            } else {
                &name[..name.len() - suffix.len() - 1]
            };
            return Route::new(zone, relative).map(Some);
        }
        let Some(dot) = suffix.find('.') else {
            return Ok(None);
        };
        offset += dot + 1;
    }
}
