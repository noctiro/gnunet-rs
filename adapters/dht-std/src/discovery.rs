//! Actual PEERSTORE monitor/STORE sources and bounded public HELLO snapshots.
//! These public addresses are dial candidates, never authenticated peer owners.
use crate::{Error, Limits, budget::Bound};
use gnunet_client_host::EndpointSource;
use gnunet_eddsa::EddsaPublicKey;
use gnunet_hello::{BLOCK_HEADER_LEN, MESSAGE_FIXED_LEN, VerifiedHello, Workspace};
use gnunet_peerstore_client_host as ps;
use gnunet_service_runtime::clock::RuntimeClock;
use gnunet_types::Error as Fault;
use gnunet_wire::official::AbsoluteTime;
use gnunet_wire::official::peerstore::{HELLO_KEY, HELLO_SUBSYSTEM};
use std::{
    collections::VecDeque,
    future::Future,
    sync::Arc,
    task::{Context, Poll},
};
#[cfg(test)]
mod tests;
pub(crate) struct Record {
    pub peer: [u8; 32],
    pub expiration: u64,
    message: Vec<u8>,
    address_cursor: usize,
    pub cache_pending: bool,
    pub store_pending: bool,
}
impl Record {
    fn new(verified: VerifiedHello<'_>, store_pending: bool) -> Result<Self, Error> {
        let hello = verified.hello();
        let mut message = buffer(hello.message_len()?)?;
        hello.encode_message(&mut message)?;
        Ok(Self {
            peer: *hello.peer().as_bytes(),
            expiration: hello.expiration().as_micros(),
            message,
            address_cursor: MESSAGE_FIXED_LEN,
            cache_pending: true,
            store_pending,
        })
    }

    pub(super) fn block(&self) -> &[u8] {
        &self.message[MESSAGE_FIXED_LEN - BLOCK_HEADER_LEN..]
    }

    pub(super) fn try_address(
        &mut self,
        settle: impl FnOnce([u8; 32], &[u8]) -> Result<bool, Error>,
    ) -> Result<bool, Error> {
        let rest = &self.message[self.address_cursor..];
        let Some(end) = rest.iter().position(|byte| *byte == 0) else {
            return Ok(false);
        };
        if !settle(self.peer, &rest[..end])? {
            return Ok(false);
        }
        self.address_cursor += end + 1;
        Ok(true)
    }
}
struct Hint {
    peer: [u8; 32],
    expiration: u64,
    uri: Vec<u8>,
}
pub(crate) enum Step<'id> {
    Monitor(ps::Progress<'id>),
    Store(ps::Progress<'id>),
    Observed,
    Invalid(Error),
}
struct Store<'id> {
    operation: ps::Operation<'id>,
    bound: Bound,
    cancelled: bool,
}
pub(crate) struct Discovery<'id> {
    monitor: Option<ps::Client<'id>>,
    writer: Option<ps::Client<'id>>,
    operation: Option<ps::Operation<'id>>,
    bound: Option<Bound>,
    input: Option<Bound>,
    store: Option<Store<'id>>,
    credit: bool,
    clock: Arc<dyn RuntimeClock>,
    limits: Limits,
    pub records: Vec<Record>,
    hints: VecDeque<Hint>,
    hint_first: bool,
    hello: Workspace,
    closed: bool,
    first: bool,
    deferred: Option<ps::Progress<'id>>,
}
impl<'id> Discovery<'id> {
    pub fn new(
        monitor: &'id mut ps::Instance,
        writer: &'id mut ps::Instance,
        source: Option<EndpointSource>,
        clock: Arc<dyn RuntimeClock>,
        limits: Limits,
    ) -> Result<Self, Error> {
        let (monitor, writer) = if let Some(source) = source {
            let second = source.duplicate()?;
            (
                Some(ps::Client::new_monitor(monitor, source, limits.peerstore)?),
                Some(ps::Client::new(writer, second, limits.peerstore)?),
            )
        } else {
            (None, None)
        };
        Ok(Self {
            monitor,
            writer,
            operation: None,
            bound: None,
            input: None,
            store: None,
            credit: false,
            clock,
            limits,
            records: Vec::new(),
            hints: VecDeque::new(),
            hint_first: true,
            hello: Workspace::default(),
            closed: false,
            first: false,
            deferred: None,
        })
    }
    pub fn observe(
        &mut self,
        bytes: &[u8],
        claimed: Option<[u8; 32]>,
        now: u64,
        offer: bool,
    ) -> Result<bool, Error> {
        let hello = self.hello.parse_message(
            bytes,
            claimed.map(EddsaPublicKey::from_bytes),
            self.limits.hello,
        )?;
        let verified = hello.verify_at(
            self.limits.pils_profile.hello(),
            AbsoluteTime::from_micros(now),
        )?;
        let peer = *hello.peer().as_bytes();
        if claimed.is_some_and(|p| p != peer) {
            return Err(Fault::Authentication.into());
        }
        Self::admit(
            &mut self.records,
            &self.hints,
            &self.limits,
            verified,
            offer && self.writer.is_some(),
        )
    }

    pub(super) fn offer_url(&mut self, url: &[u8], now: u64) -> Result<(), Error> {
        let hello = self.hello.parse_url(url, self.limits.hello)?;
        let verified = hello.verify_at(
            self.limits.pils_profile.hello(),
            AbsoluteTime::from_micros(now),
        )?;
        // The local HELLO offer asks the underlay to try these addresses. It
        // does not publish a HELLO block in the DHT cache or PEERSTORE.
        Self::queue_hints(&mut self.hints, &self.records, &self.limits, verified)
    }

    fn admit(
        records: &mut Vec<Record>,
        hints: &VecDeque<Hint>,
        limits: &Limits,
        verified: VerifiedHello<'_>,
        store_pending: bool,
    ) -> Result<bool, Error> {
        let hello = verified.hello();
        let peer = *hello.peer().as_bytes();
        let expiration = hello.expiration().as_micros();
        let old = records.iter().position(|r| r.peer == peer);
        if old.is_some_and(|i| records[i].expiration >= expiration) {
            return Ok(false);
        }
        if old.is_none()
            && records
                .len()
                .checked_add(hints.len())
                .ok_or(Fault::Overflow)?
                >= limits.addresses
        {
            return Err(Fault::Capacity.into());
        }
        let used = records
            .iter()
            .enumerate()
            .filter(|(i, _)| Some(*i) != old)
            .try_fold(0usize, |n, (_, r)| {
                n.checked_add(r.message.capacity()).ok_or(Fault::Overflow)
            })?;
        let used = hints.iter().try_fold(used, |n, h| {
            n.checked_add(h.uri.capacity()).ok_or(Fault::Overflow)
        })?;
        let remaining = limits
            .address_bytes
            .checked_sub(used)
            .ok_or(Fault::Capacity)?;
        if hello.message_len()? > remaining {
            return Err(Fault::Capacity.into());
        }
        let record = Record::new(verified, store_pending)?;
        if record.message.capacity() > remaining {
            return Err(Fault::Capacity.into());
        }
        if let Some(i) = old {
            records[i] = record;
        } else {
            records.try_reserve(1).map_err(|_| Fault::Capacity)?;
            records.push(record);
        }
        Ok(true)
    }
    /// Called only after this same immutable RESULT passed the original DHT
    /// BLOCK/path/source checks. HELLO's own key may differ from the relay peer.
    /// Each new real observation may request a new candidate validation; no old
    /// exposed APPLICATION frame or processing result is reconstructed.
    pub fn observe_block(&mut self, payload: &[u8], now: u64) -> Result<(), Error> {
        let hello = self.hello.parse_block(payload, self.limits.hello)?;
        let verified = hello.verify_at(
            self.limits.pils_profile.hello(),
            AbsoluteTime::from_micros(now),
        )?;
        Self::queue_hints(&mut self.hints, &self.records, &self.limits, verified)
    }
    fn queue_hints(
        hints: &mut VecDeque<Hint>,
        records: &[Record],
        limits: &Limits,
        verified: VerifiedHello<'_>,
    ) -> Result<(), Error> {
        let hello = verified.hello();
        let peer = *hello.peer().as_bytes();
        let expiration = hello.expiration().as_micros();
        if expiration <= verified.checked_at().as_micros() {
            return Ok(());
        }
        let new = hello
            .addresses()
            .filter(|a| {
                !hints
                    .iter()
                    .any(|h| h.peer == peer && h.uri == a.as_bytes())
            })
            .count();
        let count = records
            .len()
            .checked_add(hints.len())
            .and_then(|n| n.checked_add(new))
            .ok_or(Fault::Overflow)?;
        if count > limits.addresses {
            return Err(Fault::Capacity.into());
        }
        let mut used = records.iter().try_fold(0usize, |n, r| {
            n.checked_add(r.message.capacity()).ok_or(Fault::Overflow)
        })?;
        used = hints.iter().try_fold(used, |n, h| {
            n.checked_add(h.uri.capacity()).ok_or(Fault::Overflow)
        })?;
        let mut staged = Vec::new();
        staged.try_reserve_exact(new).map_err(|_| Fault::Capacity)?;
        hints.try_reserve_exact(new).map_err(|_| Fault::Capacity)?;
        for address in hello.addresses() {
            if hints
                .iter()
                .any(|h| h.peer == peer && h.uri == address.as_bytes())
            {
                continue;
            }
            if used
                .checked_add(address.as_bytes().len())
                .ok_or(Fault::Overflow)?
                > limits.address_bytes
            {
                return Err(Fault::Capacity.into());
            }
            let mut uri = buffer(address.as_bytes().len())?;
            uri.copy_from_slice(address.as_bytes());
            used = used.checked_add(uri.capacity()).ok_or(Fault::Overflow)?;
            if used > limits.address_bytes {
                return Err(Fault::Capacity.into());
            }
            staged.push(Hint {
                peer,
                expiration,
                uri,
            });
        }
        // All fallible preparation completed before changing old candidate state.
        for address in hello.addresses() {
            if let Some(h) = hints
                .iter_mut()
                .find(|h| h.peer == peer && h.uri == address.as_bytes())
            {
                h.expiration = h.expiration.max(expiration);
            }
        }
        hints.extend(staged);
        Ok(())
    }
    /// Alternate admitted hints with automatic record discovery. Consume one
    /// address only after the router settles it or an underlay accepts it.
    pub(super) fn try_dial(
        &mut self,
        now: u64,
        mut settle: impl FnMut([u8; 32], &[u8], u64) -> Result<bool, Error>,
    ) -> Result<bool, Error> {
        for hint in [self.hint_first, !self.hint_first] {
            if hint {
                if let Some(h) = self.hints.front()
                    && (h.expiration <= now || settle(h.peer, &h.uri, h.expiration)?)
                {
                    self.hints.pop_front();
                    self.hint_first = false;
                    return Ok(true);
                }
            } else if self.limits.try_connect {
                for record in &mut self.records {
                    let expires = record.expiration;
                    if expires > now
                        && record.try_address(|peer, uri| settle(peer, uri, expires))?
                    {
                        self.hint_first = true;
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }
    pub fn poll_native_guard(&mut self, cx: &mut Context<'_>) -> Result<bool, Error> {
        if self.closed {
            return Ok(false);
        }
        if self.bound.as_mut().is_some_and(|b| b.poll_native(cx))
            || self.input.as_mut().is_some_and(|b| b.poll_native(cx))
        {
            if let Some(op) = self.operation.take() {
                self.monitor.as_mut().ok_or(Fault::Conflict)?.cancel(op)?;
            }
            self.bound = None;
            self.input = None;
            self.credit = false;
            return Ok(true);
        }
        if self
            .store
            .as_mut()
            .is_some_and(|s| !s.cancelled && s.bound.poll_native(cx))
        {
            // Physical retirement fences an exposed STORE; it is never replayed.
            let event = self.writer.as_mut().ok_or(Fault::Conflict)?.reconnect()?;
            if let Some(store) = self.store.as_mut() {
                store.cancelled = true;
            }
            // Preserve this original source termination before later callbacks.
            self.deferred = Some(event);
            return Ok(true);
        }
        Ok(false)
    }
    pub fn canonical_guard(&mut self, now: u64) -> Result<Option<ps::Progress<'id>>, Error> {
        self.records.retain(|r| r.expiration >= now);
        self.hints.retain(|h| h.expiration > now);
        if self.bound.as_ref().is_some_and(|b| now >= b.until)
            || self.input.as_ref().is_some_and(|b| now >= b.until)
        {
            if let Some(op) = self.operation.take() {
                self.monitor.as_mut().ok_or(Fault::Conflict)?.cancel(op)?;
            }
            self.bound = None;
            self.input = None;
            self.credit = false;
            return Ok(self.monitor.as_mut().and_then(ps::Client::next_event));
        }
        Ok(None)
    }
    fn prepare(&mut self) -> Result<(), Error> {
        if self.closed {
            return Ok(());
        }
        if self.operation.is_none() && self.monitor.as_ref().is_some_and(ps::Client::is_idle) {
            let bound = Bound::new(self.clock.as_ref(), self.limits.discovery_lifetime)?;
            bound.check(self.clock.as_ref())?;
            let op = self.monitor.as_mut().ok_or(Fault::Conflict)?.monitor(
                ps::Filter {
                    peer: None,
                    subsystem: Some(HELLO_SUBSYSTEM),
                    key: Some(HELLO_KEY),
                },
                true,
                bound.until,
            )?;
            self.operation = Some(op);
            self.bound = Some(bound);
        }
        if self.credit
            && let Some(op) = self.operation
        {
            match self.monitor.as_mut().ok_or(Fault::Conflict)?.next(op, 1) {
                Ok(()) => self.credit = false,
                Err(ps::Error::Protocol(Fault::NotReady | Fault::WouldBlock)) => {}
                Err(e) => return Err(e.into()),
            }
        }
        if self.store.is_none()
            && self.writer.as_ref().is_some_and(ps::Client::is_idle)
            && let Some(i) = self.records.iter().position(|r| r.store_pending)
        {
            let bound = Bound::new(self.clock.as_ref(), self.limits.output_lifetime)?;
            let r = &self.records[i];
            let op = self.writer.as_mut().ok_or(Fault::Conflict)?.store(
                ps::Record {
                    peer: r.peer,
                    expiry: r.expiration,
                    subsystem: Some(HELLO_SUBSYSTEM),
                    key: Some(HELLO_KEY),
                    value: &r.message,
                },
                1,
                bound.until,
            )?;
            // A retained original STORE is not retried, including Unknown.
            self.records[i].store_pending = false;
            self.store = Some(Store {
                operation: op,
                bound,
                cancelled: false,
            });
        }
        Ok(())
    }
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<Step<'id>, Error>> {
        if self.closed {
            return match self.take_event() {
                Some(event) => Poll::Ready(Ok(Step::Store(event))),
                None => Poll::Pending,
            };
        }
        if let Some(event) = self.deferred.take() {
            return Poll::Ready(Ok(Step::Store(event)));
        }
        self.prepare()?;
        for n in 0..2 {
            let writer = (n == 0) == self.first;
            let event = {
                let Some(client) = (if writer {
                    self.writer.as_mut()
                } else {
                    self.monitor.as_mut()
                }) else {
                    continue;
                };
                let mut f = std::pin::pin!(client.drive(None));
                match f.as_mut().poll(cx) {
                    Poll::Pending => continue,
                    Poll::Ready(r) => r?,
                }
            };
            let event = match event {
                ps::Progress::Unavailable(e) => return Poll::Ready(Err(e.into())),
                event => event,
            };
            self.first = !writer;
            if writer {
                if let ps::Progress::Completed { operation, .. } = &event
                    && self
                        .store
                        .as_ref()
                        .is_some_and(|s| s.operation == *operation)
                {
                    self.store = None;
                }
                return Poll::Ready(Ok(Step::Store(event)));
            }
            match event {
                ps::Progress::Record(record) => {
                    if Some(record.operation()) != self.operation {
                        return Poll::Ready(Err(Fault::Stale.into()));
                    }
                    self.input = None;
                    let r = record.record()?.record;
                    self.credit = true;
                    if r.subsystem != Some(HELLO_SUBSYSTEM) || r.key != Some(HELLO_KEY) {
                        return Poll::Ready(Err(Fault::Malformed.into()));
                    }
                    let now = self.clock.sample()?.now.as_micros();
                    let result = self.observe(r.value, Some(r.peer), now, false);
                    return Poll::Ready(Ok(match result {
                        Ok(_) => Step::Observed,
                        Err(e) => Step::Invalid(e),
                    }));
                }
                ps::Progress::Activity { read_bytes, .. } if read_bytes > 0 => {
                    if self.input.is_none() {
                        self.input =
                            Some(Bound::new(self.clock.as_ref(), self.limits.input_lifetime)?);
                    }
                    return Poll::Ready(Ok(Step::Monitor(event)));
                }
                ps::Progress::Completed { operation, .. } if Some(operation) == self.operation => {
                    self.operation = None;
                    self.bound = None;
                    self.input = None;
                    return Poll::Ready(Ok(Step::Monitor(event)));
                }
                ps::Progress::Lost { .. } => {
                    self.input = None;
                    return Poll::Ready(Ok(Step::Monitor(event)));
                }
                other => {
                    self.input = None;
                    return Poll::Ready(Ok(Step::Monitor(other)));
                }
            }
        }
        Poll::Pending
    }
    pub fn pending(&self) -> usize {
        self.monitor.as_ref().map_or(0, ps::Client::pending)
            + self.writer.as_ref().map_or(0, ps::Client::pending)
    }
    pub fn close(&mut self) -> [Result<Option<ps::Progress<'id>>, ps::Error>; 2] {
        self.closed = true;
        self.hints.clear();
        let monitor = self.monitor.as_mut().map_or(Ok(None), ps::Client::close);
        let writer = self.writer.as_mut().map_or(Ok(None), ps::Client::close);
        self.operation = None;
        self.bound = None;
        self.input = None;
        self.store = None;
        [monitor, writer]
    }
    pub fn take_event(&mut self) -> Option<ps::Progress<'id>> {
        self.deferred
            .take()
            .or_else(|| self.monitor.as_mut().and_then(ps::Client::next_event))
            .or_else(|| self.writer.as_mut().and_then(ps::Client::next_event))
    }
}
pub(crate) fn buffer(n: usize) -> Result<Vec<u8>, Error> {
    let mut b = Vec::new();
    b.try_reserve_exact(n).map_err(|_| Fault::Capacity)?;
    b.resize(n, 0);
    Ok(b)
}
