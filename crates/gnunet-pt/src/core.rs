//! Bounded original DNS, VPN lease, exit, channel and retry state.
//! Caller ports must bind every completion to the original opaque token. No
//! state transition treats a queued effect, local write or DHT result as a reply.
use crate::{
    Error,
    exit::{self, Advertisement, SignedAdvertisement},
    packet::{Address, Families, Replacement},
};
use alloc::vec::Vec;
use core::{cell::Cell, fmt};
use gnunet_resources::{PackedSlot, try_reserve_bounded, validate_array_capacity};
use gnunet_wire::official::dns::ReplyLimit;

mod payload;
mod requests;

use payload::{Decision, Workspace};
use requests::{Pending, Post, Pre, Requests, Send, State};
/// Caller-owned domain; counters never wrap and no entropy is required for IDs.
#[derive(Default)]
pub struct Instance {
    next: Cell<u64>,
}

impl Instance {
    /// New explicit state domain.
    pub const fn new() -> Self {
        Self { next: Cell::new(0) }
    }
}
#[derive(Clone, Copy)]
struct Brand<'a> {
    owner: &'a Instance,
    allocation: u64,
    serial: u64,
}
impl PartialEq for Brand<'_> {
    fn eq(&self, o: &Self) -> bool {
        core::ptr::eq(self.owner, o.owner)
            && self.allocation == o.allocation
            && self.serial == o.serial
    }
}
impl Eq for Brand<'_> {}
impl fmt::Debug for Brand<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Original")
            .field(&self.allocation)
            .field(&self.serial)
            .finish()
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RequestKey<'a> {
    slot: PackedSlot,
    original: Brand<'a>,
}

macro_rules! token {
    ($n:ident, $key:ident, $d:literal) => {
        #[doc=$d]
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub struct $n<'a>($key<'a>);
    };
}
token!(
    Source,
    Brand,
    "One actually attached original DNS interception MQ and stage."
);
token!(
    Request,
    RequestKey,
    "One original intercepted DNS callback."
);
token!(Job, RequestKey, "One original VPN allocation operation.");
token!(
    Tunnel,
    Brand,
    "One original CADET channel attempt, never a peer-only identity."
);
token!(
    Attempt,
    RequestKey,
    "One original DNS send on one exact channel."
);
/// One DHT GET and the finite deadline at which its authority ends.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Discovery<'a> {
    brand: Brand<'a>,
    expires: u64,
}

/// A DNS block returned for the exact DHT key and type of one exit lookup.
pub struct DiscoveryResult<'a> {
    original: Discovery<'a>,
    block: SignedAdvertisement,
}

impl<'a> Discovery<'a> {
    /// Absolute expiration fixed when the core opened this lookup.
    pub const fn expires(self) -> u64 {
        self.expires
    }

    /// Bind a raw DHT result to this query and check its block layout before retention.
    pub fn result(
        self,
        key: &[u8; 64],
        kind: u32,
        bytes: &[u8],
    ) -> Result<DiscoveryResult<'a>, Error> {
        if kind != exit::BLOCK_TYPE || *key != exit::discovery_key() {
            return Err(Error::Authentication);
        }
        Ok(DiscoveryResult {
            original: self,
            block: SignedAdvertisement::decode(bytes)?,
        })
    }
}

impl<'a> DiscoveryResult<'a> {
    /// Original lookup token, including its instance identity.
    pub const fn original(&self) -> Discovery<'a> {
        self.original
    }
    /// Borrow unverified metadata for time and capacity preflight.
    pub const fn candidate(&self) -> &SignedAdvertisement {
        &self.block
    }
}

/// Official interception stage, each on its own original DNS MQ.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    /// DNS-over-CADET before external resolution.
    Pre,
    /// IP replacement after DNS resolution.
    Post,
}

impl Stage {
    const fn slot(self) -> usize {
        match self {
            Self::Pre => 0,
            Self::Post => 1,
        }
    }
}
/// Explicit finite budgets. Caller owns the independent native deadline too.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Concurrent intercepted requests, across both sources.
    pub requests: usize,
    /// Maximum original DNS payload.
    pub packet_bytes: usize,
    /// Reserved packet capacity across live requests. Capacity stays charged
    /// through original reply write or source loss, even after buffers move on.
    pub payload_bytes: usize,
    /// Maximum records in a packet, also plan slots.
    pub records: usize,
    /// Maximum questions in a packet.
    pub questions: usize,
    /// Bounded advertised candidate peers.
    pub exits: usize,
    /// Concurrent channel attempts, at most four.
    pub tunnels: usize,
    /// Attempts per original DNS request.
    pub attempts: u32,
    /// Per original DNS/VPN operation microseconds.
    pub timeout: u64,
    /// Bounded retry delay after a failed original channel.
    pub retry: u64,
    /// Bounded parser work for one packet.
    pub parse_work: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            requests: 256,
            packet_bytes: 8192,
            payload_bytes: 4 * 1024 * 1024,
            records: 512,
            questions: 16,
            exits: 128,
            tunnels: 4,
            attempts: 4,
            timeout: 60_000_000,
            retry: 1_000_000,
            parse_work: 1024 * 1024,
        }
    }
}
impl Limits {
    fn validate(self) -> Result<(), Error> {
        if self.requests == 0
            || self.requests > 65536
            || !(12..=65519).contains(&self.packet_bytes)
            || self.payload_bytes < self.packet_bytes
            || self.records == 0
            || self.records > 65535
            || self.questions > 65535
            || self.exits == 0
            || self.tunnels == 0
            || self.tunnels > 4
            || self.tunnels > self.exits
            || self.attempts == 0
            || self.timeout == 0
            || self.timeout == u64::MAX
            || self.retry == 0
            || self.parse_work == 0
        {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }
    fn dns(self) -> gnunet_dns::Limits {
        gnunet_dns::Limits {
            maximum_packet_bytes: self.packet_bytes,
            maximum_queries: self.questions,
            maximum_records: self.records,
            maximum_compression_hops: gnunet_dns::MAX_COMPRESSION_HOPS,
            maximum_work: self.parse_work,
            maximum_text_input_bytes: self.packet_bytes,
        }
    }
}
struct SourceRow<'a> {
    source: Source<'a>,
    stage: Stage,
    answer_bytes: usize,
}
struct Exit<'a> {
    ad: Advertisement,
    tunnel: Option<Tunnel<'a>>,
    until: u64,
    credit: u32,
    opening: bool,
    next_id: u32,
    transmitted: u32,
    answered: u32,
    failed: u32,
    retry: u64,
    closing: bool,
}
/// One borrowed original work item; actual states/data are already retained.
/// Completion methods require its unforgeable original token.
pub enum Work<'a, 'b> {
    /// Real VPN allocation needed; original complete request remains owned.
    Allocate {
        /// Exact original job.
        job: Job<'a>,
        /// Original DNS request.
        request: Request<'a>,
        /// Original record destination.
        destination: Address,
        /// Original lease expiry.
        lease_until: u64,
        /// Original finite operation deadline.
        expires: u64,
    },
    /// Real CADET open needed for this authenticated live advertisement.
    Open {
        /// Exact channel attempt.
        tunnel: Tunnel<'a>,
        /// Signed peer identity.
        peer: [u8; 32],
        /// Signed absolute ad expiry.
        expires: u64,
    },
    /// Send exact application-frame bytes on the specified original channel.
    Send {
        /// Original request attempt.
        attempt: Attempt<'a>,
        /// Exact retained original callback, never inferred from equal deadlines.
        request: Request<'a>,
        /// Exact original tunnel.
        tunnel: Tunnel<'a>,
        /// Official complete application message.
        message: &'b [u8],
        /// Original request deadline.
        expires: u64,
    },
    /// Close a failed/expired original channel, never another peer generation.
    Close {
        /// Original tunnel to physically destroy.
        tunnel: Tunnel<'a>,
    },
    /// Resolve original callback; queueing is not completion or remote success.
    Reply {
        /// Original callback.
        request: Request<'a>,
        /// Exact original DNS source.
        source: Source<'a>,
        /// Exact opaque service request identifier.
        id: [u8; 8],
        /// Official DNS decision.
        decision: gnunet_wire::official::dns::Decision<'b>,
        /// Original deadline.
        expires: u64,
    },
}
/// Full bounded pure business owner. External tables may hold original port
/// receipts but cannot manufacture these private tokens or verified adverts.
pub struct Core<'a> {
    owner: &'a Instance,
    allocation: u64,
    next: u64,
    limits: Limits,
    families: Families,
    sources: [Option<SourceRow<'a>>; 2],
    requests: Requests<'a>,
    exits: Vec<Exit<'a>>,
    discovery: Option<Discovery<'a>>,
    workspace: Workspace,
    cursor: usize,
}
impl<'a> Core<'a> {
    /// Set finite bounds. Request rows, payloads and parser workspace grow on use.
    pub fn new(owner: &'a Instance, limits: Limits, families: Families) -> Result<Self, Error> {
        limits.validate()?;
        validate_array_capacity::<Exit<'a>>(limits.exits)?;
        let requests = Requests::new(limits.requests, limits.payload_bytes)?;
        let allocation = owner.next.get().checked_add(1).ok_or(Error::Overflow)?;
        owner.next.set(allocation);
        Ok(Self {
            owner,
            allocation,
            next: 0,
            limits,
            families,
            sources: [None, None],
            requests,
            exits: Vec::new(),
            discovery: None,
            workspace: Workspace::default(),
            cursor: 0,
        })
    }
    fn brand(&mut self) -> Result<Brand<'a>, Error> {
        self.next = self.next.checked_add(1).ok_or(Error::Overflow)?;
        Ok(Brand {
            owner: self.owner,
            allocation: self.allocation,
            serial: self.next,
        })
    }
    fn request_key(&mut self, slot: PackedSlot) -> Result<RequestKey<'a>, Error> {
        Ok(RequestKey {
            slot,
            original: self.brand()?,
        })
    }
    fn tunnel(&self, tunnel: Tunnel<'a>) -> Result<usize, Error> {
        self.exits
            .iter()
            .position(|e| e.tunnel == Some(tunnel))
            .ok_or(Error::Stale)
    }
    /// Bind only after the caller observes a real native DNS attachment. Each
    /// stage has one current source; other sources cannot finish its requests.
    /// The original source's per-reply capacity bounds admitted work.
    pub fn attached(&mut self, stage: Stage, replies: ReplyLimit) -> Result<Source<'a>, Error> {
        if self.sources[stage.slot()].is_some() {
            return Err(Error::Conflict);
        }
        let source = Source(self.brand()?);
        self.sources[stage.slot()] = Some(SourceRow {
            source,
            stage,
            answer_bytes: self.limits.packet_bytes.min(replies.answer_bytes()),
        });
        Ok(source)
    }
    /// Physical source loss retires its requests without reassigning old opaque
    /// callbacks to a later reconnect. VPN cancellation remains caller-owned.
    pub fn source_stopped(&mut self, source: Source<'a>) -> Result<(), Error> {
        let index = self
            .sources
            .iter()
            .position(|s| s.as_ref().is_some_and(|row| row.source == source))
            .ok_or(Error::Stale)?;
        self.requests.retire_source(source)?;
        self.sources[index] = None;
        Ok(())
    }
    /// Admit a validated original DNS packet. `expires` is copied from the
    /// original native callback and may shorten, never extend, its lifetime.
    /// Standalone callers must mint finite targets once and retain an independent
    /// original native hard bound. A later logical rollback never remints them;
    /// `limits.timeout` is admission policy for that caller, not a fresh TTL here.
    /// POST reserves a transformed reply only if needed. PRE reserves one
    /// buffer that fits both the query envelope and the largest permitted reply.
    /// Capacity refusal leaves no admitted request.
    ///
    /// # Errors
    /// Rejects a stale source, repeated original service ID, invalid packet or
    /// deadline, exhausted request/payload budget or failed bounded allocation.
    pub fn admit(
        &mut self,
        source: Source<'a>,
        id: [u8; 8],
        dns: &[u8],
        expires: u64,
        now: u64,
    ) -> Result<Request<'a>, Error> {
        let original = self
            .sources
            .iter()
            .flatten()
            .find(|s| s.source == source)
            .ok_or(Error::Stale)?;
        let answer_bytes = original.answer_bytes;
        let position = self.requests.vacant(source, id)?;
        if expires <= now || expires == u64::MAX {
            return Err(Error::Deadline);
        }
        if dns.len() > self.limits.packet_bytes {
            return Err(Error::Capacity);
        }
        let remaining = self.requests.remaining_bytes();
        let dns_limits = self.limits.dns();
        let state = if original.stage == Stage::Post {
            if let Some(translation) = self.workspace.translation(
                dns,
                self.families,
                answer_bytes,
                remaining,
                dns_limits,
            )? {
                State::Translate(translation, Post::Allocate)
            } else {
                State::Ready(Decision::Forward)
            }
        } else {
            State::Query(
                self.workspace
                    .query(dns, answer_bytes, remaining, dns_limits)?,
                Pre::Ready,
            )
        };
        let original = self.brand()?;
        self.requests
            .insert(position, source, id, expires, state, original)
    }
    /// Begin one real caller-owned DHT GET, tied to its original finite deadline.
    /// Results must match the DNS discovery key and block type.
    pub fn begin_discovery(&mut self, expires: u64, now: u64) -> Result<Discovery<'a>, Error> {
        if self.discovery.is_some() {
            return Err(Error::Conflict);
        }
        if expires <= now || expires == u64::MAX {
            return Err(Error::Deadline);
        }
        let d = Discovery {
            brand: self.brand()?,
            expires,
        };
        self.discovery = Some(d);
        Ok(d)
    }
    /// Retire only the original DHT GET. Already authenticated still-live
    /// advertisements retain their original absolute/native lease ownership.
    pub fn discovery_stopped(&mut self, d: Discovery<'a>) -> Result<(), Error> {
        if self.discovery != Some(d) {
            return Err(Error::Stale);
        }
        self.discovery = None;
        Ok(())
    }
    /// Admit a live, authenticated advertisement from the original DHT lookup.
    pub fn advertisement(&mut self, result: &DiscoveryResult<'a>, now: u64) -> Result<(), Error> {
        let current = self.discovery.ok_or(Error::Stale)?;
        if result.original != current || now >= current.expires() {
            return Err(Error::Stale);
        }
        if result.block.expires() <= now {
            return Err(Error::Deadline);
        }
        let ad = result.block.verify()?;
        if let Some(e) = self.exits.iter_mut().find(|e| e.ad.peer() == ad.peer()) {
            if ad.expires() > e.ad.expires() {
                e.ad = ad;
                e.until = ad.expires();
            }
            return Ok(());
        }
        try_reserve_bounded(&mut self.exits, self.limits.exits, 1)?;
        self.exits.push(Exit {
            ad,
            tunnel: None,
            until: ad.expires(),
            credit: 0,
            opening: false,
            next_id: 0,
            transmitted: 0,
            answered: 0,
            failed: 0,
            retry: now,
            closing: false,
        });
        Ok(())
    }
    /// Withdraw one exact peer's local advertisement capability after an actual
    /// independent native lease expiry or invalid peer response. This does not
    /// forge logical time, a DHT revocation or a remote channel-close receipt.
    /// Already absent candidates are harmless; live channels become close work.
    pub fn withdraw_exit(&mut self, peer: [u8; 32]) -> Result<(), Error> {
        if let Some(exit) = self.exits.iter_mut().find(|e| e.ad.peer() == peer) {
            exit.until = 0;
            exit.credit = 0;
            exit.closing = exit.tunnel.is_some();
        }
        Ok(())
    }
    /// Report real open admission, or a refused/failed original attempt. A local
    /// open/write grants no send credit; channel_credit is a separate event.
    pub fn opened(&mut self, tunnel: Tunnel<'a>) -> Result<(), Error> {
        let i = self.tunnel(tunnel)?;
        if !self.exits[i].opening {
            return Err(Error::Replay);
        }
        self.exits[i].opening = false;
        Ok(())
    }
    /// Update availability only from actual CADET channel credit on this token.
    pub fn channel_credit(
        &mut self,
        tunnel: Tunnel<'a>,
        available: u32,
        now: u64,
    ) -> Result<(), Error> {
        let i = self.tunnel(tunnel)?;
        if self.exits[i].closing || now >= self.exits[i].until {
            return Err(Error::Stale);
        }
        self.exits[i].credit = available;
        Ok(())
    }
    /// Actual channel destruction/loss clears the original channel mapping and
    /// allows bounded explicit retries without resetting any request deadline.
    pub fn tunnel_stopped(&mut self, tunnel: Tunnel<'a>, now: u64) -> Result<(), Error> {
        let i = self.tunnel(tunnel)?;
        let retry = now.checked_add(self.limits.retry).ok_or(Error::Overflow)?;
        self.requests.retry(tunnel, self.limits.attempts)?;
        let exit = &mut self.exits[i];
        exit.tunnel = None;
        // Reset IDs only after the caller has actually retired this exact old
        // channel. A new Tunnel token/native generation may then start at zero.
        exit.next_id = 0;
        exit.transmitted = 0;
        exit.answered = 0;
        exit.failed = 0;
        exit.credit = 0;
        exit.opening = false;
        exit.closing = false;
        exit.retry = retry;
        Ok(())
    }
    /// Retire an original callback locally. The caller still owes physical DNS
    /// drop/write or whole-source closure and original VPN callback cancellation.
    pub fn cancel(&mut self, request: Request<'a>) -> Result<(), Error> {
        let slot = self.requests.slot(request)?;
        self.requests.ready(slot, Decision::Drop)
    }
    /// Actual same-family VPN allocation completes exactly one original job.
    /// None/failed allocation yields a drop, never an invented address result.
    /// Completion fills preallocated slots. Final transformation is deferred to
    /// [`Self::next_work`] and cannot be bypassed by [`Self::reply_queued`].
    ///
    /// # Errors
    /// Rejects stale jobs, elapsed original deadlines, a different address family
    /// or an allocation expiry different from the original requested lease.
    pub fn allocation(
        &mut self,
        job: Job<'a>,
        allocated: Option<Replacement>,
        now: u64,
    ) -> Result<(), Error> {
        let row = self.requests.get_mut(job.0.slot)?;
        let State::Translate(translation, phase) = &mut row.state else {
            return Err(Error::Stale);
        };
        if !matches!(*phase, Post::Pending(original) if original == job) {
            return Err(Error::Stale);
        }
        if now >= row.until {
            return Err(Error::Deadline);
        }
        let Some(value) = allocated else {
            row.state = State::Ready(Decision::Drop);
            return Ok(());
        };
        if value.address.kind() != translation.destination()?.kind()
            || value.lease_until != row.until
        {
            return Err(Error::Authentication);
        }
        // The plan, replacement slots and reply capacity were reserved before
        // exposing any VPN job. This completion only fills its original slot.
        *phase = if translation.replace(value) {
            Post::Rewrite
        } else {
            Post::Allocate
        };
        Ok(())
    }
    /// Real local send admission consumes one channel credit and one retry
    /// attempt. Preparation only reserves the original channel-local ID.
    /// This is neither Written nor an actual DNS reply.
    pub fn send_queued(&mut self, attempt: Attempt<'a>) -> Result<(), Error> {
        let row = self.requests.get_mut(attempt.0.slot)?;
        let State::Query(query, phase) = &mut row.state else {
            return Err(Error::Stale);
        };
        let Pre::Prepared(send) = *phase else {
            return Err(Error::Stale);
        };
        if send.attempt != attempt {
            return Err(Error::Stale);
        }
        let exit = self
            .exits
            .iter_mut()
            .find(|exit| exit.tunnel == Some(send.tunnel))
            .ok_or(Error::Stale)?;
        exit.credit = exit.credit.checked_sub(1).ok_or(Error::NotReady)?;
        query.attempts += 1;
        *phase = Pre::Queued(send);
        Ok(())
    }
    /// Whole local write of this exact application transmit. Remote response is
    /// still required; the original channel and request lifetime remain fixed.
    pub fn send_written(&mut self, attempt: Attempt<'a>) -> Result<(), Error> {
        let row = self.requests.get_mut(attempt.0.slot)?;
        let State::Query(_, phase) = &mut row.state else {
            return Err(Error::Stale);
        };
        let Pre::Queued(send) = *phase else {
            return Err(Error::Stale);
        };
        if send.attempt != attempt {
            return Err(Error::Stale);
        }
        let exit = self
            .exits
            .iter_mut()
            .find(|e| e.tunnel == Some(send.tunnel))
            .ok_or(Error::Stale)?;
        *phase = Pre::Waiting(send);
        exit.transmitted = exit.transmitted.saturating_add(1);
        Ok(())
    }
    /// Consume one actual reply only from its exact channel and DNS ID, with
    /// the original question and opcode bound. Drop an authenticated response
    /// that exceeds the original local source's per-reply capacity.
    pub fn response(
        &mut self,
        tunnel: Tunnel<'a>,
        application: &[u8],
        now: u64,
    ) -> Result<bool, Error> {
        let dns = crate::exit::decode_response(application)?;
        let h = gnunet_dns::Header::decode(dns)?;
        let wire_id = u16::from_be_bytes(h.id);
        let Some(exit) = self
            .exits
            .iter_mut()
            .find(|exit| exit.tunnel == Some(tunnel))
        else {
            return Ok(false);
        };
        if now >= exit.until || exit.closing {
            return Ok(false);
        }
        let accepted = self.requests.response(tunnel, wire_id, now, |query| {
            query.response(dns, wire_id, &mut self.workspace, self.limits.dns())
        })?;
        if accepted {
            exit.answered = exit.answered.saturating_add(1);
        }
        Ok(accepted)
    }
    /// Mark a real original DNS reply queue admission. It cannot free the
    /// callback or reassign it; only the matching actual whole write can do so.
    /// [`Self::next_work`] must first expose the validated reply decision.
    ///
    /// # Errors
    /// Rejects stale requests and phases without a prepared reply decision,
    /// including a POST response whose final transformation has not run.
    pub fn reply_queued(&mut self, request: Request<'a>) -> Result<(), Error> {
        let row = self.requests.original_mut(request)?;
        if !matches!(row.state, State::Ready(_)) {
            return Err(Error::Replay);
        }
        row.state = State::Queued;
        Ok(())
    }
    /// Matching original DNS response whole-write retires retained payloads.
    pub fn reply_written(&mut self, source: Source<'a>, request: Request<'a>) -> Result<(), Error> {
        self.requests.retire_written(source, request)
    }
    /// Existing original logical targets only. A normal clock rollback does not
    /// extend them or revive any removed state. Native hard bounds are external.
    pub fn expire(&mut self, now: u64) -> Result<(), Error> {
        self.requests.expire(now, |tunnel| {
            if let Some(exit) = self.exits.iter_mut().find(|e| e.tunnel == Some(tunnel)) {
                exit.failed = exit.failed.saturating_add(1);
            }
        })?;
        for e in &mut self.exits {
            let finished =
                (u64::from(e.answered) + u64::from(e.failed)).min(u64::from(e.transmitted));
            let poor = finished > 20 && u64::from(e.failed) * 100 > finished * 25;
            let ids_exhausted = e.next_id > u32::from(u16::MAX);
            let drained = ids_exhausted
                && e.tunnel
                    .is_none_or(|tunnel| !self.requests.has_binding(tunnel));
            if now >= e.until || poor || drained {
                e.credit = 0;
                if e.tunnel.is_some() {
                    e.closing = true;
                }
            }
        }
        self.exits.retain(|e| e.until > now || e.tunnel.is_some());
        Ok(())
    }
    /// Earliest future original deadline or channel retry target. Ready business
    /// work is selected by `next_work`; old targets cannot mask later wakeups.
    pub fn next_wakeup(&self, now: u64) -> Option<u64> {
        self.requests
            .values()
            .map(|r| r.until)
            .chain(self.exits.iter().map(|e| e.until))
            .chain(self.exits.iter().filter_map(|exit| {
                (exit.tunnel.is_none() && exit.until > now).then_some(exit.retry)
            }))
            .chain(self.discovery.map(Discovery::expires))
            .filter(|target| *target > now)
            .min()
    }
    /// Actual bounded live request count.
    pub fn pending(&self) -> usize {
        self.requests.len()
    }
    /// Select and advance real retained work. Send retries retain the complete
    /// original callback lifetime and choose a fresh unique channel-local ID.
    pub fn next_work(&mut self, now: u64) -> Result<Option<Work<'a, '_>>, Error> {
        self.expire(now)?;
        if let Some(e) = self.exits.iter().find(|e| e.closing && e.tunnel.is_some()) {
            return Ok(Some(Work::Close {
                tunnel: e.tunnel.ok_or(Error::Conflict)?,
            }));
        }
        // Finish decisions before starting another allocation, channel or query.
        let pending = self.requests.next();
        if let Some(Pending::Reply(slot)) = pending {
            let row = self.requests.get_mut(slot)?;
            if matches!(row.state, State::Translate(_, Post::Rewrite))
                && let State::Translate(translation, _) =
                    core::mem::replace(&mut row.state, State::Ready(Decision::Drop))
            {
                row.state =
                    State::Ready(translation.rewrite(now, &mut self.workspace, self.limits.dns()));
            }
            return row.reply().map(Some);
        }
        let live = self.exits.iter().filter(|e| e.tunnel.is_some()).count();
        if live < self.limits.tunnels
            && let Some(i) = self
                .exits
                .iter()
                .position(|e| e.tunnel.is_none() && e.until > now && e.retry <= now)
        {
            let tunnel = Tunnel(self.brand()?);
            self.exits[i].tunnel = Some(tunnel);
            self.exits[i].opening = true;
            return Ok(Some(Work::Open {
                tunnel,
                peer: self.exits[i].ad.peer(),
                expires: self.exits[i].until,
            }));
        }
        if let Some(Pending::Allocate(slot)) = pending {
            let job = Job(self.request_key(slot)?);
            let row = self.requests.get_mut(slot)?;
            let State::Translate(translation, phase @ Post::Allocate) = &mut row.state else {
                return Err(Error::Conflict);
            };
            let destination = translation.destination()?;
            *phase = Post::Pending(job);
            return Ok(Some(Work::Allocate {
                job,
                request: row.request,
                destination,
                lease_until: row.until,
                expires: row.until,
            }));
        }
        let query = match pending {
            Some(Pending::Query(slot)) => Some(slot),
            _ => None,
        };
        let Some(slot) = self.prepare_send(query)? else {
            return Ok(None);
        };
        let row = self.requests.get(slot)?;
        let State::Query(query, Pre::Prepared(send)) = &row.state else {
            return Err(Error::Conflict);
        };
        Ok(Some(Work::Send {
            attempt: send.attempt,
            request: row.request,
            tunnel: send.tunnel,
            message: query.frame(),
            expires: row.until,
        }))
    }

    fn prepare_send(&mut self, query: Option<PackedSlot>) -> Result<Option<PackedSlot>, Error> {
        let Some(start) = self.cursor.checked_rem(self.exits.len()) else {
            return Ok(None);
        };
        let mut prepared = None;
        let mut chosen = None;
        let mut best = 0u64;
        let exits = self.exits.iter().enumerate();
        for (position, exit) in exits.clone().skip(start).chain(exits.take(start)) {
            let Some(tunnel) = exit.tunnel else {
                continue;
            };
            if exit.credit == 0 || exit.closing || exit.opening {
                continue;
            }
            // A prepared query reserves its tunnel before consuming credit.
            // A parked query leaves all other tunnels eligible.
            if let Some(row) = self.requests.prepared(tunnel) {
                let key = row.request.0;
                let original = (key.original.serial, key.slot);
                prepared = Some(prepared.map_or(original, |other| original.min(other)));
                continue;
            }
            if query.is_none() {
                continue;
            }
            let Ok(id) = u16::try_from(exit.next_id) else {
                continue;
            };
            let finished = (u64::from(exit.answered) + u64::from(exit.failed))
                .min(u64::from(exit.transmitted));
            let weight = 1
                + (10_000 * u64::from(exit.answered))
                    .checked_div(finished)
                    .unwrap_or(0);
            if weight > best {
                chosen = Some((position, tunnel, id));
                best = weight;
            }
        }
        let Some((slot, (position, tunnel, id))) = query.zip(chosen) else {
            return Ok(prepared.map(|(_, slot)| slot));
        };
        if let Some((serial, prepared_slot)) = prepared
            && serial < self.requests.get(slot)?.request.0.original.serial
        {
            return Ok(Some(prepared_slot));
        }
        let attempt = Attempt(self.request_key(slot)?);
        self.requests.prepare(
            slot,
            Send {
                attempt,
                tunnel,
                id,
            },
        )?;
        self.exits[position].next_id = u32::from(id) + 1;
        let next = position + 1;
        self.cursor = if next == self.exits.len() { 0 } else { next };
        Ok(Some(slot))
    }
}

#[cfg(test)]
mod tests;
