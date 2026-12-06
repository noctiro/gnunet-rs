//! Authority traversal and receipt processing for one admitted lookup.

use super::dns::{Bridge, Destination, DnsQuestion};
use super::reply::{PreparedReply, ReplyRecords};
use super::{
    CACHE_REFRESH_THRESHOLD, CacheRefresh, Candidate, Effect, EffectId, EffectKind, Limits,
    QueryId, RefreshCandidate,
};
use crate::expiry::{Dependencies, DependencyTarget, History, HistorySource, Time};
use crate::rdata::cstring;
use crate::records::{bytes, join, rewrite, text};
use crate::{
    BoxSelector, Error, Failure, Lookup, Policy, Record, RecordData, RecordFlags, RecordType,
    ZoneKey, boxed, policy::supported, validate_name,
};
use alloc::{string::String, vec::Vec};
use core::net::IpAddr;
use gnunet_dns::{Idna, Name};
use gnunet_gnscrypto::{
    ApplicableRecords, Authority, Block, LabelBuf, MAX_WIRE_BLOCK_SIZE, SelectionScratch,
    SignedFrame, VerifiedBlock,
};
use gnunet_resources::try_reserve_bounded;
use gnunet_wire::official::OwnedFrame;
mod plaintext;
use plaintext::Plaintext;

struct Frame {
    authority: Authority<LabelBuf>,
    remaining: String,
    desired: RecordType,
    local: bool,
    bridge: Option<Bridge>,
    pending: Vec<Record>,
}
impl Frame {
    fn zone(&self) -> ZoneKey {
        self.authority.zone()
    }
}
enum State<'a> {
    Advancing,
    Waiting(Effect<'a>),
    Finished(Result<Vec<Record>, Failure>),
}

pub(super) struct Entry<'a> {
    pub(super) id: QueryId<'a>,
    pub(super) expiry_dependency: Dependencies,
    policy: Policy,
    remaining: u32,
    authorities: u32,
    frames: Vec<Frame>,
    latest_block_time: u64,
    state: State<'a>,
}
impl<'a> Entry<'a> {
    pub(super) fn effect(&self) -> Option<&Effect<'a>> {
        match &self.state {
            State::Waiting(effect) => Some(effect),
            State::Advancing | State::Finished(_) => None,
        }
    }

    pub(super) fn is_finished(&self) -> bool {
        matches!(self.state, State::Finished(_))
    }

    pub(super) fn into_result(self) -> Option<Result<Vec<Record>, Failure>> {
        match self.state {
            State::Finished(result) => Some(result),
            State::Advancing | State::Waiting(_) => None,
        }
    }

    pub(super) fn finish(&mut self, result: Result<Vec<Record>, Failure>) {
        self.state = State::Finished(result);
        self.frames = Vec::new();
    }

    fn observe_block_time(&mut self, now: u64) -> Time {
        self.latest_block_time = self.latest_block_time.max(now);
        Time::new(now, self.latest_block_time)
    }

    fn advance(&mut self, apply: impl FnOnce(&mut Self) -> Result<(), Error>) -> Result<(), Error> {
        self.advance_with_effect(|entry, kind| {
            drop(kind);
            apply(entry)
        })
    }

    fn advance_with_effect(
        &mut self,
        apply: impl FnOnce(&mut Self, EffectKind) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let effect = match core::mem::replace(&mut self.state, State::Advancing) {
            State::Waiting(effect) => effect,
            state => {
                self.state = state;
                return Err(Error::Stale);
            }
        };
        let result = match apply(self, effect.kind) {
            Ok(()) if matches!(self.state, State::Advancing) => Err(Error::NotReady),
            result => result,
        };
        if let Err(error) = result {
            self.finish(Err(Failure::Fault(error)));
        }
        result
    }
}

pub(super) struct Resolution {
    pub(super) limits: Limits,
    pub(super) expiry: History,
    plaintext: Plaintext,
    selection: SelectionScratch,
    attempt: u64,
}

impl Resolution {
    pub(super) fn new(limits: Limits, source: HistorySource<'_>) -> Result<Self, Error> {
        Ok(Self {
            limits,
            expiry: History::new(limits.expiry_witnesses, source)?,
            plaintext: Plaintext::default(),
            selection: SelectionScratch::default(),
            attempt: 0,
        })
    }

    pub(super) fn refresh_candidate(
        &mut self,
        intent: &mut CacheRefresh,
        input: OwnedFrame,
        now: u64,
    ) -> Result<Option<RefreshCandidate>, Error> {
        intent.remaining = intent.remaining.checked_sub(1).ok_or(Error::Capacity)?;
        if input.len() > MAX_WIRE_BLOCK_SIZE {
            return Err(Error::TooLarge);
        }
        if intent.authority.label()?.as_str().len() > self.limits.name_bytes {
            return Err(Error::InvalidInput);
        }
        let expiration = Block::decode(input.bytes())?.expiration()?;
        if expiration <= intent.expiration || expiration == now {
            return Ok(None);
        }
        let block = intent.authority.prepared()?.verify_owned(input)?;
        let time = Time::new(now, now);
        let mut proof = None;
        match self.read_records(
            &block,
            time,
            DependencyTarget::Refresh(&mut proof),
            |limits, records| Self::visit_applicable(limits, records, |_| Ok(())),
        ) {
            Ok(()) => {
                let frame = block.into_signed_frame(MAX_WIRE_BLOCK_SIZE)?;
                Ok(Some(RefreshCandidate { frame, proof }))
            }
            Err(Error::Timeout) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(super) fn admit<'a>(
        &mut self,
        id: QueryId<'a>,
        request: Lookup<'_>,
    ) -> Result<Entry<'a>, Error> {
        let mut frames = Vec::new();
        frames.try_reserve_exact(1).map_err(|_| Error::Capacity)?;
        frames.push(self.frame(request.zone, request.name, request.record_type, true)?);
        let mut entry = Entry {
            id,
            expiry_dependency: Dependencies::default(),
            policy: request.policy,
            remaining: self.limits.steps,
            authorities: u32::from(request.recursion_limit) + 1,
            frames,
            latest_block_time: 0,
            state: State::Advancing,
        };
        self.start(&mut entry)?;
        Ok(entry)
    }

    pub(super) fn revoked(&mut self, entry: &mut Entry<'_>, revoked: bool) -> Result<(), Error> {
        entry.advance(|e| {
            if revoked {
                self.complete(e, Err(Failure::Revoked))
            } else {
                self.storage(e, self.limits.cache)
            }
        })
    }

    pub(super) fn cached(
        &mut self,
        entry: &mut Entry<'_>,
        block: Option<Candidate<'_>>,
        now: u64,
        refresh_available: bool,
    ) -> Result<Option<CacheRefresh>, Error> {
        let time = entry.observe_block_time(now);
        let records = match block.map(|b| self.open_with_expiration(entry, b, time)) {
            Some(Ok(records)) => Some(records),
            Some(Err(Error::Storage)) => {
                entry.finish(Err(Failure::Fault(Error::Storage)));
                return Err(Error::Storage);
            }
            Some(Err(Error::Capacity | Error::TooLarge | Error::Overflow)) => {
                return Err(Error::Capacity);
            }
            _ => None,
        };
        let refresh = if refresh_available {
            records
                .as_ref()
                .and_then(|(_, expiration)| self.refresh_hint(entry, *expiration, now))
        } else {
            None
        };
        entry.advance_with_effect(|e, kind| {
            let EffectKind::Cache { key } = kind else {
                return Err(Error::InvalidInput);
            };
            match records {
                Some((records, _)) => self.process(e, records),
                None => self.remote(e, key),
            }
        })?;
        Ok(refresh)
    }

    fn refresh_hint(&self, entry: &Entry<'_>, expiration: u64, now: u64) -> Option<CacheRefresh> {
        let observed = entry.latest_block_time;
        if expiration <= observed || expiration - observed >= CACHE_REFRESH_THRESHOLD {
            return None;
        }
        let frame = entry.frames.last()?;
        if !Self::remote_allowed(entry.policy, frame) {
            return None;
        }
        let EffectKind::Cache { key } = &entry.effect()?.kind else {
            return None;
        };
        Some(CacheRefresh {
            authority: frame.authority.try_clone().ok()?,
            key: *key,
            expiration,
            created_at: now,
            remaining: self.limits.steps,
        })
    }

    pub(super) fn remote_block(
        &mut self,
        entry: &mut Entry<'_>,
        block: Candidate<'_>,
        now: u64,
    ) -> Result<(), Error> {
        if entry.remaining == 0 {
            entry.finish(Err(Failure::Recursion));
            return Err(Error::Capacity);
        }
        entry.remaining -= 1;
        let time = entry.observe_block_time(now);
        enum Validated<'a> {
            Cache(VerifiedBlock<'a>),
            Resolve(Vec<Record>),
        }
        let frame = entry.frames.last().ok_or(Error::NotReady)?;
        let dependency = &mut entry.expiry_dependency;
        let validated = block
            .authenticate(&frame.authority.prepared()?)
            .and_then(|block| {
                if self.limits.cache && entry.remaining > 0 {
                    self.read_records(
                        &block,
                        time,
                        DependencyTarget::Query(dependency),
                        |limits, opened| Self::visit_applicable(limits, opened, |_| Ok(())),
                    )?;
                    Ok(Validated::Cache(block))
                } else {
                    self.open_verified(&block, frame.zone(), time, dependency)
                        .map(Validated::Resolve)
                }
            });
        let next = match validated {
            Ok(next) => next,
            Err(error) => {
                if error == Error::Storage {
                    entry.finish(Err(Failure::Fault(error)));
                } else if entry.remaining == 0 {
                    entry.finish(Err(Failure::Recursion));
                }
                return Err(error);
            }
        };
        match next {
            Validated::Resolve(records) => entry.advance(|e| self.process(e, records)),
            Validated::Cache(block) => {
                let block = block.into_signed_frame(MAX_WIRE_BLOCK_SIZE)?;
                entry.advance(|e| self.issue(e, EffectKind::CachePut { block }))
            }
        }
    }

    pub(super) fn cache_stored(&mut self, entry: &mut Entry<'_>, now: u64) -> Result<(), Error> {
        entry.advance_with_effect(|e, kind| {
            let EffectKind::CachePut { block } = kind else {
                return Err(Error::InvalidInput);
            };
            self.after_store(e, block, now)
        })
    }

    pub(super) fn prepare_cache_put(
        &mut self,
        entry: &mut Entry<'_>,
        now: u64,
    ) -> Result<u64, Error> {
        let State::Waiting(effect) = &entry.state else {
            return Err(Error::NotReady);
        };
        let EffectKind::CachePut { block } = &effect.kind else {
            return Err(Error::InvalidInput);
        };
        self.expiry
            .prepare_cache_put(block, now, &mut entry.expiry_dependency)
    }

    fn after_store(
        &mut self,
        e: &mut Entry<'_>,
        block: SignedFrame,
        now: u64,
    ) -> Result<(), Error> {
        // Recheck the same block without reviving records filtered before cache insertion.
        let time = e.observe_block_time(now);
        let frame = e.frames.last_mut().ok_or(Error::NotReady)?;
        let dependency = &mut e.expiry_dependency;
        frame.pending.clear();
        let records = frame
            .authority
            .prepared()?
            .bind_signed(&block)
            .and_then(|verified| self.open_verified(&verified, frame.zone(), time, dependency));
        drop(block);
        match records {
            Ok(records) => self.process(e, records),
            Err(Error::Timeout) => self.complete(e, Err(Failure::NotFound)),
            Err(error) => Err(error),
        }
    }

    pub(super) fn service(
        &mut self,
        entry: &mut Entry<'_>,
        selector: Option<BoxSelector>,
    ) -> Result<(), Error> {
        entry.advance(|e| {
            let records = core::mem::take(&mut e.frames.last_mut().ok_or(Error::NotReady)?.pending);
            self.boxes(e, records, selector)
        })
    }

    pub(super) fn addresses(
        &mut self,
        entry: &mut Entry<'_>,
        addresses: &[IpAddr],
        spent: u32,
    ) -> Result<(), Error> {
        if addresses.len() > self.limits.servers {
            return Err(Error::Capacity);
        }
        entry.advance(|e| {
            self.charge(e, spent)?;
            let b = e
                .frames
                .last_mut()
                .and_then(|f| f.bridge.as_mut())
                .ok_or(Error::NotReady)?;
            b.set_addresses(addresses)?;
            self.bridge(e)
        })
    }

    pub(super) fn resolved(
        &mut self,
        entry: &mut Entry<'_>,
        records: ReplyRecords<'_>,
        spent: u32,
        now: u64,
    ) -> Result<(), Error> {
        let kind = &entry.effect().ok_or(Error::Stale)?.kind;
        let reply = records.prepare(kind, self.limits, now)?;
        entry.advance_with_effect(|e, kind| {
            self.charge(e, spent)?;
            let mut owned = match reply {
                PreparedReply::Empty => {
                    return if matches!(kind, EffectKind::Dns(_)) {
                        self.bridge(e)
                    } else {
                        self.complete(e, Err(Failure::NotFound))
                    };
                }
                PreparedReply::OutputCapacity => return Err(Error::Capacity),
                PreparedReply::Records(owned) => owned,
            };
            if let EffectKind::Dns(attempt) = kind {
                let name = attempt.question().name().as_bytes();
                let leho = Record {
                    origin: crate::Origin::Dns(attempt.server()),
                    expiration_time: 3_600_000_000,
                    record_type: RecordType::LEHO,
                    flags: RecordFlags::SUPPLEMENTAL.union(RecordFlags::RELATIVE_EXPIRATION),
                    data: bytes(name)?,
                };
                owned.push(leho);
            }
            self.complete(e, Ok(owned))
        })
    }

    pub(super) fn failed(
        &mut self,
        entry: &mut Entry<'_>,
        error: Error,
        spent: u32,
        now: u64,
    ) -> Result<(), Error> {
        entry.advance_with_effect(|e, kind| {
            self.charge(e, spent)?;
            match kind {
                EffectKind::Cache { key } => {
                    e.observe_block_time(now);
                    self.remote(e, key)
                }
                EffectKind::CachePut { block } => self.after_store(e, block, now),
                EffectKind::Dns(_) | EffectKind::Nameserver { .. } => self.bridge(e),
                _ => self.complete(
                    e,
                    Err(if error == Error::NotFound {
                        Failure::NotFound
                    } else {
                        Failure::Fault(error)
                    }),
                ),
            }
        })
    }
    fn issue(&mut self, e: &mut Entry<'_>, kind: EffectKind) -> Result<(), Error> {
        if !matches!(e.state, State::Advancing) {
            return Err(Error::NotReady);
        }
        if e.remaining == 0 {
            e.finish(Err(Failure::Recursion));
            return Ok(());
        }
        let serial = self.attempt.checked_add(1).ok_or(Error::Overflow)?;
        self.attempt = serial;
        e.remaining -= 1;
        e.state = State::Waiting(Effect {
            id: EffectId {
                owner: e.id.owner,
                slot: e.id.slot,
                serial,
            },
            query: e.id,
            kind,
        });
        Ok(())
    }
    fn frame(
        &self,
        zone: ZoneKey,
        name: &str,
        desired: RecordType,
        local: bool,
    ) -> Result<Frame, Error> {
        validate_name(name)?;
        if name.len() > self.limits.name_bytes {
            return Err(Error::TooLarge);
        }
        let (remaining, label) = crate::names::split_authority(name);
        Ok(Frame {
            authority: Authority::new(zone, LabelBuf::normalize(label, self.limits.name_bytes)?),
            remaining: text(remaining)?,
            desired,
            local,
            bridge: None,
            pending: Vec::new(),
        })
    }
    fn start(&mut self, e: &mut Entry<'_>) -> Result<(), Error> {
        if e.authorities == 0 {
            e.finish(Err(Failure::Recursion));
            return Ok(());
        }
        e.authorities -= 1;
        let zone = e.frames.last().ok_or(Error::NotReady)?.zone();
        self.issue(e, EffectKind::Revocation { zone })
    }
    fn remote_allowed(policy: Policy, f: &Frame) -> bool {
        match policy {
            Policy::CacheThenRemote => true,
            Policy::LocalOnly => false,
            Policy::LocalMaster => !f.local,
        }
    }
    fn storage(&mut self, e: &mut Entry<'_>, cache: bool) -> Result<(), Error> {
        let f = e.frames.last_mut().ok_or(Error::NotReady)?;
        if !cache && !Self::remote_allowed(e.policy, f) {
            return self.complete(e, Err(Failure::NotFound));
        }
        let key = f.authority.prepare()?.query();
        self.issue(
            e,
            if cache {
                EffectKind::Cache { key }
            } else {
                EffectKind::Remote { key }
            },
        )
    }
    fn remote(&mut self, e: &mut Entry<'_>, key: [u8; 64]) -> Result<(), Error> {
        let frame = e.frames.last().ok_or(Error::NotReady)?;
        if !Self::remote_allowed(e.policy, frame) {
            return self.complete(e, Err(Failure::NotFound));
        }
        self.issue(e, EffectKind::Remote { key })
    }

    fn open_with_expiration(
        &mut self,
        e: &mut Entry<'_>,
        input: Candidate<'_>,
        time: Time,
    ) -> Result<(Vec<Record>, u64), Error> {
        let frame = e.frames.last().ok_or(Error::NotReady)?;
        let block = input.authenticate(&frame.authority.prepared()?)?;
        let expiration = block.block().expiration()?;
        self.open_verified(&block, frame.zone(), time, &mut e.expiry_dependency)
            .map(|records| (records, expiration))
    }

    fn open_verified(
        &mut self,
        block: &VerifiedBlock<'_>,
        zone: ZoneKey,
        time: Time,
        dependency: &mut Dependencies,
    ) -> Result<Vec<Record>, Error> {
        self.read_records(
            block,
            time,
            DependencyTarget::Query(dependency),
            |limits, records| {
                let ceiling = records
                    .size_hint()
                    .1
                    .unwrap_or(limits.records)
                    .min(limits.records);
                let mut result = Vec::new();
                Self::visit_applicable(limits, records, |rd| {
                    try_reserve_bounded(&mut result, ceiling, 1)?;
                    result.push(Record::copy(rd, crate::Origin::Gns(zone))?);
                    Ok(())
                })?;
                Ok(result)
            },
        )
    }

    fn read_records<T>(
        &mut self,
        block: &VerifiedBlock<'_>,
        time: Time,
        target: DependencyTarget<'_>,
        read: impl FnOnce(Limits, ApplicableRecords<'_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let limits = self.limits;
        let len = block.plaintext_len().min(limits.record_bytes);
        self.plaintext.with_buffer(len, |plain| {
            let opened = self.expiry.open(block, time, plain, target)?;
            opened.with_selection(&mut self.selection, |selection| read(limits, selection))
        })
    }

    fn visit_applicable(
        limits: Limits,
        records: ApplicableRecords<'_>,
        mut visit: impl FnMut(RecordData<'_>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut total = 0_usize;
        for (index, rd) in records.enumerate() {
            let rd = rd?;
            if index == limits.records {
                return Err(Error::Capacity);
            }
            total = total.checked_add(rd.data.len()).ok_or(Error::Overflow)?;
            if total > limits.record_bytes {
                return Err(Error::Capacity);
            }
            visit(rd)?;
        }
        Ok(())
    }
    fn charge(&self, e: &mut Entry<'_>, spent: u32) -> Result<(), Error> {
        e.remaining = e.remaining.checked_sub(spent).ok_or(Error::TooLarge)?;
        Ok(())
    }
    fn complete(
        &mut self,
        e: &mut Entry<'_>,
        outcome: Result<Vec<Record>, Failure>,
    ) -> Result<(), Error> {
        if e.frames.len() == 1 {
            e.finish(outcome);
            return Ok(());
        }
        let _frame = e.frames.pop().ok_or(Error::NotReady)?;
        let b = e
            .frames
            .last_mut()
            .and_then(|f| f.bridge.as_mut())
            .ok_or(Error::NotReady)?;
        b.clear_addresses();
        if let Ok(records) = outcome {
            for r in records {
                let ip = match r.record_type.value() {
                    1 => Some(IpAddr::from(
                        <[u8; 4]>::try_from(r.data.as_slice()).map_err(|_| Error::Malformed)?,
                    )),
                    28 => Some(IpAddr::from(
                        <[u8; 16]>::try_from(r.data.as_slice()).map_err(|_| Error::Malformed)?,
                    )),
                    _ => None,
                };
                if let Some(ip) = ip {
                    b.push_address(ip, self.limits.servers)?;
                }
            }
        }
        self.bridge(e)
    }
    fn transition(&mut self, e: &mut Entry<'_>, zone: ZoneKey, name: &str) -> Result<(), Error> {
        let desired = e.frames.last().ok_or(Error::NotReady)?.desired;
        let frame = self.frame(zone, name, desired, false)?;
        let current = e.frames.last_mut().ok_or(Error::NotReady)?;
        *current = frame;
        self.start(e)
    }
    fn process(&mut self, e: &mut Entry<'_>, records: Vec<Record>) -> Result<(), Error> {
        if records.is_empty() {
            return self.complete(e, Err(Failure::NotFound));
        }
        let mut primary_count = 0_usize;
        let mut delegation = None;
        let mut redirect = None;
        let mut cname = None;
        let mut gns2dns = false;
        for r in &records {
            r.as_data().validate_fixed_size()?;
            if r.flags.contains(RecordFlags::CRITICAL) && !supported(r.record_type) {
                return self.complete(e, Err(Failure::Critical(r.record_type)));
            }
            if r.flags.contains(RecordFlags::SUPPLEMENTAL) {
                continue;
            }
            primary_count += 1;
            match r.record_type {
                RecordType::REDIRECT => redirect = Some(r),
                RecordType::CNAME => cname = Some(r),
                RecordType::GNS2DNS => gns2dns = true,
                kind if kind.is_zone_delegation() => delegation = Some(r),
                _ => {}
            }
        }
        let f = e.frames.last().ok_or(Error::NotReady)?;
        let desired = f.desired;
        let empty = f.remaining.is_empty();
        let apex = f.authority.label()?.as_str() == "@";
        let zone = f.zone();
        if let Some(r) = delegation {
            if apex {
                return self.complete(e, Err(Failure::Apex));
            }
            if primary_count != 1 {
                return self.complete(e, Err(Failure::Records));
            }
            let target = ZoneKey::from_record(&r.as_data())?;
            if empty && desired == r.record_type {
                return self.finish_records(e, records);
            }
            let name = text(&f.remaining)?;
            return self.transition(e, target, &name);
        }
        if let Some(r) = redirect {
            if apex {
                return self.complete(e, Err(Failure::Apex));
            }
            if primary_count != 1 {
                return self.complete(e, Err(Failure::Records));
            }
            if empty && desired == RecordType::REDIRECT {
                return self.finish_records(e, records);
            }
            let target = cstring(&r.data)?;
            let combined = join(&f.remaining, target, self.limits.name_bytes)?;
            if let Some(relative) = combined.strip_suffix(".+") {
                let relative = text(relative)?;
                return self.transition(e, zone, &relative);
            }
            if combined == "+" {
                return self.transition(e, zone, "");
            }
            let (rest, last) = combined.rsplit_once('.').unwrap_or(("", &combined));
            if let Ok(target) = ZoneKey::from_ztld(last) {
                let rest = text(rest)?;
                return self.transition(e, target, &rest);
            }
            if let Err(failure) = self.limits.dns.check() {
                return self.complete(e, Err(failure));
            }
            let name = dns_ascii(&combined)?;
            return self.issue(
                e,
                EffectKind::System {
                    name,
                    record_type: desired,
                    remaining_steps: e.remaining,
                },
            );
        }
        if gns2dns {
            if empty && desired == RecordType::GNS2DNS {
                return self.finish_records(e, records);
            }
            if apex {
                return self.complete(e, Err(Failure::Apex));
            }
            if let Err(failure) = self.limits.dns.check() {
                return self.complete(e, Err(failure));
            }
            return self.start_bridge(e, records);
        }
        if let Some(cname) = cname
            && self.limits.follow_cname
            && primary_count == 1
            && desired != RecordType::CNAME
        {
            if let Err(failure) = self.limits.dns.check() {
                return self.complete(e, Err(failure));
            }
            let name = Name::from_wire(&cname.data)?;
            let mut dotted = [0; 255];
            let n = name.write_dotted(&mut dotted)?;
            let name = core::str::from_utf8(&dotted[..n]).map_err(|_| Error::Malformed)?;
            // Pinned C CNAME convenience replaces the unresolved name.
            // REDIRECT uses its distinct RFC remainder-prepending rule above.
            let target = text(name)?;
            return self.issue(
                e,
                EffectKind::System {
                    name: dns_ascii(&target)?,
                    record_type: desired,
                    remaining_steps: e.remaining,
                },
            );
        }
        if !empty {
            if let Some(prefix) = boxed::Prefix::new(&f.remaining) {
                if let Some((service, protocol)) = prefix.service_names()
                    && records
                        .iter()
                        .any(|record| record.record_type == RecordType::BOX)
                {
                    let kind = EffectKind::Service {
                        service: text(service)?,
                        protocol: text(protocol)?,
                    };
                    e.frames.last_mut().ok_or(Error::NotReady)?.pending = records;
                    return self.issue(e, kind);
                }
                return self.boxes(e, records, None);
            }
            return self.complete(e, Err(Failure::NotFound));
        }
        // Ordinary final records preserve complete type sets and supplemental
        // information. NICK gating is applied by finish_records, not traversal.
        self.finish_records(e, records)
    }
    fn finish_records(&mut self, e: &mut Entry<'_>, mut records: Vec<Record>) -> Result<(), Error> {
        let f = e.frames.last().ok_or(Error::NotReady)?;
        if records.iter().any(|r| {
            r.record_type == RecordType::NICK && r.flags.contains(RecordFlags::SUPPLEMENTAL)
        }) && !records.iter().any(|r| {
            !r.flags.contains(RecordFlags::SUPPLEMENTAL)
                && (f.desired.value() == 0 || r.record_type == f.desired)
        }) {
            return self.complete(e, Err(Failure::NotFound));
        }
        let mut total = 0_usize;
        for r in &mut records {
            rewrite(r, f.zone(), self.limits.name_bytes)?;
            r.as_data().validate_fixed_size()?;
            total = total.checked_add(r.data.len()).ok_or(Error::Overflow)?;
            if total > self.limits.record_bytes {
                return Err(Error::Capacity);
            }
        }
        self.complete(e, Ok(records))
    }
    fn boxes(
        &mut self,
        e: &mut Entry<'_>,
        records: Vec<Record>,
        selector: Option<BoxSelector>,
    ) -> Result<(), Error> {
        let f = e.frames.last().ok_or(Error::NotReady)?;
        let prefix = boxed::Prefix::new(&f.remaining).ok_or(Error::InvalidInput)?;
        let mut result = Vec::new();
        result
            .try_reserve_exact(records.len())
            .map_err(|_| Error::Capacity)?;
        for mut r in records {
            let Some(selected) = prefix.select(selector, r.as_data())? else {
                continue;
            };
            selected.validate_fixed_size()?;
            let kind = selected.record_type;
            if selected.flags.contains(RecordFlags::CRITICAL) && !supported(kind) {
                return self.complete(e, Err(Failure::Critical(kind)));
            }
            let payload = bytes(selected.data)?;
            r.record_type = kind;
            r.data = payload;
            result.push(r);
        }
        if result.is_empty() {
            return self.complete(e, Err(Failure::NotFound));
        }
        self.finish_records(e, result)
    }
    fn start_bridge(&mut self, e: &mut Entry<'_>, records: Vec<Record>) -> Result<(), Error> {
        let f = e.frames.last().ok_or(Error::NotReady)?;
        let mut namespace = None;
        let mut targets = Vec::new();
        let mut security = Vec::new();
        let mut target_count = 0;
        let mut security_count = 0;
        for record in &records {
            if record.flags.contains(RecordFlags::SUPPLEMENTAL) {
                continue;
            }
            if record.record_type == RecordType::GNS2DNS {
                target_count += 1;
            } else if gnunet_gnsrecord::is_gns2dns_security_type(record.record_type) {
                security_count += 1;
            }
        }
        targets
            .try_reserve_exact(target_count.min(self.limits.servers))
            .map_err(|_| Error::Capacity)?;
        security
            .try_reserve_exact(security_count)
            .map_err(|_| Error::Capacity)?;
        for r in records {
            if r.record_type == RecordType::GNS2DNS && !r.flags.contains(RecordFlags::SUPPLEMENTAL)
            {
                let split = r
                    .data
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or(Error::Malformed)?;
                let n = core::str::from_utf8(&r.data[..split]).map_err(|_| Error::Malformed)?;
                let target = cstring(&r.data[split + 1..])?;
                if namespace
                    .as_ref()
                    .is_some_and(|old: &String| !old.eq_ignore_ascii_case(n))
                {
                    return self.complete(e, Err(Failure::Records));
                }
                if namespace.is_none() {
                    namespace = Some(text(n)?);
                }
                if targets.len() == self.limits.servers {
                    return Err(Error::Capacity);
                }
                targets.push(Destination::parse(target)?);
            } else if r.flags.contains(RecordFlags::SUPPLEMENTAL) {
                continue;
            } else if gnunet_gnsrecord::is_gns2dns_security_type(r.record_type) {
                security.push(r);
            } else {
                return self.complete(e, Err(Failure::Records));
            }
        }
        let namespace = namespace.ok_or(Error::Malformed)?;
        let authority = if namespace.is_empty() {
            text(".")?
        } else {
            dns_ascii(&namespace)?
        };
        let name = dns_ascii(&join(&f.remaining, &namespace, self.limits.name_bytes)?)?;
        let question = DnsQuestion::new(name, authority, f.desired, security)?;
        e.frames.last_mut().ok_or(Error::NotReady)?.bridge = Some(Bridge::new(question, targets));
        self.bridge(e)
    }

    fn bridge(&mut self, e: &mut Entry<'_>) -> Result<(), Error> {
        let f = e.frames.last_mut().ok_or(Error::NotReady)?;
        let zone = f.zone();
        let bridge = f.bridge.as_mut().ok_or(Error::NotReady)?;
        let target = match bridge.next() {
            Some(Destination::Address(server)) => {
                let attempt = bridge.attempt(server, e.remaining);
                return self.issue(e, EffectKind::Dns(attempt));
            }
            Some(Destination::Hostname(name)) => name,
            None => return self.complete(e, Err(Failure::NotFound)),
        };
        let (rest, last) = target.rsplit_once('.').unwrap_or(("", &target));
        let gns = if last == "+" {
            Some((zone, rest))
        } else {
            ZoneKey::from_ztld(last).ok().map(|z| (z, rest))
        };
        if let Some((zone, name)) = gns {
            if e.frames.len() == self.limits.frames {
                return self.complete(e, Err(Failure::Recursion));
            }
            let child = self.frame(zone, name, RecordType::new(0), false)?;
            e.frames.try_reserve_exact(1).map_err(|_| Error::Capacity)?;
            e.frames.push(child);
            return self.start(e);
        }
        self.issue(
            e,
            EffectKind::Nameserver {
                name: dns_ascii(&target)?,
                remaining_steps: e.remaining,
            },
        )
    }
}
fn dns_ascii(input: &str) -> Result<String, Error> {
    let mut workspace = gnunet_idna::Workspace::new();
    let backend = gnunet_idna::Backend::new(
        &mut workspace,
        gnunet_idna::Limits::GNUNET,
        gnunet_idna::NativeProfile::Libunistring1_5Unicode18_0,
    );
    let mut out = [0; 255];
    let n = backend.to_ascii(input.as_bytes(), &mut out)?;
    let result = core::str::from_utf8(&out[..n]).map_err(|_| Error::Malformed)?;
    let mut arena_bytes = [0; 255];
    let mut arena = gnunet_dns::Arena::new(&mut arena_bytes);
    let _name = Name::from_dotted(result.as_bytes(), &mut arena)?;
    text(result)
}

#[cfg(test)]
mod counter_tests {
    use super::*;
    use crate::{Instance, Resolver};
    fn request() -> Lookup<'static> {
        Lookup {
            zone: gnunet_gnscrypto::ZoneSecret::Edkey(gnunet_crypto::gns::EdkeySecret::from_seed(
                [7; 32],
            ))
            .public_key(),
            name: "host",
            record_type: RecordType::A,
            policy: Policy::LocalOnly,
            recursion_limit: 5,
        }
    }
    #[test]
    fn query_and_effect_counter_exhaustion_never_wraps_or_reuses() -> Result<(), Error> {
        let mut i = Instance::new();
        let mut r = Resolver::new(&mut i, Limits::default())?;
        r.serial = u64::MAX;
        assert_eq!(r.lookup(request()), Err(Error::Overflow));
        assert!(r.queries.is_empty());
        r.serial = 0;
        r.resolution.attempt = u64::MAX;
        assert_eq!(r.lookup(request()), Err(Error::Overflow));
        assert!(r.queries.is_empty());
        r.resolution.attempt = u64::MAX - 1;
        let q = r.lookup(request())?;
        let first = r.effect(q)?.ok_or(Error::NotReady)?.id;
        assert_eq!(first.serial, u64::MAX);
        assert_eq!(r.revoked(first, false), Err(Error::Overflow));
        assert_eq!(
            r.take_result(q)?,
            Some(Err(Failure::Fault(Error::Overflow)))
        );
        assert_eq!(r.revoked(first, false), Err(Error::Stale));
        Ok(())
    }
}
