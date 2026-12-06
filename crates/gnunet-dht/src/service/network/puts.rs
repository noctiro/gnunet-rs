//! Local PUT retention, retry gates and outbound PUT staging.

use super::{
    Charge, ClientId, Jobs, NetworkBlocks, NetworkOwner, PeerBloom, PutFailure, PutId, PutInfo,
    PutStats, TypeCapability, Validity, finite_add,
    frames::{PutBatch, PutFrame},
    jobs::JobSpan,
    next_job,
    queue::serial_index,
    schedule::{Expiry, Retries, RetryRecord},
};
use crate::service::{
    local_put::LocalPut,
    payloads::{Payload, Payloads},
};
use core::num::NonZeroUsize;
use gnunet_types::{Entropy, Error};
use gnunet_wire::official::{
    AbsoluteTime,
    dht::{PEER_BLOOM_LEN, Path, PutMessage, RouteOptions},
};

#[derive(Clone, Copy)]
pub(super) enum PutGate {
    Idle,
    Blocked(Charge),
    Jobs(JobSpan),
}

pub(super) struct UnroutedPut<'id, Body = Payload> {
    pub(super) id: PutId<'id>,
    client: ClientId<'id>,
    accepted: u64,
    until: u64,
    pub(super) expiration: u64,
    at: u64,
    pub(super) gate: PutGate,
    pub(super) key: [u8; 64],
    pub(super) kind: u32,
    pub(super) options: u32,
    replication: u16,
    pub(super) payload: Body,
}

impl<'id, Body> UnroutedPut<'id, Body> {
    pub(super) fn info(&self) -> PutInfo<'id> {
        PutInfo {
            put: self.id,
            client: self.client,
            accepted: self.accepted,
            expiration: self.expiration,
            until: self.until,
        }
    }

    pub(super) fn map_payload<New>(self, store: impl FnOnce(Body) -> New) -> UnroutedPut<'id, New> {
        UnroutedPut {
            id: self.id,
            client: self.client,
            accepted: self.accepted,
            until: self.until,
            expiration: self.expiration,
            at: self.at,
            gate: self.gate,
            key: self.key,
            kind: self.kind,
            options: self.options,
            replication: self.replication,
            payload: store(self.payload),
        }
    }

    pub(super) fn message<'data>(&'data self, payload: &'data [u8]) -> PutMessage<'data> {
        PutMessage {
            block_type: self.kind,
            options: RouteOptions::from_bits(self.options as u16),
            hop_count: 0,
            desired_replication_level: self.replication,
            expiration: AbsoluteTime::from_micros(self.expiration),
            peer_bloom: &[0; PEER_BLOOM_LEN],
            key: &self.key,
            truncated_peer: None,
            put_path: Path::empty(),
            sender_signature: None,
            payload,
        }
    }
}

impl<'id> UnroutedPut<'id> {
    fn release(self, payloads: &mut Payloads, bytes: &mut usize) -> PutInfo<'id> {
        let info = self.info();
        *bytes -= payloads.capacity(&self.payload);
        payloads.release(self.payload);
        info
    }
}

impl RetryRecord for UnroutedPut<'_> {
    fn retry_at(&self) -> u64 {
        self.at
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct RetryContext {
    // Original batches can finish even when new jobs replace all their charge.
    removed: u64,
    // Capacity-blocked plans can open without retiring a retry batch.
    pressure: Charge,
}

impl RetryContext {
    fn current(pending: &Jobs<'_>) -> Self {
        Self {
            removed: pending.put_epoch(),
            pressure: pending.usage(),
        }
    }

    fn open(self, put: &UnroutedPut<'_>, has_jobs: impl FnOnce(JobSpan) -> bool) -> bool {
        put.at < put.until
            && match put.gate {
                PutGate::Idle => true,
                PutGate::Blocked(waiting) => waiting != self.pressure,
                PutGate::Jobs(span) => !has_jobs(span),
            }
    }
}

pub(super) struct Puts<'id> {
    // Original serial order; retry attempts change their row in place.
    rows: Retries<UnroutedPut<'id>, RetryContext>,
    expiry: Expiry,
    bytes: usize,
    stats: PutStats,
    failure: Option<PutFailure<'id>>,
    cursor: usize,
}

impl<'id> Puts<'id> {
    pub(super) fn new(capacity: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: Retries::new(capacity)?,
            expiry: Expiry::default(),
            bytes: 0,
            stats: PutStats::default(),
            failure: None,
            cursor: 0,
        })
    }

    pub(super) fn bytes(&self) -> usize {
        self.bytes
    }

    pub(super) fn reserve(&mut self) -> Result<(), Error> {
        self.rows.reserve(1)
    }

    pub(super) fn push(&mut self, put: UnroutedPut<'id>, payloads: &Payloads) {
        self.bytes += payloads.capacity(&put.payload);
        self.expiry.add(put.until);
        self.stats.accepted = self.stats.accepted.saturating_add(1);
        // Any batch in this row was just committed and still has all its jobs.
        self.rows
            .push(put, |row, context| context.open(row, |_| true));
    }

    fn remove(&mut self, index: usize, payloads: &mut Payloads) -> Option<(PutInfo<'id>, PutGate)> {
        let original = self.rows.remove(index)?;
        if self.rows.rows().is_empty() {
            self.expiry = Expiry::default();
        } else {
            self.expiry.remove(original.until);
        }
        let gate = original.gate;
        Some((original.release(payloads, &mut self.bytes), gate))
    }

    pub(super) fn next_wakeup(&self, pending: &Jobs<'id>) -> Option<u64> {
        let expiry = self
            .expiry
            .next(self.rows.rows().iter().map(|put| put.until));
        let retry = if self.failure.is_none() {
            let context = RetryContext::current(pending);
            self.rows.next(context, |put| {
                context.open(put, |span| pending.has_jobs(span))
            })
        } else {
            None
        };
        expiry.into_iter().chain(retry).min()
    }

    fn due(&mut self, now: u64, pending: &Jobs<'id>) -> Option<usize> {
        if self.failure.is_some() {
            return None;
        }
        let context = RetryContext::current(pending);
        self.rows.due(now, self.cursor, context, |put| {
            context.open(put, |span| pending.has_jobs(span))
        })
    }

    pub(super) fn expire(&mut self, now: u64, payloads: &mut Payloads) {
        self.expiry
            .refresh(self.rows.rows().iter().map(|put| put.until));
        if !self.expiry.needs_pass(now) {
            return;
        }
        // Jobs retire first. Their original deadlines never outlive the PUT,
        // so only issued signature tombstones may still hold job interests.
        let mut next = Expiry::default();
        let before = self.rows.rows().len();
        self.rows.remove_where(
            |put| {
                if put.until <= now {
                    true
                } else {
                    next.add(put.until);
                    false
                }
            },
            |put| {
                put.release(payloads, &mut self.bytes);
            },
        );
        self.expiry = next;
        self.stats.expired = self
            .stats
            .expired
            .saturating_add((before - self.rows.rows().len()) as u64);
    }

    pub(super) fn close(&mut self, payloads: &mut Payloads) {
        self.stats.closed = self
            .stats
            .closed
            .saturating_add(self.rows.rows().len() as u64);
        for put in self.rows.drain() {
            payloads.release(put.payload);
        }
        self.expiry = Expiry::default();
        self.bytes = 0;
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "The bounded routing selection stays on the stack to avoid a staging allocation."
)]
pub(super) enum PutPlan<'id> {
    Idle,
    Blocked(Charge),
    Staged(PutBatch<'id>),
}

impl<'id> PutPlan<'id> {
    pub(super) fn reserve(&self, pending: &mut Jobs<'id>) -> Result<(), Error> {
        if let Self::Staged(batch) = self {
            batch.reserve(pending)?;
        }
        Ok(())
    }

    pub(super) fn commit(
        self,
        pending: &mut Jobs<'id>,
        payloads: &mut Payloads,
        payload: &Payload,
        serial: &mut u64,
    ) -> PutGate {
        match self {
            Self::Idle => PutGate::Idle,
            Self::Blocked(pressure) => PutGate::Blocked(pressure),
            Self::Staged(batch) => {
                PutGate::Jobs(batch.commit(pending, payloads, payload, None, serial))
            }
        }
    }

    pub(super) fn into_forwarding(self) -> Result<Option<PutBatch<'id>>, Error> {
        match self {
            Self::Idle => Ok(None),
            Self::Blocked(_) => Err(Error::Capacity),
            Self::Staged(batch) => Ok(Some(batch)),
        }
    }
}

impl<'id> NetworkOwner<'id> {
    /// Inspect accepted PUTs without native admission. Diagnostic inspection
    /// cannot reconstruct intent, client, signing or native-send capabilities.
    /// New intents append in original serial order; retirement preserves it.
    pub fn unrouted_puts(
        &self,
    ) -> impl DoubleEndedIterator<Item = PutInfo<'id>> + ExactSizeIterator + Clone + '_ {
        self.unrouted.rows.rows().iter().map(UnroutedPut::info)
    }

    /// Test membership of the complete original intent, including its brand.
    /// The internal serial index never reconstructs authority from diagnostics.
    #[must_use]
    pub fn owns_unrouted_put(&self, put: PutId<'id>) -> bool {
        self.put_index(put).is_some()
    }

    fn put_index(&self, put: PutId<'id>) -> Option<usize> {
        if put.brand != self.local.brand {
            return None;
        }
        let rows = self.unrouted.rows.rows();
        let index = serial_index(rows, put.serial, |row| row.id.serial)?;
        (rows[index].id == put).then_some(index)
    }

    /// Actual cumulative/local queued PUT facts; no remote replication claim.
    pub fn put_stats(&self) -> PutStats {
        PutStats {
            retained: self.unrouted.rows.rows().len(),
            payload_bytes: self.unrouted.bytes(),
            ..self.unrouted.stats
        }
    }

    /// Native-hard retirement of this exact still-unsubmitted intent. All its
    /// unadmitted frames retire; already issued signatures retain original
    /// tombstones until the actual provider returns. No native/remote success
    /// or wire cancellation is manufactured by this clock-free method.
    pub fn expire_unrouted_put(&mut self, put: PutId<'id>) -> Result<PutInfo<'id>, Error> {
        self.open()?;
        if put.brand != self.local.brand {
            return Err(Error::InvalidInput);
        }
        let index = self.put_index(put).ok_or(Error::Stale)?;
        let (info, gate) = self
            .unrouted
            .remove(index, &mut self.local.payloads)
            .ok_or(Error::Stale)?;
        if let PutGate::Jobs(span) = gate
            && self.pending.retire_span(span)
        {
            self.prune_unissued();
        }
        self.unrouted.stats.expired = self.unrouted.stats.expired.saturating_add(1);
        Ok(info)
    }

    /// Consume the bounded original semantic BLOCK rejection observation.
    /// Repeated polling cannot recreate it or authorize retry of that intent.
    pub fn take_unrouted_failure(&mut self) -> Option<PutFailure<'id>> {
        self.unrouted.failure.take()
    }

    pub(super) fn wake_puts(&mut self) {
        for put in self.unrouted.rows.edit_all() {
            put.at = 0;
            // A new routing plan may fit at the same queue usage.
            if matches!(put.gate, PutGate::Blocked(_)) {
                put.gate = PutGate::Idle;
            }
        }
    }

    pub(super) fn submit_put(&mut self, put: PutId<'id>) -> Option<PutId<'id>> {
        let index = self.put_index(put)?;
        let (info, gate) = self.unrouted.remove(index, &mut self.local.payloads)?;
        if let PutGate::Jobs(span) = gate {
            self.pending.detach_put(span);
        }
        self.unrouted.stats.submitted = self.unrouted.stats.submitted.saturating_add(1);
        Some(info.put)
    }

    pub(super) fn plan_intent(
        &self,
        client: ClientId<'id>,
        admitted: &LocalPut<'_>,
        now: u64,
        quota: usize,
    ) -> Result<UnroutedPut<'id, ()>, Error> {
        let put = admitted.request();
        if self.unrouted.rows.rows().len() == self.limits.unrouted_puts || put.payload.len() > quota
        {
            return Err(Error::Capacity);
        }
        let expiration = put.expiration.as_micros();
        let until = finite_add(now, self.limits.unrouted_put_lifetime_micros)?.min(expiration);
        let at = finite_add(now, self.limits.unrouted_put_retry_micros)?.min(until);
        let serial = self.serial.checked_add(1).ok_or(Error::Overflow)?;
        Ok(UnroutedPut {
            id: PutId {
                brand: self.local.brand,
                serial,
            },
            client,
            accepted: now,
            until,
            expiration,
            at,
            gate: PutGate::Idle,
            key: *put.key,
            kind: put.block_type,
            options: put.options,
            replication: admitted.replication(),
            payload: (),
        })
    }

    pub(super) fn retry_put(
        &mut self,
        now: u64,
        blocks: &mut impl NetworkBlocks,
        entropy: &mut impl Entropy,
    ) -> Result<bool, Error> {
        let Some(index) = self.unrouted.due(now, &self.pending) else {
            return Ok(false);
        };
        let len = self.unrouted.rows.rows().len();
        let original = &self.unrouted.rows.rows()[index];
        let payload = self.local.payloads.bytes(&original.payload);
        // Recheck time-sensitive data before a genuinely new attempt.
        if blocks.type_capability(original.kind)? == TypeCapability::Installed {
            let reason = match blocks.validate(original.kind, &original.key, payload, now)? {
                Validity::Valid => None,
                Validity::Invalid => Some(Error::Authentication),
                Validity::Unsupported => Some(Error::Unsupported),
            };
            if let Some(reason) = reason {
                let (info, _) = self
                    .unrouted
                    .remove(index, &mut self.local.payloads)
                    .ok_or(Error::Stale)?;
                self.unrouted.stats.rejected = self.unrouted.stats.rejected.saturating_add(1);
                self.unrouted.failure = Some(PutFailure { info, reason });
                return Ok(true);
            }
        }
        let next = finite_add(now, self.limits.unrouted_put_retry_micros)?.min(original.until);
        let plan = self.plan_put(
            original.message(payload),
            Some(original.info()),
            None,
            now,
            entropy,
        )?;
        plan.reserve(&mut self.pending)?;
        let original = self.unrouted.rows.edit(index);
        original.at = next;
        original.gate = plan.commit(
            &mut self.pending,
            &mut self.local.payloads,
            &original.payload,
            &mut self.serial,
        );
        self.unrouted.cursor = (index + 1) % len;
        Ok(!matches!(original.gate, PutGate::Blocked(_)))
    }

    pub(super) fn plan_put(
        &self,
        put: PutMessage<'_>,
        intent: Option<PutInfo<'id>>,
        digest: Option<&[u8; 64]>,
        now: u64,
        entropy: &mut impl Entropy,
    ) -> Result<PutPlan<'id>, Error> {
        let (recipients, bloom) = self
            .forwarding_plan(
                put.key,
                PeerBloom::from_bytes(*put.peer_bloom),
                put.hop_count,
                put.desired_replication_level,
                entropy,
            )?
            .into_parts();
        let Some(count) = NonZeroUsize::new(recipients.len()) else {
            return Ok(PutPlan::Idle);
        };
        let expiration = put.expiration.as_micros();
        let until = finite_add(now, self.limits.operation_lifetime_micros)?
            .min(intent.map_or(expiration, |intent| intent.until));
        let message = PutMessage {
            hop_count: put.hop_count.checked_add(1).ok_or(Error::Overflow)?,
            peer_bloom: bloom.as_bytes(),
            sender_signature: None,
            ..put
        };
        let frame = PutFrame::new(message, self.limits.put_frame_limit)?;
        match self
            .pending
            .check(Charge::frames(count.get(), frame.wire_len())?)
        {
            Ok(()) => {}
            Err(Error::Capacity) => return Ok(PutPlan::Blocked(self.pending.usage())),
            Err(error) => return Err(error),
        }
        // A new intent precedes its jobs; neither serial is published on refusal.
        let mut serial = intent.map_or(self.serial, |intent| self.serial.max(intent.put.serial));
        let first = next_job(&mut serial, self.local.brand)?;
        PutBatch::stage(
            frame,
            recipients,
            first,
            until,
            intent.map(|intent| intent.put),
            digest,
        )
        .map(PutPlan::Staged)
    }
}
