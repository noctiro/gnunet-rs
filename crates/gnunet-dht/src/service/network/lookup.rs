//! Stage cache replies and route the original peer or local lookup.

use super::{
    Charge, Filter, Job, NetworkBlocks, NetworkOwner, Outcome, Peer, PeerBloom, TypeCapability,
    copy, evaluate_reply, finite_add,
    frames::{Block, Pending, ResultFrame},
    jobs::JobSpan,
    monitors::MonitorFanout,
    next_job, result_for,
    routes::Route,
    routing::Plan,
};
use crate::service::{Entry, Validity, output::Observation, payloads::Payload};
use alloc::vec::Vec;
use core::num::NonZeroUsize;
use gnunet_block::ReplyEvaluation;
use gnunet_crypto::Entropy;
use gnunet_types::Error;
use gnunet_wire::official::dht::{GetMessage, Path, RouteOptions, ipc};

pub(super) struct GetQuery<'a> {
    kind: u32,
    options: RouteOptions,
    replication: u16,
    hop: u16,
    key: &'a [u8; 64],
    extended_query: &'a [u8],
}

impl<'a> GetQuery<'a> {
    pub(super) const fn local(
        kind: u32,
        options: RouteOptions,
        replication: u16,
        key: &'a [u8; 64],
        extended_query: &'a [u8],
    ) -> Self {
        Self {
            kind,
            options,
            replication,
            hop: 0,
            key,
            extended_query,
        }
    }
}

impl<'a> From<GetMessage<'a>> for GetQuery<'a> {
    fn from(message: GetMessage<'a>) -> Self {
        Self {
            kind: message.block_type,
            options: message.options,
            replication: message.desired_replication_level,
            hop: message.hop_count,
            key: message.key,
            extended_query: message.extended_query,
        }
    }
}

/// All selected peers receive the same encoded GET. Only their original jobs
/// and completion state are distinct.
pub(super) struct GetBatch<'id> {
    pub(super) plan: Plan<Peer<'id>>,
    pub(super) first: Job<'id>,
    pub(super) wire: Vec<u8>,
    pub(super) options: RouteOptions,
    pub(super) until: u64,
    pub(super) span: JobSpan,
}

impl<'id> GetBatch<'id> {
    pub(super) fn recipients(&self) -> (Job<'id>, NonZeroUsize) {
        (self.first, self.span.count())
    }

    pub(super) fn charge(&self) -> Result<Charge, Error> {
        Charge::frames(self.span.count().get(), self.wire.len())
    }
}

type CachedReply<'cache, 'id> = Pending<'id, &'cache Payload>;

struct CacheReplies<'cache, 'id> {
    outputs: Vec<CachedReply<'cache, 'id>>,
    continuation: Option<Filter>,
}

struct CacheLookup<'wire, 'id> {
    get: GetMessage<'wire>,
    peer: Peer<'id>,
    now: u64,
    until: u64,
}

impl<'id> NetworkOwner<'id> {
    pub(super) fn forward_get(
        &self,
        query: GetQuery<'_>,
        filter: &Filter,
        visited: PeerBloom,
        now: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Option<GetBatch<'id>>, Error> {
        self.plan_get(query, filter, visited, now, entropy, &[])
    }

    fn plan_get(
        &self,
        query: GetQuery<'_>,
        filter: &Filter,
        visited: PeerBloom,
        now: u64,
        entropy: &mut impl Entropy,
        preceding: &[CachedReply<'_, 'id>],
    ) -> Result<Option<GetBatch<'id>>, Error> {
        if query.extended_query.len() > self.limits.extended_query_bytes {
            return Err(Error::Capacity);
        }
        let preceding_charge = Charge::of(preceding)?;
        let mut serial = preceding.last().map_or(self.serial, |job| job.job.serial);
        let plan =
            self.forwarding_plan(query.key, visited, query.hop, query.replication, entropy)?;
        let raw = filter.as_serialized()?;
        let Some(count) = NonZeroUsize::new(plan.len()) else {
            return Ok(None);
        };
        let message = GetMessage {
            block_type: query.kind,
            options: query.options,
            hop_count: query.hop.checked_add(1).ok_or(Error::Overflow)?,
            desired_replication_level: query.replication,
            peer_bloom: plan.bloom().as_bytes(),
            key: query.key,
            result_filter: raw,
            extended_query: query.extended_query,
        };
        let first = next_job(&mut serial, self.local.brand)?;
        let wire_len = message.encoded_len()?;
        self.pending
            .check(preceding_charge.checked_add(Charge::frames(count.get(), wire_len)?)?)?;
        let span = JobSpan::new(first.serial, count)?;
        let until = finite_add(now, self.limits.operation_lifetime_micros)?;
        let mut wire = super::bytes(wire_len)?;
        message.encode(&mut wire)?;
        Ok(Some(GetBatch {
            plan,
            first,
            wire,
            options: query.options,
            until,
            span,
        }))
    }

    fn cache_replies<'cache>(
        &self,
        entries: impl Iterator<Item = &'cache Entry>,
        lookup: CacheLookup<'_, 'id>,
        original_filter: &Filter,
        blocks: &mut impl NetworkBlocks,
    ) -> Result<Option<CacheReplies<'cache, 'id>>, Error> {
        let CacheLookup {
            get,
            peer,
            now,
            until,
        } = lookup;
        let mut entries = entries.peekable();
        if entries.peek().is_none() {
            return Ok(None);
        }
        let mut filter = original_filter.duplicate()?;
        let until = finite_add(now, self.limits.operation_lifetime_micros)?.min(until);
        let mut outputs = Vec::new();
        let mut charge = Charge::default();
        let mut serial = self.serial;
        for entry in entries {
            let payload = self.local.payloads.bytes(&entry.payload);
            if blocks.validate(entry.kind, &entry.key, payload, now)? != Validity::Valid {
                continue;
            }
            let block = Block {
                reserved: 0,
                kind: entry.kind,
                options: RouteOptions::from_bits(entry.options as u16),
                expiration: entry.expiration,
                payload,
                truncated: entry.truncated_peer.as_ref(),
                put: Path::new(&entry.put_path)?,
                get: Path::empty(),
            };
            let evaluation = evaluate_reply(
                blocks,
                get.block_type,
                &entry.key,
                get.extended_query,
                &block,
                &entry.hash,
                now,
                true,
                &mut filter,
            )?;
            if !matches!(evaluation, ReplyEvaluation::More | ReplyEvaluation::Last) {
                continue;
            }
            let frame = ResultFrame::new(result_for(&block, get.key, get.options))?;
            charge = charge.checked_add(Charge::frame(frame.wire_len()))?;
            self.pending.check(charge)?;
            outputs.try_reserve(1).map_err(|_| Error::Capacity)?;
            let job = next_job(&mut serial, self.local.brand)?;
            outputs.push(frame.stage(
                job,
                peer,
                &entry.hash,
                until.min(block.expiration),
                &entry.payload,
            )?);
            if evaluation == ReplyEvaluation::Last {
                return Ok(Some(CacheReplies {
                    outputs,
                    continuation: None,
                }));
            }
        }
        Ok((!outputs.is_empty()).then_some(CacheReplies {
            outputs,
            continuation: Some(filter),
        }))
    }

    pub(super) fn get(
        &mut self,
        peer: Peer<'id>,
        get: GetMessage<'_>,
        now: u64,
        blocks: &mut impl NetworkBlocks,
        entropy: &mut impl Entropy,
    ) -> Result<Outcome, Error> {
        if get.extended_query.len() > self.limits.extended_query_bytes {
            return Err(Error::Capacity);
        }
        let installed = get.block_type != 0
            && blocks.type_capability(get.block_type)? == TypeCapability::Installed;
        if installed {
            blocks.query(get.block_type, get.key, get.extended_query)?;
        }
        let existing = self.routes.matching(get.key).find(|(_, r)| {
            r.peer == peer && r.kind == get.block_type && r.xquery == get.extended_query
        });
        let until = if let Some((_, route)) = existing {
            route.until
        } else {
            finite_add(now, self.limits.route_lifetime_micros)?
        };
        let mut filter = self.group(get.block_type, Some(get.result_filter), blocks, entropy)?;
        if let Some((_, route)) = existing {
            filter.merge(&route.filter)?;
        }
        let existing = existing.map(|(slot, _)| slot);
        let mut visited = PeerBloom::from_bytes(*get.peer_bloom);
        visited.insert_key(self.peer(peer)?.key());
        let local = self.demultiplex(get.options, get.key, Some(&visited));
        let cached = if local && (installed || get.block_type == 0) {
            self.local
                .cache
                .select(get.key, get.block_type, u32::from(get.options.bits()), now);
            let own_hello = self
                .local
                .own_hello
                .as_ref()
                .filter(|entry| matches!(get.block_type, 0 | 13) && entry.expiration >= now);
            // Offer the original self announcement before the selected cache keys.
            let entries = own_hello.into_iter().chain(self.local.cache.selected());
            match self.cache_replies(
                entries,
                CacheLookup {
                    get,
                    peer,
                    now,
                    until,
                },
                &filter,
                blocks,
            ) {
                Ok(replies) => replies,
                Err(Error::Capacity) => None,
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        let mut forward = |group: &Filter, replies: &[CachedReply<'_, 'id>]| {
            self.plan_get(get.into(), group, visited, now, entropy, replies)
        };
        let (replies, forwarded, continuation) = match cached {
            Some(CacheReplies {
                outputs,
                continuation: None,
            }) => {
                drop(filter);
                (outputs, None, None)
            }
            Some(CacheReplies {
                outputs,
                continuation: Some(updated),
            }) => {
                match forward(&updated, &outputs) {
                    Ok(forwarded) => {
                        drop(filter);
                        (outputs, forwarded, Some(updated))
                    }
                    Err(Error::Capacity) => {
                        // A reply that could not be staged must not mark the
                        // original group as having seen its block.
                        drop(outputs);
                        drop(updated);
                        (Vec::new(), forward(&filter, &[])?, Some(filter))
                    }
                    Err(error) => return Err(error),
                }
            }
            None => (Vec::new(), forward(&filter, &[])?, Some(filter)),
        };
        self.pending
            .reserve_get(forwarded.as_ref(), Charge::of(&replies)?)?;
        let xquery = if existing.is_none() && continuation.is_some() {
            copy(get.extended_query)?
        } else {
            Vec::new()
        };
        let monitor = self.monitor_fanouts.prepare_for(
            &self.local.monitors,
            forwarded.as_ref().map(GetBatch::recipients),
            Observation::Get(ipc::MonitorGet {
                options: u32::from(get.options.bits()),
                block_type: get.block_type,
                hop_count: u32::from(get.hop_count),
                replication: u32::from(get.desired_replication_level),
                key: get.key,
            }),
            u32::from(get.options.bits()),
        )?;
        let original = monitor.as_ref().and_then(MonitorFanout::original);
        // Commit reverse-route metadata only after query and output staging.
        // A terminal reply leaves original signing and native send debt intact.
        if let Some(slot) = existing {
            self.routes.finish_request(slot, continuation);
        } else if let Some(filter) = continuation {
            self.routes.insert(Route {
                peer,
                key: *get.key,
                kind: get.block_type,
                options: get.options,
                xquery,
                filter,
                until,
            })?;
        }
        self.monitor_fanouts.commit(monitor);
        // Only committed jobs acquire interests. Dropping a draft leaves the
        // original cache or self announcement as the sole owner of its interest.
        for reply in replies {
            let reply = reply.map_tail(|payload| self.local.payloads.retain(payload));
            self.pending.append(reply, &mut self.serial);
        }
        self.pending
            .commit_get(forwarded, original, &mut self.serial);
        Ok(if get.block_type == 0 || installed {
            Outcome::Get
        } else {
            Outcome::OpaqueGet
        })
    }
}
