//! Deliver native storage responses only to the original live lookup.

use super::{
    Block, BlockReply, Filter, NetworkBlocks, NetworkOwner, Peer, ResultFrame, RouteOptions,
    Staged, ValidatedReply, finite_add, next_job, result_for,
    routes::{Route, Slot},
};
use crate::service::{
    CacheAction, CacheRecipient, CacheRequest, CacheRow, ValidatedBlock, external_cache::Scope,
};
use alloc::vec::{IntoIter, Vec};
use core::num::{NonZeroU64, NonZeroUsize};
use gnunet_resources::try_reserve_bounded;
use gnunet_types::Error;

struct PeerCacheReply<'id> {
    output: Staged<'id>,
    slot: Slot,
    continuation: Option<Filter>,
}

pub(super) struct CacheCompletion<'id> {
    request: CacheRequest<'id>,
    rows: IntoIter<CacheRow>,
    keys: Vec<[u8; 64]>,
}

impl<'id> NetworkOwner<'id> {
    /// Release queued effects after permanent retirement of the external cache.
    /// Ordinary routing continues with no cache entries.
    pub fn retire_external_cache(&mut self) {
        self.cache_completion = None;
        self.local.external_cache = None;
    }

    /// Transfer the next cache action once the preceding result is consumed.
    pub fn take_cache_action(&mut self) -> Option<CacheAction<'id>> {
        if self.cache_completion.is_some() {
            return None;
        }
        while let Some(action) = self.local.take_cache_action() {
            if let CacheAction::Lookup(request) = &action
                && !self.cache_request_active(request, request.lookup().now)
            {
                continue;
            }
            return Some(action);
        }
        None
    }

    /// Retain the bounded result of the original cache lookup in backend order.
    /// Discard results for cancelled or expired requests at `now`. Move
    /// allocations that fit and compact excess capacity when necessary.
    ///
    /// # Errors
    /// A foreign request is invalid. A second result cannot replace a pending
    /// one. A result whose row table cannot be compacted is rejected.
    pub fn stage_cache_lookup(
        &mut self,
        request: CacheRequest<'id>,
        rows: Vec<CacheRow>,
        now: u64,
    ) -> Result<(), Error> {
        let brand = match request.recipient {
            CacheRecipient::Client(query) => query.brand,
            CacheRecipient::Peer { peer, .. } => peer.brand,
        };
        if brand != self.local.brand {
            return Err(Error::InvalidInput);
        }
        if self.cache_completion.is_some() {
            return Err(Error::Conflict);
        }
        if !self.cache_request_active(&request, now.max(request.lookup().now)) {
            return Ok(());
        }
        if let Some(cache) = &self.local.external_cache {
            let rows = cache.scope().bound_replies(rows)?;
            if !rows.is_empty() {
                self.cache_completion = Some(CacheCompletion {
                    request,
                    rows: rows.into_iter(),
                    keys: Vec::new(),
                });
            }
        }
        Ok(())
    }

    /// Evaluate at most `quantum` fetched rows against the original query.
    /// Returns whether a staged result was advanced or discarded this turn.
    /// Cancelled, superseded and expired requests produce no further output.
    ///
    /// # Errors
    /// Evaluation and output reservation may fail. Previously accepted replies
    /// remain committed, and the rest of the original result is discarded.
    pub fn step_cache_lookup(
        &mut self,
        now: u64,
        quantum: NonZeroUsize,
        blocks: &mut impl NetworkBlocks,
    ) -> Result<bool, Error> {
        let Some(mut completion) = self.cache_completion.take() else {
            return Ok(false);
        };
        let Some(cache) = &self.local.external_cache else {
            return Err(Error::Stale);
        };
        let scope = cache.scope();
        let queries = self.local.queries.len();
        let more = self.step_cache_rows(&mut completion, now, quantum, scope, blocks);
        self.prune_ended_queries(queries);
        if more? {
            self.cache_completion = Some(completion);
        }
        Ok(true)
    }

    fn step_cache_rows(
        &mut self,
        completion: &mut CacheCompletion<'id>,
        now: u64,
        quantum: NonZeroUsize,
        scope: Scope,
        blocks: &mut impl NetworkBlocks,
    ) -> Result<bool, Error> {
        let lookup = completion.request.lookup();
        let now = now.max(lookup.now);
        for mut row in completion.rows.by_ref().take(quantum.get()) {
            if !self.cache_request_active(&completion.request, now) {
                return Ok(false);
            }
            let new_key = lookup.approximate && !completion.keys.contains(&row.key);
            if new_key && completion.keys.len() == scope.limits.approximate_keys {
                continue;
            }
            let Some(block) = row.take_validated(lookup, now, scope, blocks)? else {
                continue;
            };
            if new_key {
                try_reserve_bounded(&mut completion.keys, scope.limits.approximate_keys, 1)?;
                completion.keys.push(*block.reply.key);
            }
            match completion.request.recipient {
                CacheRecipient::Client(query) => {
                    self.local
                        .complete_cached_reply(query, block, now, blocks)?;
                }
                CacheRecipient::Peer { peer, generation } => {
                    if let Some(PeerCacheReply {
                        output,
                        slot,
                        continuation,
                    }) = self.stage_peer_cache_reply(
                        peer,
                        generation,
                        &lookup.key,
                        &block.borrow_payload(),
                        now,
                        blocks,
                    )? {
                        self.reserve_outputs(core::slice::from_ref(&output))?;
                        let body = self.local.payloads.prepare_owned(block.reply.payload)?;
                        let body = self.local.payloads.store(body);
                        self.pending.append(output.attach(body), &mut self.serial);
                        self.routes.finish_request(slot, continuation);
                    }
                }
            }
        }
        Ok(!completion.rows.as_slice().is_empty()
            && self.cache_request_active(&completion.request, now))
    }

    fn cache_request_active(&self, request: &CacheRequest<'id>, now: u64) -> bool {
        match request.recipient {
            CacheRecipient::Client(query) => self.local.query(query).is_some(),
            CacheRecipient::Peer { peer, generation } => self
                .cache_route(peer, generation, &request.lookup().key, now)
                .is_some(),
        }
    }

    fn cache_route(
        &self,
        peer: Peer<'id>,
        generation: NonZeroU64,
        key: &[u8; 64],
        now: u64,
    ) -> Option<(Slot, &Route<'id>)> {
        self.routes.matching(key).find(|(_, route)| {
            route.peer == peer && route.cache_generation == Some(generation) && route.until > now
        })
    }

    fn stage_peer_cache_reply(
        &self,
        peer: Peer<'id>,
        generation: NonZeroU64,
        requested: &[u8; 64],
        candidate: &ValidatedBlock<'_>,
        now: u64,
        blocks: &mut impl NetworkBlocks,
    ) -> Result<Option<PeerCacheReply<'id>>, Error> {
        let Some((slot, route)) = self.cache_route(peer, generation, requested, now) else {
            return Ok(None);
        };
        let reply = &candidate.reply;
        let block = Block {
            reserved: 0,
            kind: reply.kind,
            options: RouteOptions::from_bits(reply.options as u16),
            expiration: reply.expiration,
            payload: reply.payload,
            truncated: reply.truncated,
            put: reply.put,
            get: reply.get,
        };
        let verified = ValidatedReply::new(
            reply.kind,
            BlockReply::new(reply.key, Some(&route.xquery), reply.payload)
                .with_payload_hash(&candidate.hash),
            now,
        );
        let Some((evaluation, filter)) =
            route
                .filter
                .stage_reply(blocks, route.kind, verified, &candidate.hash)?
        else {
            return Ok(None);
        };
        let frame = ResultFrame::new(result_for(&block, requested, route.options))?;
        let until = finite_add(now, self.limits.operation_lifetime_micros)?
            .min(route.until)
            .min(block.expiration);
        let mut serial = self.serial;
        let job = next_job(&mut serial, self.local.brand)?;
        let output = frame.stage(job, peer, &candidate.hash, until, ())?;
        Ok(Some(PeerCacheReply {
            output,
            slot,
            continuation: evaluation.continuation(filter),
        }))
    }
}
