//! Local IPC admission joins query delivery and unrouted PUT intents.

use super::{
    Charge, GetQuery, Jobs, NetworkBlocks, NetworkOwner, PeerBloom, finite_add, get_replication,
    jobs::JobSpan, schedule::RetryRecord,
};
use crate::service::{ClientId, Outcome, QueryId, Reply, ValidatedBlock, local_put::LocalPut};
use gnunet_types::{Entropy, Error};
use gnunet_wire::official::{
    FrameInput,
    dht::{RouteOptions, ipc},
};

pub(super) struct Retry<'id> {
    query: QueryId<'id>,
    at: u64,
    jobs: Option<JobSpan>,
}

impl<'id> Retry<'id> {
    fn has_pending(&self, pending: &Jobs<'id>) -> bool {
        self.jobs.is_some_and(|jobs| pending.has_jobs(jobs))
    }
}

impl RetryRecord for Retry<'_> {
    fn retry_at(&self) -> u64 {
        self.at
    }
}

impl<'id> NetworkOwner<'id> {
    /// Process one original local IPC frame and stage its GET or PUT work.
    pub fn ingest_client(
        &mut self,
        client: ClientId<'id>,
        input: &[u8],
        now: u64,
        blocks: &mut impl NetworkBlocks,
        entropy: &mut impl Entropy,
    ) -> Result<Outcome<'id>, Error> {
        self.ingest_client_frame(client, input.into(), now, blocks, entropy)
    }

    /// Process an original IPC frame whose receiver can offer its backing storage.
    /// A successful PUT may move the allocation into the bounded payload pool.
    ///
    /// # Errors
    ///
    /// A refused frame remains with the receiver, and publishes no PUT intent
    /// or local delivery.
    pub fn ingest_client_frame(
        &mut self,
        client: ClientId<'id>,
        input: FrameInput<'_>,
        now: u64,
        blocks: &mut impl NetworkBlocks,
        entropy: &mut impl Entropy,
    ) -> Result<Outcome<'id>, Error> {
        self.open()?;
        self.local.client(client)?;
        let request = ipc::Request::decode(input.bytes())?;
        let ipc::Request::Put(message) = request else {
            return self.ingest_query_control(client, request, now, blocks, entropy);
        };
        let Some(put) = LocalPut::validate(message, now, self.local.limits.block_bytes, blocks)?
        else {
            return Ok(Outcome::Expired);
        };
        let intent_credit = self.limits.unrouted_put_bytes - self.unrouted.bytes();
        let intent = if message.expiration.as_micros() > now {
            Some(self.plan_intent(client, &put, now, intent_credit)?)
        } else {
            None
        };
        let cache_hash = put
            .digest()
            .filter(|_| {
                self.demultiplex(
                    RouteOptions::from_bits(message.options as u16),
                    message.key,
                    None,
                )
            })
            .copied();
        let queries = self.local.queries.len();
        let delivery = put.stage(&self.local, now, blocks)?;
        // A block at exact expiration can still answer a local query, but has
        // no lifetime left for an unrouted PUT.
        let Some(intent) = intent else {
            let delivery = delivery.prepare(
                &mut self.local.output,
                &mut self.local.queries,
                self.local.limits.seen_hashes,
            )?;
            let cached = cache_hash.and_then(|_| put.block()).is_some_and(|block| {
                if let Some(cache) = &mut self.local.external_cache {
                    cache.offer(&block);
                    false
                } else {
                    self.local
                        .cache
                        .store(&block, now, &mut self.local.payloads, None)
                }
            });
            let outcome = delivery.commit(cached);
            self.prune_ended_queries(queries);
            return Ok(outcome);
        };
        let plan = self.plan_put(
            intent.message(message.payload),
            Some(intent.info()),
            put.digest(),
            now,
            entropy,
        )?;
        plan.reserve(&mut self.pending)?;
        self.unrouted.reserve()?;
        let delivery = delivery.prepare(
            &mut self.local.output,
            &mut self.local.queries,
            self.local.limits.seen_hashes,
        )?;
        let transfer_limit = if cache_hash.is_some() {
            self.local.cache.transfer_limit(message.payload.len())
        } else {
            usize::MAX
        };
        // No retryable operation follows a successful detachment. Cache
        // placement is best effort and forwarding covers the same block.
        let mut body = self.local.payloads.prepare_suffix(
            input,
            ipc::PUT_FIXED_LEN,
            intent_credit,
            transfer_limit,
        )?;
        let cached = cache_hash.is_some_and(|hash| {
            let block = ValidatedBlock {
                reply: Reply::local(
                    &intent.key,
                    intent.kind,
                    intent.options,
                    intent.expiration,
                    (),
                ),
                hash,
            };
            if let Some(cache) = &mut self.local.external_cache {
                cache.offer_prepared(&block, &mut body, &self.local.payloads);
                false
            } else {
                self.local
                    .cache
                    .store_prepared(&block, now, &mut self.local.payloads, &mut body)
            }
        });
        let outcome = delivery.commit(cached);
        self.serial = intent.id.serial;
        let mut intent = intent.map_payload(|_| self.local.payloads.store(body));
        intent.gate = plan.commit(
            &mut self.pending,
            &mut self.local.payloads,
            &intent.payload,
            &mut self.serial,
        );
        self.unrouted.push(intent, &self.local.payloads);
        self.prune_ended_queries(queries);
        Ok(outcome)
    }

    fn ingest_query_control(
        &mut self,
        client: ClientId<'id>,
        request: ipc::Request<'_>,
        now: u64,
        blocks: &mut impl NetworkBlocks,
        entropy: &mut impl Entropy,
    ) -> Result<Outcome<'id>, Error> {
        if let ipc::Request::Get(get) = request {
            if self
                .local
                .queries
                .iter()
                .any(|q| q.client == client && q.key == *get.key && q.id == get.id)
            {
                return self.local.ingest_request(client, request, now, blocks);
            }
            let at = finite_add(now, self.limits.retry_micros)?;
            let group = self.group(get.block_type, None, blocks, entropy)?;
            let outputs = self.forward_get(
                GetQuery::local(
                    get.block_type,
                    RouteOptions::from_bits(get.options as u16),
                    get_replication(get.replication),
                    get.key,
                    get.extended_query,
                ),
                &group,
                PeerBloom::empty(),
                now,
                entropy,
            )?;
            self.pending
                .reserve_get(outputs.as_ref(), Charge::default())?;
            self.retries.reserve(1)?;
            let outcome = self.local.ingest_request(client, request, now, blocks)?;
            if let Outcome::Get(query) = outcome
                && self.local.query(query).is_some()
            {
                let jobs = self.pending.commit_get(outputs, None, &mut self.serial);
                // Newly staged jobs cannot have retired during admission.
                self.retries
                    .push(Retry { query, at, jobs }, |retry, _| retry.jobs.is_none());
            }
            return Ok(outcome);
        }
        let queries = self.local.queries.len();
        let outcome = self.local.ingest_request(client, request, now, blocks)?;
        if matches!(request, ipc::Request::MonitorStop(_)) {
            self.prune_monitor_targets();
        }
        self.prune_ended_queries(queries);
        Ok(outcome)
    }

    pub(super) fn retry_get(
        &mut self,
        now: u64,
        blocks: &mut impl NetworkBlocks,
        entropy: &mut impl Entropy,
    ) -> Result<bool, Error> {
        // A retained job holds only the retry for its own original query.
        let pending = &self.pending;
        let Some(index) = self.retries.due(now, 0, pending.get_epoch(), |retry| {
            !retry.has_pending(pending)
        }) else {
            return Ok(false);
        };
        let query = self.retries.rows()[index].query;
        let q = self.local.query(query).ok_or(Error::Stale)?;
        let mut group = self.group(q.kind, None, blocks, entropy)?;
        for hash in &q.seen {
            group.mark(hash)?;
        }
        let outputs = self.forward_get(
            GetQuery::local(
                q.kind,
                RouteOptions::from_bits(q.options as u16),
                get_replication(q.replication),
                &q.key,
                &q.xquery,
            ),
            &group,
            PeerBloom::empty(),
            now,
            entropy,
        )?;
        self.pending
            .reserve_get(outputs.as_ref(), Charge::default())?;
        let at = finite_add(now, self.limits.retry_micros)?;
        let jobs = self.pending.commit_get(outputs, None, &mut self.serial);
        *self.retries.edit(index) = Retry { query, at, jobs };
        Ok(true)
    }

    pub(super) fn next_get_wakeup(&self) -> Option<u64> {
        let pending = &self.pending;
        self.retries
            .next(pending.get_epoch(), |retry| !retry.has_pending(pending))
    }

    pub(super) fn prune_ended_queries(&mut self, previous_count: usize) {
        if self.local.queries.len() == previous_count {
            return;
        }
        let mut retired = false;
        self.retries.retain(|retry| {
            let live = self.local.query(retry.query).is_some();
            if !live && let Some(jobs) = retry.jobs {
                retired |= self.pending.retire_span(jobs);
            }
            live
        });
        if retired {
            self.prune_unissued();
        }
    }
}
