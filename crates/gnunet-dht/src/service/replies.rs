//! Stage local query replies and their matching subscription updates together.

use super::{
    Blocks, Directed, Entry, LocalOwner, Monitor, Output, OutputBytes, Query, QueryId, Reply,
    ValidatedBlock, ValidatedReply, Validity, bytes,
    output::{BlockTarget, Credit, Observation, ResultRecipient, Stage},
    payloads::{Payloads, PreparedPayload},
};
use alloc::{collections::VecDeque, vec::Vec};
use gnunet_block::{Reply as BlockReply, ReplyEvaluation};
use gnunet_resources::{reclaim_sparse, try_reserve_bounded};
use gnunet_types::Error;
use gnunet_wire::official::{
    AbsoluteTime, OwnedFrame,
    dht::{Path, RouteOptions, ipc},
};

#[derive(Clone, Copy)]
pub(super) enum Disposition {
    More,
    Last,
}

impl ValidatedBlock<'_> {
    fn evaluate(
        &self,
        query: &Query<'_>,
        now: u64,
        blocks: &mut impl Blocks,
    ) -> Result<Option<Disposition>, Error> {
        let reply = &self.reply;
        if reply.expiration < now
            || (query.kind != 0 && query.kind != reply.kind)
            || (query.options & u32::from(RouteOptions::FIND_APPROXIMATE.bits()) == 0
                && query.key != *reply.key)
            || query.seen.contains(&self.hash)
        {
            return Ok(None);
        }
        match blocks.reply(
            query.kind,
            ValidatedReply::new(
                reply.kind,
                BlockReply::new(reply.key, Some(&query.xquery), reply.payload)
                    .with_payload_hash(&self.hash),
                now,
            ),
        )? {
            ReplyEvaluation::More => Ok(Some(Disposition::More)),
            // One concrete type cannot complete an ANY subscription.
            ReplyEvaluation::Last if query.kind == 0 => Ok(Some(Disposition::More)),
            ReplyEvaluation::Last => Ok(Some(Disposition::Last)),
            ReplyEvaluation::Duplicate | ReplyEvaluation::Irrelevant => Ok(None),
            ReplyEvaluation::Unsupported => Err(Error::Unsupported),
        }
    }
}

impl<'data> Reply<'data> {
    fn message<'a>(&'a self, query: &'a Query<'_>) -> ipc::ResultMessage<'a> {
        // An opaque request ID, including zero, only correlates the original GET.
        let tracked = query.options & u32::from(RouteOptions::RECORD_ROUTE.bits()) != 0;
        ipc::ResultMessage {
            block_type: self.kind,
            options: if tracked {
                self.options
            } else {
                self.options & !u32::from(RouteOptions::TRUNCATED.bits())
            },
            put_path: if tracked { self.put } else { Path::empty() },
            get_path: if tracked { self.get } else { Path::empty() },
            id: query.id,
            expiration: AbsoluteTime::from_micros(self.expiration),
            key: &query.key,
            truncated_peer: if tracked { self.truncated } else { None },
            payload: self.payload,
        }
    }
}

fn contiguous_result<'id>(
    query: &Query<'id>,
    message: ipc::ResultMessage<'_>,
    len: usize,
) -> Result<Output<'id>, Error> {
    let mut frame = bytes(len)?;
    message.encode(&mut frame)?;
    Ok(Output::directed(Directed::reply(query), frame))
}

fn result_prefix<'id>(
    query: &Query<'id>,
    message: ipc::ResultMessage<'_>,
    len: usize,
) -> Result<BlockTarget<'id>, Error> {
    let mut prefix = bytes(len - message.payload.len())?;
    message.encode_prefix(&mut prefix)?;
    Ok(BlockTarget::Result(ResultRecipient::new(query, prefix)))
}

/// A single result benefits from splitting only when keeping its existing
/// payload avoids more copying than the extra prefix and recipient cost.
fn single_split<'id>(
    query: &Query<'id>,
    message: ipc::ResultMessage<'_>,
    len: usize,
    retained: usize,
    limit: usize,
) -> Result<Option<VecDeque<BlockTarget<'id>>>, Error> {
    let payload = message.payload.len();
    let split_cost =
        len - payload + size_of::<BlockTarget<'_>>() + size_of::<OwnedFrame>() + size_of::<usize>();
    if payload <= split_cost || retained > limit {
        return Ok(None);
    }
    let mut targets = VecDeque::new();
    targets.try_reserve_exact(1).map_err(|_| Error::Capacity)?;
    targets.push_back(result_prefix(query, message, len)?);
    Ok(Some(targets))
}

/// A monitor message about the same block, with only event-specific metadata.
#[derive(Clone, Copy)]
pub(super) enum BlockNotice {
    Put { replication: u32 },
    Result,
}

pub(super) struct ReplyContext<'data> {
    pub(super) query_key: &'data [u8; 64],
    pub(super) notice: Option<BlockNotice>,
    pub(super) prepared: Option<&'data mut PreparedPayload>,
}

impl BlockNotice {
    pub(super) fn observation<'a>(self, reply: &Reply<'a>) -> Observation<'a> {
        let expiration = AbsoluteTime::from_micros(reply.expiration);
        match self {
            Self::Put { replication } => Observation::Put(ipc::MonitorPut {
                options: reply.options,
                block_type: reply.kind,
                hop_count: 0,
                replication,
                expiration,
                key: reply.key,
                truncated_peer: reply.truncated,
                put_path: reply.put,
                payload: reply.payload,
            }),
            Self::Result => Observation::Result(ipc::MonitorResult {
                block_type: reply.kind,
                options: reply.options,
                put_path: reply.put,
                get_path: reply.get,
                expiration,
                key: reply.key,
                truncated_peer: reply.truncated,
                payload: reply.payload,
            }),
        }
    }
}

enum Recipients<'queries, 'id> {
    None,
    One {
        query: &'queries Query<'id>,
        len: usize,
    },
    Many(VecDeque<BlockTarget<'id>>),
}

/// Every prefix is derived from this one reply. A single match needs only a
/// contiguous frame; defer that allocation until we know no sharing is needed.
struct ReplyBatch<'data, 'queries, 'id> {
    reply: &'data Reply<'data>,
    available: Credit,
    recipients: Recipients<'queries, 'id>,
}

impl<'data, 'queries, 'id> ReplyBatch<'data, 'queries, 'id> {
    fn new(reply: &'data Reply<'data>, available: Credit) -> Self {
        Self {
            reply,
            available,
            recipients: Recipients::None,
        }
    }

    fn push(&mut self, query: &'queries Query<'id>) -> Result<(), Error> {
        let message = self.reply.message(query);
        let len = message.encoded_len()?;
        let mut remaining = self.available;
        remaining.take(len)?;
        match &mut self.recipients {
            Recipients::None => self.recipients = Recipients::One { query, len },
            Recipients::One {
                query: first,
                len: first_len,
            } => {
                let mut replies = VecDeque::new();
                replies.try_reserve_exact(2).map_err(|_| Error::Capacity)?;
                replies.push_back(result_prefix(first, self.reply.message(first), *first_len)?);
                replies.push_back(result_prefix(query, message, len)?);
                self.recipients = Recipients::Many(replies);
            }
            Recipients::Many(replies) => {
                replies.try_reserve(1).map_err(|_| Error::Capacity)?;
                replies.push_back(result_prefix(query, message, len)?);
            }
        }
        self.available = remaining;
        Ok(())
    }

    fn finish(
        self,
        stage: &mut Stage<'id>,
        monitors: &[Monitor<'id>],
        notice: Option<BlockNotice>,
        prepared: Option<&mut PreparedPayload>,
    ) -> Result<(), Error> {
        let notice = match notice {
            Some(notice) => notice
                .observation(self.reply)
                .plan(monitors, self.available)?,
            None => None,
        };
        let output = match (self.recipients, notice) {
            (Recipients::None, None) => return Ok(()),
            (Recipients::None, Some(notice)) => notice.encode()?.into(),
            (Recipients::One { query, len }, None) => {
                contiguous_result(query, self.reply.message(query), len)?
            }
            (Recipients::One { query, len }, Some(notice)) => {
                let mut targets = VecDeque::new();
                targets.try_reserve_exact(2).map_err(|_| Error::Capacity)?;
                targets.push_back(result_prefix(query, self.reply.message(query), len)?);
                targets.push_back(BlockTarget::Monitors(notice.encode_prefix()?));
                Self::block(targets, self.reply.payload, prepared)?
            }
            (Recipients::Many(mut targets), notice) => {
                if let Some(notice) = notice {
                    targets.try_reserve_exact(1).map_err(|_| Error::Capacity)?;
                    targets.push_back(BlockTarget::Monitors(notice.encode_prefix()?));
                }
                Self::block(targets, self.reply.payload, prepared)?
            }
        };
        stage.reserve()?;
        stage.push(output);
        Ok(())
    }

    fn block(
        targets: VecDeque<BlockTarget<'id>>,
        payload: &[u8],
        prepared: Option<&mut PreparedPayload>,
    ) -> Result<Output<'id>, Error> {
        if let Some(prepared) = prepared
            && let Some(body) = prepared.try_share_compact_output()?
        {
            debug_assert!(body.bytes() == payload, "the body comes from this reply");
            return Ok(Output::block(targets, body));
        }
        let body = OutputBytes::owned(OwnedFrame::copy_from(payload)?);
        Ok(Output::block(targets, body))
    }
}

/// Subscription effects may be published only after the whole operation is staged.
pub(super) struct QueryUpdates {
    hash: [u8; 64],
    matches: Vec<(usize, Disposition)>,
}

impl QueryUpdates {
    pub(super) fn prepare<'rows, 'id>(
        self,
        queries: &'rows mut Vec<Query<'id>>,
        seen_limit: usize,
    ) -> Result<PreparedUpdates<'rows, 'id>, Error> {
        for &(index, disposition) in &self.matches {
            if let Disposition::More = disposition {
                try_reserve_bounded(&mut queries[index].seen, seen_limit, 1)?;
            }
        }
        Ok(PreparedUpdates {
            queries,
            updates: self,
        })
    }
}

/// Retain the exact reserved subscriptions until their matching replies commit.
pub(super) struct PreparedUpdates<'rows, 'id> {
    queries: &'rows mut Vec<Query<'id>>,
    updates: QueryUpdates,
}

impl PreparedUpdates<'_, '_> {
    pub(super) fn apply(self) {
        let queries = self.queries;
        let count = queries.len();
        for (index, disposition) in self.updates.matches.into_iter().rev() {
            match disposition {
                Disposition::More => queries[index].seen.push(self.updates.hash),
                Disposition::Last => {
                    queries.remove(index);
                }
            }
        }
        if queries.len() != count {
            reclaim_sparse(queries);
        }
    }
}

impl<'id> LocalOwner<'id> {
    pub(super) fn complete_cached_reply(
        &mut self,
        token: QueryId<'id>,
        block: ValidatedBlock<'_, Vec<u8>>,
        now: u64,
        blocks: &mut impl Blocks,
    ) -> Result<(), Error> {
        let Some(index) = self.query_index(token) else {
            return Ok(());
        };
        let query = &self.queries[index];
        let borrowed = block.borrow_payload();
        let Some(disposition) = borrowed.evaluate(query, now, blocks)? else {
            return Ok(());
        };
        let mut stage = Stage::default();
        let message = borrowed.reply.message(query);
        let len = message.encoded_len()?;
        self.output_credit(&stage).check(1, len)?;
        // A database row can have spare vector capacity. Keep the compact
        // original allocation or copy its wire bytes once into a full frame.
        let frame = match single_split(
            query,
            message,
            len,
            block.reply.payload.capacity(),
            message.payload.len(),
        )? {
            Some(targets) => {
                let payload = OwnedFrame::new(block.reply.payload);
                Output::block(targets, OutputBytes::owned(payload))
            }
            None => contiguous_result(query, message, len)?,
        };
        stage.push(frame);
        let output = self.output.prepare(stage)?;
        match disposition {
            Disposition::More => {
                let seen = &mut self.queries[index].seen;
                try_reserve_bounded(seen, self.limits.seen_hashes, 1)?;
                seen.push(block.hash);
            }
            Disposition::Last => {
                self.queries.remove(index);
                reclaim_sparse(&mut self.queries);
            }
        }
        output.commit();
        Ok(())
    }

    pub(super) fn stage_block_replies(
        &self,
        stage: &mut Stage<'id>,
        block: &ValidatedBlock<'_>,
        context: ReplyContext<'_>,
        now: u64,
        blocks: &mut impl Blocks,
    ) -> Result<QueryUpdates, Error> {
        self.stage_replies(
            stage,
            &block.reply,
            &block.hash,
            context.notice,
            context.prepared,
            |query| {
                if query.key != *context.query_key {
                    return Ok(None);
                }
                block.evaluate(query, now, blocks)
            },
        )
    }

    pub(super) fn stage_opaque_replies(
        &self,
        stage: &mut Stage<'id>,
        reply: &Reply<'_>,
        hash: &[u8; 64],
        prepared: Option<&mut PreparedPayload>,
    ) -> Result<QueryUpdates, Error> {
        self.stage_replies(
            stage,
            reply,
            hash,
            Some(BlockNotice::Result),
            prepared,
            |query| {
                let matches = query.key == *reply.key
                    && (query.kind == 0 || query.kind == reply.kind)
                    && !query.seen.contains(hash);
                // Opaque data has no BLOCK verdict that can finish a query.
                Ok(matches.then_some(Disposition::More))
            },
        )
    }

    fn stage_replies(
        &self,
        stage: &mut Stage<'id>,
        reply: &Reply<'_>,
        hash: &[u8; 64],
        notice: Option<BlockNotice>,
        prepared: Option<&mut PreparedPayload>,
        mut evaluate: impl FnMut(&Query<'id>) -> Result<Option<Disposition>, Error>,
    ) -> Result<QueryUpdates, Error> {
        let mut batch = ReplyBatch::new(reply, self.output_credit(stage));
        let mut matches = Vec::new();
        for (index, query) in self.queries.iter().enumerate() {
            if let Some(disposition) = evaluate(query)? {
                batch.push(query)?;
                matches.try_reserve(1).map_err(|_| Error::Capacity)?;
                matches.push((index, disposition));
            }
        }
        batch.finish(stage, &self.monitors, notice, prepared)?;
        Ok(QueryUpdates {
            hash: *hash,
            matches,
        })
    }
}

impl Entry {
    pub(super) fn stage_local_reply<'id>(
        &self,
        pool: &mut Payloads,
        query: &Query<'id>,
        now: u64,
        blocks: &mut impl Blocks,
        stage: &mut Stage<'id>,
        credit: &mut Credit,
    ) -> Result<Option<Disposition>, Error> {
        let block = self.view(pool)?;
        let payload = block.reply.payload;
        if blocks.validate(self.kind, &self.key, payload, now)? != Validity::Valid {
            return Ok(None);
        }
        let Some(disposition) = block.evaluate(query, now, blocks)? else {
            return Ok(None);
        };
        let message = block.reply.message(query);
        let len = message.encoded_len()?;
        credit.take(len)?;
        stage.reserve()?;
        #[cfg(feature = "shared-frame")]
        {
            // A local PUT can have its own header before this payload. Do not
            // retain arbitrary receive headroom through a slow local client.
            let capacity_limit = payload.len() + ipc::PUT_FIXED_LEN;
            if let Some(targets) = single_split(
                query,
                message,
                len,
                pool.capacity(&self.payload),
                capacity_limit,
            )? {
                let body = pool.try_share(&self.payload)?;
                stage.push(Output::block(targets, body));
                return Ok(Some(disposition));
            }
        }
        stage.push(contiguous_result(query, message, len)?);
        Ok(Some(disposition))
    }
}
