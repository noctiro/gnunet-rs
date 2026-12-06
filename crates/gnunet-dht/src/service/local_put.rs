//! Validation and local delivery for a PUT from an original IPC client.

use super::{
    Blocks, LocalOwner, Outcome, Query, Reply, TypeCapability, ValidatedBlock, Validity,
    output::{Prepared, Queue, Stage},
    replies::{BlockNotice, PreparedUpdates, QueryUpdates, ReplyContext},
};
use crate::routing::MAX_REPLICATION;
use alloc::vec::Vec;
use gnunet_hash::hash512;
use gnunet_types::Error;
use gnunet_wire::official::dht::{RouteOptions, ipc};

pub(super) struct LocalPut<'data> {
    message: ipc::Put<'data>,
    hash: Option<[u8; 64]>,
}

impl<'data> LocalPut<'data> {
    pub(super) fn validate(
        message: ipc::Put<'data>,
        now: u64,
        block_bytes: usize,
        blocks: &mut impl Blocks,
    ) -> Result<Option<Self>, Error> {
        // The C service rejects oversized local PUT replication before block processing.
        // ANY is a query wildcard, and a local PUT has no predecessor/path field.
        if message.replication > MAX_REPLICATION as u32 || message.block_type == 0 {
            return Err(Error::InvalidInput);
        }
        if message.options & u32::from(RouteOptions::TRUNCATED.bits()) != 0 {
            return Err(Error::Unsupported);
        }
        if message.expiration.as_micros() < now {
            return Ok(None);
        }
        if message.payload.len() > block_bytes {
            return Err(Error::Capacity);
        }
        let hash = match blocks.type_capability(message.block_type)? {
            TypeCapability::Absent => None,
            TypeCapability::Installed => {
                match blocks.validate(message.block_type, message.key, message.payload, now)? {
                    Validity::Valid => Some(hash512(message.payload)),
                    Validity::Invalid => return Err(Error::Authentication),
                    Validity::Unsupported => return Err(Error::Unsupported),
                }
            }
        };
        Ok(Some(Self { message, hash }))
    }

    pub(super) const fn request(&self) -> &ipc::Put<'data> {
        &self.message
    }

    pub(super) const fn replication(&self) -> u16 {
        self.message.replication as u16
    }

    fn reply(&self) -> Reply<'data> {
        Reply::local(
            self.message.key,
            self.message.block_type,
            self.message.options,
            self.message.expiration.as_micros(),
            self.message.payload,
        )
    }

    pub(super) const fn digest(&self) -> Option<&[u8; 64]> {
        self.hash.as_ref()
    }

    pub(super) fn block(&self) -> Option<ValidatedBlock<'data>> {
        self.hash.map(|hash| ValidatedBlock {
            reply: self.reply(),
            hash,
        })
    }

    pub(super) fn stage<'id>(
        &self,
        owner: &LocalOwner<'id>,
        now: u64,
        blocks: &mut impl Blocks,
    ) -> Result<Delivery<'id>, Error> {
        let mut stage = Stage::default();
        let notice = BlockNotice::Put {
            replication: self.message.replication,
        };
        let queries = if let Some(block) = self.block() {
            Some(owner.stage_block_replies(
                &mut stage,
                &block,
                ReplyContext {
                    query_key: block.reply.key,
                    notice: Some(notice),
                    prepared: None,
                },
                now,
                blocks,
            )?)
        } else {
            // An absent handler permits forwarding and observation, but
            // confers no authority to feed a query or the validated cache.
            owner.stage_monitor(&mut stage, notice.observation(&self.reply()))?;
            None
        };
        Ok(Delivery { stage, queries })
    }
}

pub(super) struct Delivery<'id> {
    stage: Stage<'id>,
    queries: Option<QueryUpdates>,
}

impl<'id> Delivery<'id> {
    pub(super) fn prepare<'queue>(
        self,
        output: &'queue mut Queue<'id>,
        queries: &'queue mut Vec<Query<'id>>,
        seen_limit: usize,
    ) -> Result<PreparedDelivery<'queue, 'id>, Error> {
        let output = output.prepare(self.stage)?;
        let queries = self
            .queries
            .map(|updates| updates.prepare(queries, seen_limit))
            .transpose()?;
        Ok(PreparedDelivery { output, queries })
    }
}

pub(super) struct PreparedDelivery<'queue, 'id> {
    output: Prepared<'queue, 'id>,
    queries: Option<PreparedUpdates<'queue, 'id>>,
}

impl<'id> PreparedDelivery<'_, 'id> {
    pub(super) fn commit(self, cached: bool) -> Outcome<'id> {
        let outcome = match self.queries {
            Some(updates) => {
                updates.apply();
                if cached {
                    Outcome::Cached
                } else {
                    Outcome::UncachedPut
                }
            }
            None => Outcome::OpaquePut,
        };
        self.output.commit();
        outcome
    }
}

impl<'id> LocalOwner<'id> {
    pub(super) fn put(
        &mut self,
        message: ipc::Put<'_>,
        now: u64,
        blocks: &mut impl Blocks,
    ) -> Result<Outcome<'id>, Error> {
        let Some(put) = LocalPut::validate(message, now, self.limits.block_bytes, blocks)? else {
            return Ok(Outcome::Expired);
        };
        let delivery = put.stage(self, now, blocks)?.prepare(
            &mut self.output,
            &mut self.queries,
            self.limits.seen_hashes,
        )?;
        let cached = put
            .block()
            .is_some_and(|block| match &mut self.external_cache {
                Some(cache) => {
                    cache.offer(&block);
                    false
                }
                None => self.cache.store(&block, now, &mut self.payloads, None),
            });
        Ok(delivery.commit(cached))
    }
}
