//! Publish complete cache responses and keep their payloads pinned until release.

use super::{
    ClientId, State, StoredEffect, StoredPayload,
    queue::{EffectBatch, Effects},
};
use crate::{
    cache::{Hit, NameRef, ReadyLookup, RecordMeta},
    pool::{BlobId, BytePool},
};
use gnunet_client::resolver::WireId;
use gnunet_dns::{AbsoluteTime, Type};
use gnunet_types::Error;
use gnunet_wire::official::{MessageHeader, message_type};

pub(super) enum CachedRequest {
    Answered,
    Miss,
    Deferred,
}

fn row_payload(row: RecordMeta, pool: &BytePool<'_>) -> Result<(StoredPayload, BlobId), Error> {
    let (payload, id, suffix) = if matches!(Type(row.kind()), Type::CNAME | Type::PTR) {
        let id = row.target().ok_or(Error::Malformed)?;
        (StoredPayload::Hostname(id), id, 1)
    } else {
        let id = row.data();
        (StoredPayload::Raw(id), id, 0)
    };
    let size = pool
        .get(id)?
        .len()
        .checked_add(8 + suffix)
        .ok_or(Error::Overflow)?;
    MessageHeader::from_total_size(message_type::RESOLVER_RESPONSE, size)?;
    Ok((payload, id))
}

pub(super) struct Replies<'a, 'storage> {
    batch: EffectBatch<'a, 'storage>,
    client: ClientId,
    wire: WireId,
}

impl<'a, 'storage> Replies<'a, 'storage> {
    pub(super) fn new(effects: &'a mut Effects<'storage>, client: ClientId, wire: WireId) -> Self {
        Self {
            batch: effects.batch(),
            client,
            wire,
        }
    }

    fn push(&mut self, payload: StoredPayload) -> Result<(), Error> {
        self.batch.push(StoredEffect::Output {
            client: self.client,
            wire: self.wire,
            payload,
        })
    }

    pub(super) fn row(&mut self, row: RecordMeta, pool: &BytePool<'_>) -> Result<(), Error> {
        self.push(row_payload(row, pool)?.0)
    }

    pub(super) fn end(&mut self) -> Result<(), Error> {
        self.push(StoredPayload::End)
    }

    pub(super) fn pins(&self) -> impl Iterator<Item = BlobId> + Clone + '_ {
        self.batch.pending().filter_map(|effect| match effect {
            StoredEffect::Output {
                payload: StoredPayload::Raw(id) | StoredPayload::Hostname(id),
                ..
            } => Some(id),
            _ => None,
        })
    }

    pub(super) fn publish(self) {
        self.batch.publish();
    }
}

struct OutputQueue<'a, 'storage> {
    effects: &'a mut Effects<'storage>,
    client: ClientId,
    wire: WireId,
}

impl OutputQueue<'_, '_> {
    fn effect(&self, payload: StoredPayload) -> StoredEffect {
        StoredEffect::Output {
            client: self.client,
            wire: self.wire,
            payload,
        }
    }

    fn row(&mut self, row: RecordMeta, pool: &mut BytePool<'_>) -> Result<(), Error> {
        let (payload, id) = row_payload(row, pool)?;
        let effect = self.effect(payload);
        let slot = self.effects.reserve()?;
        pool.retain(id)?;
        slot.publish(effect);
        Ok(())
    }

    fn end(&mut self) -> Result<(), Error> {
        let effect = self.effect(StoredPayload::End);
        self.effects.push(effect)
    }

    fn rollback(&mut self, start: usize, pool: &mut BytePool<'_>) -> Result<(), Error> {
        while self.effects.len() > start {
            if let StoredEffect::Output {
                payload: StoredPayload::Raw(id) | StoredPayload::Hostname(id),
                ..
            } = self.effects.pop().ok_or(Error::Malformed)?
            {
                // The cache still owns its pin; this only drops the added pin.
                pool.release(id)?;
            }
        }
        Ok(())
    }
}

impl State<'_> {
    pub(super) fn cached(
        &mut self,
        client: ClientId,
        wire: WireId,
        name: NameRef<'_>,
        desired: u16,
        utc: AbsoluteTime,
    ) -> Result<Hit, Error> {
        let mut out = OutputQueue {
            effects: &mut self.effects,
            client,
            wire,
        };
        let hit = self
            .cache
            .lookup(name, desired, utc, |row, pool| out.row(row, pool))?;
        if hit == Hit::Rows {
            out.end()?;
        }
        Ok(hit)
    }

    pub(super) fn try_cached_request(
        &mut self,
        client: ClientId,
        wire: WireId,
        name: NameRef<'_>,
        desired: u16,
        utc: AbsoluteTime,
    ) -> Result<CachedRequest, Error> {
        let start = self.effects.len();
        let mut out = OutputQueue {
            effects: &mut self.effects,
            client,
            wire,
        };
        let result = (|| {
            let lookup = self
                .cache
                .ready_lookup(name, desired, utc, |row, pool| out.row(row, pool))?;
            Ok(match lookup {
                ReadyLookup::Rows(recency) => {
                    out.end()?;
                    self.cache.commit_lookup(recency)?;
                    CachedRequest::Answered
                }
                ReadyLookup::Miss => CachedRequest::Miss,
                ReadyLookup::Deferred => CachedRequest::Deferred,
            })
        })();
        if result.is_err() {
            out.rollback(start, &mut self.cache.pool)?;
        }
        result
    }
}
