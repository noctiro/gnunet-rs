//! Cache row selection and admission of responses without expiry or alias work.

use super::{
    Cache, CacheRecord, Hit, NameRef, RecordMeta,
    index::{BucketId, LookupProbe},
};
use crate::pool::{BlobId, BytePool};
use gnunet_dns::{AbsoluteTime, Type};
use gnunet_types::Error;

pub(crate) struct Recency(Option<BucketId>);

pub(crate) enum ReadyLookup {
    Rows(Recency),
    Miss,
    Deferred,
}

enum BucketAnswer {
    Rows,
    Miss,
    Alias(BlobId),
}

pub(super) fn type_matches(kind: u16, desired: u16) -> bool {
    match Type(kind) {
        Type::A | Type::AAAA => desired == kind || desired == Type::ALL.0,
        Type::CNAME | Type::PTR => desired == kind,
        _ => false,
    }
}

pub(super) fn record_matches(
    row: CacheRecord,
    name: NameRef<'_>,
    desired: u16,
    pool: &BytePool<'_>,
) -> Result<bool, Error> {
    Ok(type_matches(row.kind, desired) && pool.get_key(row.owner)? == name.bytes(pool)?)
}

impl Cache<'_> {
    pub(super) fn host(&self, name: NameRef<'_>) -> Result<Option<CacheRecord>, Error> {
        if self.host_count == 0 {
            return Ok(None);
        }
        let name = name.bytes(&self.pool)?;
        for row in self.hosts.as_slice()[..self.host_count]
            .iter()
            .rev()
            .filter_map(|slot| slot.0)
        {
            if self.pool.get_key(row.owner)? == name {
                return Ok(Some(row));
            }
        }
        Ok(None)
    }

    fn bucket_answers(
        &mut self,
        bucket: BucketId,
        name: NameRef<'_>,
        desired: u16,
        mut emit: impl FnMut(RecordMeta, &mut BytePool<'_>) -> Result<(), Error>,
    ) -> Result<BucketAnswer, Error> {
        let mut found = false;
        for record in self.dynamic.records(bucket)? {
            let row = record?;
            if row.kind == Type::CNAME.0 && desired != Type::CNAME.0 && !found {
                let target = row.target.ok_or(Error::Malformed)?;
                return Ok(BucketAnswer::Alias(self.pool.scope().bind(target)));
            }
            if record_matches(row, name, desired, &self.pool)? {
                emit(row.scoped(&self.pool), &mut self.pool)?;
                found = true;
            }
        }
        Ok(if found {
            BucketAnswer::Rows
        } else {
            BucketAnswer::Miss
        })
    }

    /// Search hosts and live cache rows in source order. The callback can retain
    /// a row's payload across eviction; `Hit::Follow` transfers one target pin.
    pub fn lookup(
        &mut self,
        name: NameRef<'_>,
        desired: u16,
        now: AbsoluteTime,
        mut emit: impl FnMut(RecordMeta, &mut BytePool<'_>) -> Result<(), Error>,
    ) -> Result<Hit, Error> {
        if let Some(host) = self.host(name)? {
            if type_matches(host.kind, desired) {
                emit(host.scoped(&self.pool), &mut self.pool)?;
                return Ok(Hit::Rows);
            }
            return Ok(Hit::Miss);
        }
        let Some(bucket) = self.dynamic.lookup(&mut self.pool, name, now.as_micros())? else {
            return Ok(Hit::Miss);
        };
        match self.bucket_answers(bucket, name, desired, emit)? {
            BucketAnswer::Rows => Ok(Hit::Rows),
            BucketAnswer::Miss => Ok(Hit::Miss),
            BucketAnswer::Alias(target) => {
                self.pool.retain(target)?;
                Ok(Hit::Follow(target))
            }
        }
    }

    pub(crate) fn ready_lookup(
        &mut self,
        name: NameRef<'_>,
        desired: u16,
        now: AbsoluteTime,
        mut emit: impl FnMut(RecordMeta, &mut BytePool<'_>) -> Result<(), Error>,
    ) -> Result<ReadyLookup, Error> {
        if let Some(host) = self.host(name)? {
            if type_matches(host.kind, desired) {
                emit(host.scoped(&self.pool), &mut self.pool)?;
                return Ok(ReadyLookup::Rows(Recency(None)));
            }
            return Ok(ReadyLookup::Miss);
        }
        let bucket =
            match self
                .dynamic
                .probe(&self.pool, name.bytes(&self.pool)?, now.as_micros())?
            {
                LookupProbe::Found(id) => id,
                LookupProbe::ExpiryDue => return Ok(ReadyLookup::Deferred),
                LookupProbe::Miss => return Ok(ReadyLookup::Miss),
            };
        Ok(match self.bucket_answers(bucket, name, desired, emit)? {
            BucketAnswer::Rows => ReadyLookup::Rows(Recency(Some(bucket))),
            // Even a miss moves an exact dynamic bucket to the front.
            BucketAnswer::Miss | BucketAnswer::Alias(_) => ReadyLookup::Deferred,
        })
    }

    pub(crate) fn commit_lookup(&mut self, Recency(bucket): Recency) -> Result<(), Error> {
        if let Some(bucket) = bucket {
            self.dynamic.promote(bucket)?;
        }
        Ok(())
    }
}
