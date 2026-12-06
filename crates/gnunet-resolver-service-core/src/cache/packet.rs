//! Prepare incoming rows before choosing whether to continue DNS or answer IPC.

use super::{
    Cache, CacheRecord, HostSlot, NameRef, PacketAdmission, RecordMeta, bounded_text,
    index::{BucketId, LookupProbe, PacketIndex},
    lookup::{host_record, record_matches, type_matches},
};
use crate::{
    pool::{Append, BlobId, BytePool},
    storage::Limits,
};
use gnunet_dns::{AbsoluteTime, Idna, Packet, RData, Record, Type};
use gnunet_types::Error;

/// Reserve against the upper bound before invoking IDNA. RDATA has a known
/// encoded size; converted names cannot exceed the text workspace or limit.
fn projection_bound<'packet>(
    records: impl Iterator<Item = Record<'packet>>,
    limits: Limits,
    work_bytes: usize,
) -> Option<(usize, usize)> {
    let name = work_bytes.min(limits.max_name_bytes);
    let mut bytes = 0_usize;
    let mut objects = 0_usize;
    for record in records {
        let data = record.data.encoded_len().ok()?;
        let names = 1 + usize::from(matches!(record.data, RData::Hostname(_)));
        bytes = bytes
            .checked_add(name.checked_mul(names)?)?
            .checked_add(data)?;
        objects = objects.checked_add(names + 1)?;
    }
    Some((bytes, objects))
}

pub(super) fn project(
    pool: &mut Append<'_, '_>,
    limits: Limits,
    record: Record<'_>,
    idna: &impl Idna,
    work: &mut [u8],
) -> Result<CacheRecord, Error> {
    let owner = pool.copy(bounded_text(
        record.name.native_text_in(idna, work)?,
        limits,
    )?)?;
    let len = record.data.encoded_len()?;
    if len > limits.max_record_bytes {
        return Err(Error::Capacity);
    }
    let data = pool.write(len, |out| record.data.encode(out))?;
    let target = if let RData::Hostname(name) = record.data {
        Some(pool.copy(bounded_text(name.native_text_in(idna, work)?, limits)?)?)
    } else {
        None
    };
    Ok(CacheRecord {
        owner,
        kind: record.kind.0,
        class: record.class,
        expires: record.expiration.as_micros(),
        data,
        target,
    })
}

enum Answer {
    Host(CacheRecord),
    Appended,
    Existing(BucketId),
    Miss,
}

pub(crate) struct PacketDelta<'cache, 'storage> {
    pool: Append<'cache, 'storage>,
    index: PacketIndex<'cache, 'storage>,
    hosts: &'cache [HostSlot],
    name: BlobId,
}

pub(crate) enum PacketFinish<'cache, 'storage> {
    Reply(PacketReply<'cache, 'storage>),
    Lookup(PacketDelta<'cache, 'storage>),
}

pub(crate) struct PacketReply<'cache, 'storage> {
    delta: PacketDelta<'cache, 'storage>,
    desired: u16,
    answer: Answer,
}

impl<'cache, 'storage> PacketDelta<'cache, 'storage> {
    pub(crate) fn name(&self) -> Result<&[u8], Error> {
        self.pool.view().get(self.name)
    }

    pub(crate) fn finish(
        self,
        desired: u16,
        now: AbsoluteTime,
    ) -> Result<PacketFinish<'cache, 'storage>, Error> {
        let pool = self.pool.view();
        let name = NameRef::Stored(self.name);
        let answer = if let Some(row) = host_record(self.hosts, pool, name)? {
            Answer::Host(row)
        } else {
            let now = now.as_micros();
            if self.index.appended_chain_needs_expiry(now) {
                return Ok(PacketFinish::Lookup(self));
            }
            let (answer, records) = if self.index.new_bucket() {
                (Answer::Appended, Some(self.index.appended()))
            } else {
                match self.index.probe(pool, pool.scope().key(self.name)?, now)? {
                    LookupProbe::Found(id) => (Answer::Existing(id), Some(self.index.records(id)?)),
                    LookupProbe::Miss => (Answer::Miss, None),
                    LookupProbe::ExpiryDue => return Ok(PacketFinish::Lookup(self)),
                }
            };
            if desired != Type::CNAME.0
                && let Some(records) = records
            {
                for record in records {
                    let row = record?;
                    // Like the live lookup, follow an alias only before any
                    // matching row has been found.
                    if row.kind == Type::CNAME.0 {
                        return Ok(PacketFinish::Lookup(self));
                    }
                    if record_matches(row, name, desired, pool)? {
                        break;
                    }
                }
            }
            answer
        };
        Ok(PacketFinish::Reply(PacketReply {
            delta: self,
            desired,
            answer,
        }))
    }

    pub(crate) fn publish_insert(self) -> Result<(), Error> {
        self.publish(None, core::iter::empty(), [])
    }

    /// Finish in separate storage when expiry or alias traversal can fail
    /// after insertion. The original append still rolls back on drop.
    pub(crate) fn stage(self, dest: &mut Cache<'storage>) -> Result<(), Error> {
        dest.copy_hosts(self.hosts)?;
        dest.pool.copy_from(self.pool.view())?;
        let index = self.index.copy_into(&mut dest.dynamic)?;
        PacketDelta {
            pool: dest.pool.append(),
            index,
            hosts: self.hosts,
            name: self.name,
        }
        .publish_insert()
    }

    fn publish<const N: usize>(
        mut self,
        promote: Option<BucketId>,
        replies: impl Iterator<Item = BlobId> + Clone,
        names: [Option<BlobId>; N],
    ) -> Result<(), Error> {
        let scope = self.pool.view().scope();
        let key = self.index.new_key().map(|key| scope.bind(key)).into_iter();
        let (pool, retired) = self.pool.publish_with(key.chain(replies), names, |pool| {
            self.index.publish(pool, promote)
        })?;
        self.index.reclaim(pool, retired)
    }
}

impl PacketReply<'_, '_> {
    pub(crate) fn rows(
        &self,
        mut emit: impl FnMut(RecordMeta, &BytePool<'_>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let delta = &self.delta;
        let pool = delta.pool.view();
        let records = match self.answer {
            Answer::Host(row) => {
                if type_matches(row.kind, self.desired) {
                    emit(row.scoped(pool), pool)?;
                }
                return Ok(());
            }
            Answer::Miss => return Ok(()),
            Answer::Appended => delta.index.appended(),
            Answer::Existing(bucket) => delta.index.records(bucket)?,
        };
        let name = NameRef::Stored(delta.name);
        for record in records {
            let row = record?;
            if record_matches(row, name, self.desired, pool)? {
                emit(row.scoped(pool), pool)?;
            }
        }
        Ok(())
    }

    pub(crate) fn complete(
        self,
        replies: impl Iterator<Item = BlobId> + Clone,
        names: [Option<BlobId>; 2],
    ) -> Result<(), Error> {
        let promote = match self.answer {
            Answer::Existing(id) => Some(id),
            _ => None,
        };
        self.delta.publish(promote, replies, names)
    }
}

impl<'storage> Cache<'storage> {
    pub(crate) fn prepare_packet(
        &mut self,
        packet: Packet<'_, '_>,
        admission: PacketAdmission,
        name: BlobId,
        idna: &impl Idna,
        work: &mut [u8],
    ) -> Result<Option<PacketDelta<'_, 'storage>>, Error> {
        let count = packet.answers.len() + packet.authority.len() + packet.additional.len();
        let key = self.pool.scope().key(name)?;
        let Some(plan) = self
            .dynamic
            .plan_packet(&self.pool, key, count, admission)?
        else {
            return Ok(None);
        };
        let incoming = packet
            .answers
            .iter()
            .chain(packet.authority)
            .chain(packet.additional)
            .copied();
        if plan.needs_eviction() {
            let Some((bytes, objects)) =
                projection_bound(incoming.clone(), self.limits, work.len())
            else {
                return Ok(None);
            };
            if !self.pool.fits_append(bytes, objects)? {
                return Ok(None);
            }
        }
        self.dynamic.check_victims(&self.pool, plan)?;
        let mut index = self.dynamic.append_packet(plan, count)?;
        let mut pool = self.pool.append();
        for record in incoming {
            index.prepend(project(&mut pool, self.limits, record, idna, work)?)?;
        }
        Ok(Some(PacketDelta {
            pool,
            index,
            hosts: &self.hosts.as_slice()[..self.host_count],
            name,
        }))
    }
}
