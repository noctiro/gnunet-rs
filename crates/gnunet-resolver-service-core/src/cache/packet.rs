//! Prepare incoming rows and their local result without touching existing pins or LRU.

use super::{
    Cache, CacheRecord, NameRef, PacketAdmission, RecordMeta, bounded_text,
    index::{BucketId, LookupProbe, PacketIndex, PacketTarget},
    lookup::{record_matches, type_matches},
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

#[derive(Clone, Copy)]
pub(crate) struct PacketLookup {
    pub(crate) name: BlobId,
    pub(crate) desired: u16,
    pub(crate) now: AbsoluteTime,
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
    lookup: PacketLookup,
    answer: Answer,
}

impl PacketDelta<'_, '_> {
    pub(crate) fn name(&self) -> Result<&[u8], Error> {
        self.pool.view().get(self.lookup.name)
    }

    pub(crate) fn rows(
        &self,
        mut emit: impl FnMut(RecordMeta, &BytePool<'_>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let pool = self.pool.view();
        let records = match self.answer {
            Answer::Host(row) => {
                if type_matches(row.kind, self.lookup.desired) {
                    emit(row.scoped(pool), pool)?;
                }
                return Ok(());
            }
            Answer::Miss => return Ok(()),
            Answer::Appended => self.index.appended(),
            Answer::Existing(bucket) => self.index.records(bucket)?,
        };
        let name = NameRef::Stored(self.lookup.name);
        for record in records {
            let row = record?;
            if record_matches(row, name, self.lookup.desired, pool)? {
                emit(row.scoped(pool), pool)?;
            }
        }
        Ok(())
    }

    pub(crate) fn continue_query(self) -> Result<(), Error> {
        self.publish(None, core::iter::empty(), [])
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
        self.publish(promote, replies, names)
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

impl<'storage> Cache<'storage> {
    pub(crate) fn prepare_packet(
        &mut self,
        packet: Packet<'_, '_>,
        admission: PacketAdmission,
        lookup: PacketLookup,
        idna: &impl Idna,
        work: &mut [u8],
    ) -> Result<Option<PacketDelta<'_, 'storage>>, Error> {
        let count = packet.answers.len() + packet.authority.len() + packet.additional.len();
        let key = self.pool.scope().key(lookup.name)?;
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
        let target = plan.target;
        let answer = if let Some(row) = self.host(NameRef::Stored(lookup.name))? {
            Answer::Host(row)
        } else {
            if incoming.clone().any(|row| row.expiration < lookup.now) {
                return Ok(None);
            }
            let answer = match target {
                PacketTarget::New(_) => Answer::Appended,
                _ => match self.dynamic.probe_packet(
                    &self.pool,
                    self.pool.get_key(key)?,
                    lookup.now.as_micros(),
                    plan,
                )? {
                    LookupProbe::Found(id) => Answer::Existing(id),
                    LookupProbe::Miss => Answer::Miss,
                    LookupProbe::ExpiryDue => return Ok(None),
                },
            };
            // A possible alias continuation requires a wider transaction. Decide
            // this before consulting IDNA or drawing the next question ID.
            if lookup.desired != Type::CNAME.0 {
                let appends_to_answer = match (&answer, target) {
                    (Answer::Appended, _) => true,
                    (Answer::Existing(id), PacketTarget::Existing(target)) => *id == target,
                    _ => false,
                };
                if appends_to_answer && incoming.clone().any(|row| row.kind == Type::CNAME) {
                    return Ok(None);
                }
                if let Answer::Existing(id) = answer {
                    for row in self.dynamic.records(id)? {
                        if row?.kind == Type::CNAME.0 {
                            return Ok(None);
                        }
                    }
                }
            }
            answer
        };
        self.dynamic.check_victims(&self.pool, plan)?;
        let mut index = self.dynamic.append_packet(plan, count)?;
        let mut pool = self.pool.append();
        for record in incoming {
            index.prepend(project(&mut pool, self.limits, record, idna, work)?)?;
        }
        Ok(Some(PacketDelta {
            pool,
            index,
            lookup,
            answer,
        }))
    }
}
