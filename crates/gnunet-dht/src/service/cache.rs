//! Bounded volatile DHT cache shared by local IPC and peer lookups.

mod entries;

use super::{
    Entry, Limits, ValidatedBlock,
    payloads::{Payload, Payloads, PreparedPayload},
    reserve_rows,
};
use crate::routing;
use alloc::vec::Vec;
use core::num::NonZeroUsize;
use entries::{Entries, Slot, Stored};
use gnunet_types::Error;
use gnunet_wire::official::dht::{PATH_ELEMENT_LEN, RouteOptions};

const PROXIMITY_BUCKETS: usize = 24;

#[derive(Clone, Copy, Default)]
struct Charge {
    records: usize,
    payload: usize,
    path: usize,
}

impl Charge {
    fn of(entry: &Entry, pool: &Payloads) -> Self {
        Self {
            records: 1,
            payload: pool.capacity(&entry.payload),
            path: entry.put_path.capacity(),
        }
    }

    fn fits(self, limit: Self) -> bool {
        self.records <= limit.records && self.payload <= limit.payload && self.path <= limit.path
    }

    fn contributes(self, limit: Self, victim: Self) -> bool {
        self.records > limit.records
            || (self.payload > limit.payload && victim.payload != 0)
            || (self.path > limit.path && victim.path != 0)
    }

    fn minus(self, charge: Self) -> Self {
        Self {
            records: self.records - charge.records,
            payload: self.payload - charge.payload,
            path: self.path - charge.path,
        }
    }

    fn plus(self, charge: Self) -> Option<Self> {
        Some(Self {
            records: self.records.checked_add(charge.records)?,
            payload: self.payload.checked_add(charge.payload)?,
            path: self.path.checked_add(charge.path)?,
        })
    }
}

enum Reservation<'a> {
    Exclusive(PreparedPayload),
    Forwarded(&'a mut PreparedPayload),
}

impl Reservation<'_> {
    fn capacity(&self, pool: &Payloads) -> usize {
        match self {
            Self::Exclusive(body) => body.capacity(pool),
            Self::Forwarded(body) => body.capacity(pool),
        }
    }

    fn commit(self, pool: &mut Payloads) -> Payload {
        match self {
            Self::Exclusive(body) => pool.store(body),
            Self::Forwarded(body) => body.share(pool),
        }
    }
}

enum Source<'a> {
    Borrowed(&'a [u8]),
    Forwarded(&'a mut PreparedPayload),
}

impl<'source> Source<'source> {
    fn bytes<'a>(&'a self, pool: &'a Payloads) -> &'a [u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Forwarded(body) => body.bytes(pool),
        }
    }

    fn prepare(self, pool: &mut Payloads) -> Result<Reservation<'source>, Error> {
        match self {
            Self::Borrowed(bytes) => pool.prepare(bytes).map(Reservation::Exclusive),
            Self::Forwarded(body) => Ok(Reservation::Forwarded(body)),
        }
    }
}

enum Admission<'a> {
    Insert { body: Reservation<'a>, serial: u64 },
    Refresh(Slot),
}

pub(super) struct Cache {
    entries: Entries,
    work: Vec<Slot>,
    used: Charge,
    quota: Charge,
    approximate_keys: NonZeroUsize,
    anchor: Option<[u8; 64]>,
    serial: u64,
    // A removed or refreshed minimum may trigger one early check. A due tick
    // recomputes the minimum while expiring rows.
    earliest: Option<u64>,
}

impl Cache {
    pub(super) fn new(limits: Limits) -> Result<Self, Error> {
        let approximate_keys =
            NonZeroUsize::new(limits.approximate_keys).ok_or(Error::InvalidInput)?;
        Entries::check_limit(limits.cache_records)?;
        Ok(Self {
            entries: Entries::default(),
            work: Vec::new(),
            used: Charge::default(),
            quota: Charge {
                records: limits.cache_records,
                payload: limits.cache_bytes,
                path: 0,
            },
            approximate_keys,
            anchor: None,
            serial: 0,
            earliest: None,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(super) fn selected(&self) -> impl Iterator<Item = &Entry> {
        self.work
            .iter()
            .filter_map(|&slot| self.entries.get(slot).map(|stored| &stored.entry))
    }

    pub(super) const fn payload_bytes(&self) -> usize {
        self.used.payload
    }

    /// Only retain ingress headroom when it cannot force an extra cache eviction.
    pub(super) const fn transfer_limit(&self, payload_len: usize) -> usize {
        if self.quota.records == 0 || payload_len > self.quota.payload {
            usize::MAX
        } else {
            self.quota.payload - self.used.payload
        }
    }

    pub(super) const fn path_bytes(&self) -> usize {
        self.used.path
    }

    pub(super) fn set_routing_scope(&mut self, key: &[u8; 64], path_limit: usize) {
        self.anchor = Some(*key);
        self.quota.path = path_limit;
    }

    pub(super) fn rotate_identity(&mut self, key: &[u8; 64]) {
        self.anchor = Some(*key);
        // The old last signature named the previous identity as its successor.
        for entry in self.entries.iter_mut() {
            if let Some(last) = entry.put_path.last_chunk::<PATH_ELEMENT_LEN>() {
                let mut predecessor = [0; 32];
                predecessor.copy_from_slice(&last[64..]);
                entry.truncated_peer = Some(predecessor);
                entry.options |= u32::from(RouteOptions::TRUNCATED.bits());
            }
            entry.put_path = Vec::new();
        }
        self.used.path = 0;
    }

    pub(super) fn expire(&mut self, now: u64, pool: &mut Payloads) {
        if self.earliest.is_none_or(|earliest| earliest >= now) {
            return;
        }
        self.work.clear();
        self.earliest = None;
        self.entries.retain(
            |entry| {
                if entry.expiration < now {
                    return false;
                }
                lower(&mut self.earliest, entry.expiration);
                true
            },
            |entry| {
                self.used = self.used.minus(Charge::of(&entry, pool));
                pool.release(entry.payload);
            },
        );
        if self.used.records == 0 {
            self.clear(pool);
        }
    }

    pub(super) fn clear(&mut self, pool: &mut Payloads) {
        self.entries.clear(|entry| pool.release(entry.payload));
        self.work = Vec::new();
        self.used = Charge::default();
        self.serial = 0;
        self.earliest = None;
    }

    /// Retain the exact validated value and path. A prepared outbound operation
    /// can share the allocation of the same incoming value at commit.
    pub(super) fn store(
        &mut self,
        block: &ValidatedBlock<'_>,
        now: u64,
        pool: &mut Payloads,
        forwarded: Option<&mut PreparedPayload>,
    ) -> bool {
        let source = match forwarded {
            Some(body) => {
                debug_assert!(body.bytes(pool) == block.reply.payload);
                Source::Forwarded(body)
            }
            None => Source::Borrowed(block.reply.payload),
        };
        self.store_from(&block.metadata(), now, pool, source)
    }

    /// The validated metadata came from the same IPC frame as the prepared body.
    pub(super) fn store_prepared(
        &mut self,
        block: &ValidatedBlock<'_, ()>,
        now: u64,
        pool: &mut Payloads,
        body: &mut PreparedPayload,
    ) -> bool {
        self.store_from(block, now, pool, Source::Forwarded(body))
    }

    fn store_from(
        &mut self,
        block: &ValidatedBlock<'_, ()>,
        now: u64,
        pool: &mut Payloads,
        source: Source<'_>,
    ) -> bool {
        self.work.clear();
        let reply = &block.reply;
        let payload = source.bytes(pool);
        let existing = self.entries.exact(reply.key).iter().find_map(|&slot| {
            let old = &self.entries.get(slot)?.entry;
            (old.kind == reply.kind
                && old.hash == block.hash
                && pool.bytes(&old.payload) == payload)
                .then_some((slot, old))
        });
        if existing.is_some_and(|(_, entry)| entry.expiration >= reply.expiration) {
            return true;
        }
        let original_charge =
            existing.map_or(Charge::default(), |(_, entry)| Charge::of(entry, pool));
        let minimum = Charge {
            records: 1,
            payload: payload.len(),
            path: reply
                .put
                .as_bytes()
                .len()
                .saturating_add(reply.get.as_bytes().len()),
        };
        if !minimum.fits(self.quota) {
            return false;
        }
        let Ok(path) = block.retain_path() else {
            return false;
        };
        let admission = if let Some((slot, _)) = existing {
            Admission::Refresh(slot)
        } else {
            let Some(serial) = self.serial.checked_add(1) else {
                return false;
            };
            let Ok(body) = source.prepare(pool) else {
                return false;
            };
            Admission::Insert { body, serial }
        };
        let charge = Charge {
            records: 1,
            payload: match &admission {
                Admission::Insert { body, .. } => body.capacity(pool),
                Admission::Refresh(_) => original_charge.payload,
            },
            path: path.capacity(),
        };
        if !charge.fits(self.quota) {
            return false;
        }
        let Some(mut after) = self.used.minus(original_charge).plus(charge) else {
            return false;
        };
        if !after.fits(self.quota) {
            let incoming = priority(reply.key, reply.expiration, self.anchor.as_ref(), now);
            let Some(planned) =
                self.plan_eviction(after, existing.map(|(slot, _)| slot), incoming, now, pool)
            else {
                return false;
            };
            after = planned;
        }
        if after.records > self.used.records
            && (self.entries.reserve(self.quota.records).is_err()
                || reserve_rows(&mut self.work, after.records, self.quota.records).is_err())
        {
            return false;
        }

        self.entries
            .remove(&self.work, |entry| pool.release(entry.payload));
        self.work.clear();
        match admission {
            Admission::Refresh(slot) => self.entries.edit(slot, |entry| {
                entry.expiration = reply.expiration;
                entry.options = reply.options;
                entry.put_path = path;
                entry.truncated_peer = reply.truncated.copied();
            }),
            Admission::Insert { body, serial } => {
                self.entries.insert(Stored {
                    entry: Entry::new(block, body.commit(pool), path),
                    serial,
                });
                self.serial = serial;
            }
        }
        self.used = after;
        lower(&mut self.earliest, reply.expiration);
        true
    }

    fn plan_eviction(
        &mut self,
        mut after: Charge,
        protected: Option<Slot>,
        incoming: Priority,
        now: u64,
        pool: &Payloads,
    ) -> Option<Charge> {
        let entries = &self.entries;
        let quota = self.quota;
        let rank = |stored: &Stored| {
            let entry = &stored.entry;
            (
                priority(&entry.key, entry.expiration, self.anchor.as_ref(), now),
                stored.serial,
            )
        };
        let candidates = || entries.iter().filter(|(slot, _)| Some(*slot) != protected);
        let (slot, victim) = candidates()
            .filter(|(_, victim)| after.contributes(quota, Charge::of(&victim.entry, pool)))
            .min_by_key(|(_, victim)| rank(victim))?;
        // A new offer wins a tie, while retained values keep insertion order.
        if rank(victim).0 > incoming {
            return None;
        }
        let with_one = after.minus(Charge::of(&victim.entry, pool));
        if with_one.fits(quota) {
            self.work.push(slot);
            return Some(with_one);
        }

        self.work.extend(candidates().map(|(slot, _)| slot));
        self.work
            .sort_unstable_by_key(|&slot| entries.get(slot).map(rank));
        let mut victims = 0;
        for index in 0..self.work.len() {
            let slot = self.work[index];
            let victim = entries.get(slot)?;
            let charge = Charge::of(&victim.entry, pool);
            if !after.contributes(quota, charge) {
                continue;
            }
            if rank(victim).0 > incoming {
                return None;
            }
            after = after.minus(charge);
            self.work[victims] = slot;
            victims += 1;
            if after.fits(quota) {
                self.work.truncate(victims);
                return Some(after);
            }
        }
        None
    }

    pub(super) fn select(&mut self, target: &[u8; 64], kind: u32, options: u32, now: u64) {
        let entries = &self.entries;
        let work = &mut self.work;
        work.clear();
        let mut keys_left = self.approximate_keys.get();
        let mut visit = |slots: &[Slot]| {
            let before = work.len();
            // The directory keeps each key in descending expiration order.
            work.extend(
                slots
                    .iter()
                    .filter_map(|&slot| entries.get(slot).map(|stored| (slot, &stored.entry)))
                    .take_while(|(_, entry)| entry.expiration >= now)
                    .filter_map(|(slot, entry)| (kind == 0 || kind == entry.kind).then_some(slot)),
            );
            if work.len() != before {
                keys_left -= 1;
            }
            keys_left != 0
        };
        if options & u32::from(RouteOptions::FIND_APPROXIMATE.bits()) == 0 {
            visit(entries.exact(target));
        } else {
            entries.nearest(target, visit);
        }
    }
}

fn lower(earliest: &mut Option<u64>, expiration: u64) {
    *earliest = Some(earliest.map_or(expiration, |old| old.min(expiration)));
}

type Priority = (bool, usize, u64);

fn priority(key: &[u8; 64], expiration: u64, anchor: Option<&[u8; 64]>, now: u64) -> Priority {
    let live = expiration >= now;
    let proximity = if live {
        anchor.map_or(0, |anchor| {
            routing::bucket(anchor, key)
                .unwrap_or(512)
                .min(PROXIMITY_BUCKETS - 1)
        })
    } else {
        0
    };
    (live, proximity, expiration)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::Reply;
    use gnunet_wire::official::dht::Path;

    fn block<'a>(key: &'a [u8; 64], body: &'a [u8], expiration: u64) -> ValidatedBlock<'a> {
        ValidatedBlock {
            reply: Reply {
                key,
                kind: 8,
                options: 0,
                expiration,
                payload: body,
                put: Path::empty(),
                get: Path::empty(),
                truncated: None,
            },
            hash: gnunet_crypto::hash512(body),
        }
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Verify payload ownership, expiry order and path replacement"
    )]
    fn refresh_keeps_the_payload_and_moves_only_its_expiration_index() -> Result<(), Error> {
        let mut cache = Cache::new(Limits::default())?;
        let mut pool = Payloads::default();
        let key = [8; 64];
        cache.quota.path = PATH_ELEMENT_LEN;
        assert!(cache.store(&block(&key, b"first", 10), 0, &mut pool, None));
        assert!(cache.store(&block(&key, b"same key", 20), 0, &mut pool, None));
        cache.select(&key, 8, 0, 0);
        let first = cache.selected().last().ok_or(Error::NotFound)?;
        let bytes = pool.bytes(&first.payload).as_ptr();
        let mut refreshed = block(&key, b"first", 30);
        let path = [3; PATH_ELEMENT_LEN];
        refreshed.reply.put = Path::new(&path)?;
        assert!(cache.store(&refreshed, 0, &mut pool, None));

        cache.expire(20, &mut pool);
        cache.select(&key, 8, 0, 20);
        {
            let mut selected = cache.selected();
            let first = selected.next().ok_or(Error::NotFound)?;
            assert_eq!(first.expiration, 30);
            assert_eq!(pool.bytes(&first.payload).as_ptr(), bytes);
            assert_eq!(first.put_path, path);
            assert_eq!(
                pool.bytes(&selected.next().ok_or(Error::NotFound)?.payload),
                b"same key"
            );
            assert!(selected.next().is_none());
        }

        cache.expire(21, &mut pool);
        cache.select(&key, 8, 0, 20);
        assert_eq!(cache.selected().count(), 1);
        cache.expire(31, &mut pool);
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.payload_bytes(), 0);
        assert_eq!(cache.path_bytes(), 0);
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Verify all-or-nothing eviction and reuse under payload pressure"
    )]
    fn insufficient_victims_do_not_remove_a_prefix_of_the_cache() -> Result<(), Error> {
        let mut pool = Payloads::default();
        let mut cache = Cache::new(Limits {
            cache_records: 4,
            cache_bytes: 9,
            ..Limits::default()
        })?;
        for (key, payload, expiry) in [(1, &b"aa"[..], 10), (2, b"bbb", 20), (3, b"cccc", 30)] {
            assert!(cache.store(&block(&[key; 64], payload, expiry), 0, &mut pool, None));
        }
        assert!(!cache.store(&block(&[4; 64], b"newest", 25), 0, &mut pool, None));
        assert_eq!(cache.len(), 3);
        assert_eq!(cache.payload_bytes(), 9);
        for key in 1..=3 {
            cache.select(&[key; 64], 8, 0, 0);
            assert_eq!(cache.selected().count(), 1);
        }
        assert!(cache.store(&block(&[4; 64], b"newest", 40), 0, &mut pool, None));
        assert_eq!(cache.len(), 1);
        cache.select(&[4; 64], 8, 0, 0);
        assert_eq!(
            pool.bytes(&cache.selected().next().ok_or(Error::NotFound)?.payload),
            b"newest"
        );
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Check the exact cache state after exhausting only its path quota"
    )]
    fn path_pressure_preserves_records_that_cannot_release_path_bytes() -> Result<(), Error> {
        let mut pool = Payloads::default();
        let mut cache = Cache::new(Limits {
            cache_records: 4,
            cache_bytes: 4,
            ..Limits::default()
        })?;
        cache.quota.path = PATH_ELEMENT_LEN;
        let path = Path::new(&[7; PATH_ELEMENT_LEN])?;
        for (key, expiration, put) in [(1, 10, Path::empty()), (2, 20, path), (3, 30, path)] {
            let block: ValidatedBlock<'_> = ValidatedBlock {
                reply: Reply {
                    key: &[key; 64],
                    kind: 13,
                    options: 0,
                    expiration,
                    payload: &[key],
                    put,
                    get: Path::empty(),
                    truncated: None,
                },
                hash: [key; 64],
            };
            assert!(cache.store(&block, 1, &mut pool, None));
        }
        assert_eq!(cache.len(), 2);
        assert!(!cache.entries.exact(&[1; 64]).is_empty());
        assert!(cache.entries.exact(&[2; 64]).is_empty());
        assert!(!cache.entries.exact(&[3; 64]).is_empty());
        assert_eq!(cache.payload_bytes(), 2);
        assert_eq!(cache.path_bytes(), PATH_ELEMENT_LEN);
        Ok(())
    }
}
