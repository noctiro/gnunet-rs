//! Bounded volatile DHT cache shared by local IPC and peer lookups.

mod entries;

use super::{
    CacheLookup, Entry, Limits, ValidatedBlock,
    payloads::{Payload, Payloads, PreparedPayload},
};
use crate::routing;
use alloc::vec::Vec;
use core::{
    num::NonZeroUsize,
    ops::{ControlFlow, Range},
};
use entries::{Entries, Slot};
use gnunet_resources::{reclaim_sparse_above, try_reserve_bounded};
use gnunet_types::Error;

/// Number of proximity buckets used to rank volatile cache entries for eviction.
/// Clamp the common-prefix bit count to one less than this value.
pub const CACHE_PROXIMITY_BUCKETS: usize = 24;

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
    Insert {
        body: Reservation<'a>,
        serial: u64,
        group: Range<usize>,
    },
    Refresh {
        slot: Slot,
        position: usize,
    },
}

enum Victims {
    One(Slot),
    Batch,
}

pub(super) struct Cache {
    entries: Entries,
    eviction: Vec<Slot>,
    used: Charge,
    quota: Charge,
    approximate_keys: NonZeroUsize,
    serial: u64,
}

impl Cache {
    pub(super) fn new(limits: Limits) -> Result<Self, Error> {
        let approximate_keys =
            NonZeroUsize::new(limits.approximate_keys).ok_or(Error::InvalidInput)?;
        Ok(Self {
            entries: Entries::new(limits.cache_records)?,
            eviction: Vec::new(),
            used: Charge::default(),
            quota: Charge {
                records: limits.cache_records,
                payload: limits.cache_bytes,
                path: 0,
            },
            approximate_keys,
            serial: 0,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.entries.len()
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
        self.entries.set_anchor(*key);
        self.quota.path = path_limit;
    }

    pub(super) fn rotate_identity(&mut self, key: &[u8; 64]) {
        self.entries.set_anchor(*key);
        // The old last signature named the previous identity as its successor.
        self.entries.truncate_paths();
        self.used.path = 0;
    }

    pub(super) fn expire(&mut self, now: u64, pool: &mut Payloads) {
        if !self.entries.expire(now, |entry| {
            self.used = self.used.minus(Charge::of(&entry, pool));
            pool.release(entry.payload);
        }) {
            return;
        }
        if self.used.records == 0 {
            self.clear(pool);
        } else {
            self.reclaim_after_removal();
        }
    }

    fn reclaim_after_removal(&mut self) {
        self.entries.reclaim_sparse_capacity();
        reclaim_sparse_above(&mut self.eviction, self.entries.len() * 2);
    }

    pub(super) fn clear(&mut self, pool: &mut Payloads) {
        self.entries.clear(|entry| pool.release(entry.payload));
        self.eviction = Vec::new();
        self.used = Charge::default();
        self.serial = 0;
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
        let reply = &block.reply;
        let payload = source.bytes(pool);
        let (start, group) = self.entries.group(reply.key);
        let existing = group.iter().enumerate().find_map(|(offset, &slot)| {
            let old = &self.entries.get(slot)?.entry;
            (old.kind == reply.kind
                && old.hash == block.hash
                && pool.bytes(&old.payload) == payload)
                .then_some((slot, old, start + offset))
        });
        if existing.is_some_and(|(_, entry, _)| entry.expiration >= reply.expiration) {
            return true;
        }
        let original_charge =
            existing.map_or(Charge::default(), |(_, entry, _)| Charge::of(entry, pool));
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
        let admission = if let Some((slot, _, position)) = existing {
            Admission::Refresh { slot, position }
        } else {
            let Some(serial) = self.serial.checked_add(1) else {
                return false;
            };
            let Ok(body) = source.prepare(pool) else {
                return false;
            };
            Admission::Insert {
                body,
                serial,
                group: start..start + group.len(),
            }
        };
        let charge = Charge {
            records: 1,
            payload: match &admission {
                Admission::Insert { body, .. } => body.capacity(pool),
                Admission::Refresh { .. } => original_charge.payload,
            },
            path: path.capacity(),
        };
        if !charge.fits(self.quota) {
            return false;
        }
        let Some(mut after) = self.used.minus(original_charge).plus(charge) else {
            return false;
        };
        let victims = if after.fits(self.quota) {
            None
        } else {
            let incoming = self.entries.priority(reply.key, reply.expiration, now);
            let Some((planned, victims)) =
                self.plan_eviction(after, existing.map(|(slot, ..)| slot), incoming, now, pool)
            else {
                self.eviction.clear();
                return false;
            };
            after = planned;
            Some(victims)
        };
        let slots = match &victims {
            None => &[],
            Some(Victims::One(slot)) => core::slice::from_ref(slot),
            Some(Victims::Batch) => &self.eviction,
        };
        let committed = self.entries.commit(admission, slots, block, path, pool);
        self.eviction.clear();
        let Ok(serial) = committed else {
            return false;
        };
        if let Some(serial) = serial {
            self.serial = serial;
        }
        debug_assert_eq!(self.entries.len(), after.records);
        self.used = after;
        if victims.is_some() {
            self.reclaim_after_removal();
        }
        true
    }

    fn plan_eviction(
        &mut self,
        mut after: Charge,
        protected: Option<Slot>,
        incoming: Priority,
        now: u64,
        pool: &Payloads,
    ) -> Option<(Charge, Victims)> {
        let quota = self.quota;
        let eligible = |slot, entry: &Entry| {
            Some(slot) != protected && after.contributes(quota, Charge::of(entry, pool))
        };
        let slot = self.entries.first_victim(now, eligible)?;
        let entries = &self.entries;
        let victim = entries.get(slot)?;
        let rank = |stored| entries.rank(stored, now);
        // A new offer wins a tie, while retained values keep insertion order.
        if rank(victim).0 > incoming {
            return None;
        }
        let with_one = after.minus(Charge::of(&victim.entry, pool));
        if with_one.fits(quota) {
            return Some((with_one, Victims::One(slot)));
        }

        try_reserve_bounded(&mut self.eviction, quota.records, entries.len()).ok()?;
        self.eviction.extend(
            entries
                .iter()
                .filter_map(|(slot, stored)| eligible(slot, &stored.entry).then_some(slot)),
        );
        self.eviction
            .sort_unstable_by_key(|&slot| entries.get(slot).map(rank));
        let mut victims = 0;
        for index in 0..self.eviction.len() {
            let slot = self.eviction[index];
            let victim = entries.get(slot)?;
            let charge = Charge::of(&victim.entry, pool);
            if !after.contributes(quota, charge) {
                continue;
            }
            if rank(victim).0 > incoming {
                return None;
            }
            after = after.minus(charge);
            self.eviction[victims] = slot;
            victims += 1;
            if after.fits(quota) {
                self.eviction.truncate(victims);
                return Some((after, Victims::Batch));
            }
        }
        None
    }

    /// Visit the admitted lookup window in index order. The nearest-key limit
    /// counts keys with a live row of the requested type, regardless of how
    /// the caller's BLOCK filter treats those rows.
    pub(super) fn visit<'cache>(
        &'cache self,
        lookup: CacheLookup,
        mut visit: impl FnMut(&'cache Entry) -> Result<ControlFlow<()>, Error>,
    ) -> Result<ControlFlow<()>, Error> {
        let entries = &self.entries;
        let mut keys_left = self.approximate_keys.get();
        let mut visit_key = |slots: &[Slot]| {
            let mut matched = false;
            // The directory keeps each key in descending expiration order.
            for entry in slots
                .iter()
                .filter_map(|&slot| entries.get(slot).map(|stored| &stored.entry))
                .take_while(|entry| entry.expiration >= lookup.now)
                .filter(|entry| lookup.kind == 0 || lookup.kind == entry.kind)
            {
                matched = true;
                match visit(entry) {
                    Ok(ControlFlow::Continue(())) => {}
                    stop => return ControlFlow::Break(stop),
                }
            }
            if matched {
                keys_left -= 1;
            }
            if keys_left == 0 {
                ControlFlow::Break(Ok(ControlFlow::Continue(())))
            } else {
                ControlFlow::Continue(())
            }
        };
        let outcome = if lookup.approximate {
            entries.nearest(&lookup.key, visit_key)
        } else {
            visit_key(entries.exact(&lookup.key))
        };
        match outcome {
            ControlFlow::Break(result) => result,
            ControlFlow::Continue(()) => Ok(ControlFlow::Continue(())),
        }
    }

    #[cfg(test)]
    pub(super) fn exact_at(
        &self,
        key: &[u8; 64],
        kind: u32,
        now: u64,
    ) -> Result<alloc::vec::IntoIter<&Entry>, Error> {
        let mut rows = Vec::new();
        let _flow = self.visit(CacheLookup::exact(*key, kind, now), |entry| {
            rows.push(entry);
            Ok(ControlFlow::Continue(()))
        })?;
        Ok(rows.into_iter())
    }
}

type Priority = (bool, usize, u64);

fn priority(key: &[u8; 64], expiration: u64, anchor: Option<&[u8; 64]>, now: u64) -> Priority {
    let live = expiration >= now;
    let proximity = if live {
        let max_bucket = CACHE_PROXIMITY_BUCKETS - 1;
        anchor.map_or(0, |anchor| {
            routing::bucket(anchor, key)
                .unwrap_or(max_bucket)
                .min(max_bucket)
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
    use gnunet_wire::official::dht::{PATH_ELEMENT_LEN, Path, RouteOptions};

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
            hash: gnunet_hash::hash512(body),
        }
    }

    #[test]
    fn peer_lookup_limits_distinct_live_matching_keys_in_xor_order() -> Result<(), Error> {
        let mut cache = Cache::new(Limits {
            approximate_keys: 2,
            ..Limits::default()
        })?;
        let mut pool = Payloads::default();
        let key = |suffix| {
            let mut key = [0; 64];
            key[63] = suffix;
            key
        };
        for (suffix, body, expiration, kind) in [
            (0, 1, 20, 8),
            (7, 2, 20, 8),
            (5, 3, 10, 8),
            (5, 4, 20, 8),
            (6, 5, 20, 9),
            (4, 6, 9, 8),
        ] {
            let key = key(suffix);
            let payload = [body];
            let mut candidate = block(&key, &payload, expiration);
            candidate.reply.kind = kind;
            assert!(cache.store(&candidate, 0, &mut pool, None));
        }
        let mut found = Vec::new();
        let lookup = CacheLookup::for_peer(key(4), 8, RouteOptions::FIND_APPROXIMATE, 10);
        let flow = cache.visit(lookup, |entry| {
            found.push(pool.bytes(&entry.payload)[0]);
            Ok(ControlFlow::Continue(()))
        })?;
        assert_eq!(flow, ControlFlow::Continue(()));
        assert_eq!(found, [4, 3, 2]);
        assert_eq!(cache.eviction.capacity(), 0);
        Ok(())
    }

    #[test]
    fn directory_preserves_equal_expiry_order_across_refresh_and_eviction() -> Result<(), Error> {
        let mut cache = Cache::new(Limits {
            cache_records: 6,
            cache_bytes: 6,
            ..Limits::default()
        })?;
        let mut pool = Payloads::default();
        for (key, value, expiration) in [
            (4, 1, 10),
            (2, 2, 12),
            (4, 3, 30),
            (6, 4, 11),
            (4, 5, 20),
            (4, 6, 30),
            (4, 1, 30),
            (4, 5, 30),
            (4, 7, 30),
        ] {
            assert!(cache.store(&block(&[key; 64], &[value], expiration), 0, &mut pool, None));
        }
        let values = |cache: &Cache, pool: &Payloads| -> Result<Vec<u8>, Error> {
            Ok(cache
                .exact_at(&[4; 64], 8, 0)?
                .map(|entry| pool.bytes(&entry.payload)[0])
                .collect())
        };
        assert_eq!(values(&cache, &pool)?, [1, 3, 5, 6, 7]);
        assert!(cache.store(&block(&[4; 64], b"new", 30), 0, &mut pool, None));
        assert_eq!(values(&cache, &pool)?, [5, 6, 7, b'n']);
        assert_eq!(cache.len(), 4);
        Ok(())
    }

    #[test]
    fn refresh_keeps_the_payload_and_moves_only_its_expiration_index() -> Result<(), Error> {
        let mut cache = Cache::new(Limits::default())?;
        let mut pool = Payloads::default();
        let key = [8; 64];
        cache.quota.path = PATH_ELEMENT_LEN;
        assert!(cache.store(&block(&key, b"first", 10), 0, &mut pool, None));
        assert!(cache.store(&block(&key, b"same key", 20), 0, &mut pool, None));
        let first = cache.exact_at(&key, 8, 0)?.last().ok_or(Error::NotFound)?;
        let bytes = pool.bytes(&first.payload).as_ptr();
        let mut refreshed = block(&key, b"first", 30);
        let path = [3; PATH_ELEMENT_LEN];
        refreshed.reply.put = Path::new(&path)?;
        assert!(cache.store(&refreshed, 0, &mut pool, None));

        cache.expire(20, &mut pool);
        {
            let mut selected = cache.exact_at(&key, 8, 20)?;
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
        assert_eq!(cache.exact_at(&key, 8, 20)?.count(), 1);
        cache.expire(31, &mut pool);
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.payload_bytes(), 0);
        assert_eq!(cache.path_bytes(), 0);
        Ok(())
    }

    #[test]
    fn refresh_evicts_another_row_to_admit_its_new_path() -> Result<(), Error> {
        let mut cache = Cache::new(Limits::default())?;
        let mut pool = Payloads::default();
        cache.quota.path = PATH_ELEMENT_LEN;
        let key = [1; 64];
        let victim = [2; 64];
        let previous_path = [3; PATH_ELEMENT_LEN];
        let next_path = [4; PATH_ELEMENT_LEN];
        let mut other = block(&victim, b"other", 20);
        other.reply.put = Path::new(&previous_path)?;
        assert!(cache.store(&block(&key, b"same", 10), 0, &mut pool, None));
        assert!(cache.store(&other, 0, &mut pool, None));
        let original = cache.exact_at(&key, 8, 0)?.next().ok_or(Error::NotFound)?;
        let bytes = pool.bytes(&original.payload).as_ptr();

        let mut refreshed = block(&key, b"same", 30);
        refreshed.reply.put = Path::new(&next_path)?;
        assert!(cache.store(&refreshed, 0, &mut pool, None));

        assert_eq!(cache.len(), 1);
        assert_eq!(cache.payload_bytes(), b"same".len());
        assert_eq!(cache.path_bytes(), PATH_ELEMENT_LEN);
        assert!(cache.exact_at(&victim, 8, 0)?.next().is_none());
        let retained = cache.exact_at(&key, 8, 0)?.next().ok_or(Error::NotFound)?;
        assert_eq!(retained.expiration, 30);
        assert_eq!(retained.put_path, next_path);
        assert_eq!(pool.bytes(&retained.payload).as_ptr(), bytes);
        Ok(())
    }

    #[test]
    fn partial_expiry_reclaims_rows_and_preserves_survivors() -> Result<(), Error> {
        let mut cache = Cache::new(Limits {
            cache_records: 64,
            ..Limits::default()
        })?;
        let mut pool = Payloads::default();
        for key in 0..60 {
            assert!(cache.store(&block(&[key; 64], &[key], 1), 0, &mut pool, None));
        }
        let key = [60; 64];
        assert!(cache.store(&block(&key, b"first", 10), 0, &mut pool, None));
        assert!(cache.store(&block(&key, b"second", 10), 0, &mut pool, None));
        let rows = cache.entries.row_capacity();
        let first = cache.exact_at(&key, 8, 0)?.next().ok_or(Error::NotFound)?;
        let bytes = pool.bytes(&first.payload).as_ptr();
        assert_eq!(cache.eviction.capacity(), 0);

        cache.expire(2, &mut pool);
        assert_eq!(cache.len(), 2);
        assert!(cache.entries.row_capacity() < rows);
        assert_eq!(cache.eviction.capacity(), 0);
        assert_eq!(cache.payload_bytes(), b"firstsecond".len());
        {
            let mut selected = cache.exact_at(&key, 8, 2)?;
            let first = pool.bytes(&selected.next().ok_or(Error::NotFound)?.payload);
            assert_eq!(first, b"first");
            assert_eq!(first.as_ptr(), bytes);
            assert_eq!(
                pool.bytes(&selected.next().ok_or(Error::NotFound)?.payload),
                b"second"
            );
            assert!(selected.next().is_none());
        }

        assert!(cache.store(&block(&key, b"new", 11), 2, &mut pool, None));
        assert_eq!(
            pool.bytes(
                &cache
                    .exact_at(&key, 8, 2)?
                    .next()
                    .ok_or(Error::NotFound)?
                    .payload
            ),
            b"new"
        );
        cache.expire(12, &mut pool);
        assert_eq!(cache.entries.row_capacity(), 0);
        assert_eq!(cache.eviction.capacity(), 0);
        assert_eq!(cache.payload_bytes(), 0);
        Ok(())
    }

    #[test]
    fn live_eviction_tracks_refresh_ties_and_expiry_before_the_next_tick() -> Result<(), Error> {
        let mut pool = Payloads::default();
        let mut cache = Cache::new(Limits {
            cache_records: 3,
            ..Limits::default()
        })?;
        cache.set_routing_scope(&[0; 64], 0);
        for (key, expiration) in [(0, 10), (0x80, 100), (0x90, 100), (0xa0, 100)] {
            assert!(cache.store(&block(&[key; 64], &[key], expiration), 10, &mut pool, None));
        }
        assert!(cache.entries.exact(&[0x80; 64]).is_empty());
        assert!(cache.store(&block(&[0x90; 64], &[0x90], 120), 10, &mut pool, None));
        assert!(cache.store(&block(&[0xb0; 64], &[0xb0], 100), 10, &mut pool, None));
        assert!(cache.entries.exact(&[0xa0; 64]).is_empty());
        let next = block(&[0xc0; 64], &[0xc0], 11);
        assert!(!cache.store(&next, 10, &mut pool, None));
        assert!(cache.store(&next, 11, &mut pool, None));
        assert!(cache.entries.exact(&[0; 64]).is_empty());
        cache.expire(11, &mut pool);
        for key in [0x90, 0xb0, 0xc0] {
            assert_eq!(cache.exact_at(&[key; 64], 8, 11)?.count(), 1);
        }
        assert_eq!(cache.eviction.capacity(), 0);
        Ok(())
    }

    #[test]
    fn adopting_and_rotating_an_identity_reorders_existing_cache_rows() -> Result<(), Error> {
        let mut pool = Payloads::default();
        let mut cache = Cache::new(Limits {
            cache_records: 2,
            ..Limits::default()
        })?;
        assert!(cache.store(&block(&[0; 64], b"left", 30), 0, &mut pool, None));
        assert!(cache.store(&block(&[0x80; 64], b"right", 40), 0, &mut pool, None));
        assert!(!cache.store(&block(&[1; 64], b"older", 5), 0, &mut pool, None));
        cache.set_routing_scope(&[0; 64], 0);
        assert!(!cache.store(&block(&[0x81; 64], b"far", 35), 0, &mut pool, None));
        cache.rotate_identity(&[0x80; 64]);
        assert!(cache.store(&block(&[1; 64], b"new", 35), 0, &mut pool, None));
        assert_eq!(cache.exact_at(&[0; 64], 8, 0)?.count(), 0);
        assert_eq!(cache.exact_at(&[0x80; 64], 8, 0)?.count(), 1);
        Ok(())
    }

    #[test]
    fn batch_rollback_then_expiry_and_slot_reuse_preserve_the_oldest_tie() -> Result<(), Error> {
        let mut pool = Payloads::default();
        let mut cache = Cache::new(Limits {
            cache_records: 6,
            cache_bytes: 6,
            ..Limits::default()
        })?;
        for key in 1..=6 {
            assert!(cache.store(
                &block(&[key; 64], &[key], 10 + u64::from(key)),
                0,
                &mut pool,
                None
            ));
        }
        assert!(!cache.store(&block(&[7; 64], b"wide", 12), 0, &mut pool, None));
        assert_eq!(cache.len(), 6);
        assert!(cache.store(&block(&[7; 64], b"wide", 17), 0, &mut pool, None));
        assert_eq!(cache.len(), 3);
        cache.expire(16, &mut pool);
        assert_eq!(cache.payload_bytes(), 5);
        for key in [8, 9] {
            assert!(cache.store(&block(&[key; 64], &[key], 16), 16, &mut pool, None));
        }
        assert!(cache.entries.exact(&[6; 64]).is_empty());
        for key in [7, 8, 9] {
            assert_eq!(cache.exact_at(&[key; 64], 8, 16)?.count(), 1);
        }
        cache.expire(17, &mut pool);
        assert_eq!(cache.payload_bytes(), 4);
        assert_eq!(cache.len(), 1);
        Ok(())
    }

    #[test]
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
            assert_eq!(cache.exact_at(&[key; 64], 8, 0)?.count(), 1);
        }
        assert!(cache.store(&block(&[4; 64], b"newest", 40), 0, &mut pool, None));
        assert_eq!(cache.len(), 1);
        assert_eq!(
            pool.bytes(
                &cache
                    .exact_at(&[4; 64], 8, 0)?
                    .next()
                    .ok_or(Error::NotFound)?
                    .payload
            ),
            b"newest"
        );
        Ok(())
    }

    #[test]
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
