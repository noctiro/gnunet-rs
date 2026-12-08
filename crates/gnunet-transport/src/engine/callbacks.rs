//! Local send callbacks and the bounded history used to recognize duplicates.
use super::{ClientId, PeerId, Peers, slots};
use crate::outbound::RecordId;
use alloc::{collections::VecDeque, vec::Vec};
use core::num::NonZeroU64;
use gnunet_types::Error;

pub(super) struct Key {
    pub(super) owner: ClientId,
    // Peer slots keep their identity after a route or its owner is retired.
    pub(super) peer_slot: usize,
    pub(super) queue: u32,
    pub(super) route: u64,
    pub(super) message_id: [u8; 8],
}

impl Key {
    pub(super) fn matches_queue(
        &self,
        peers: &Peers,
        owner: &ClientId,
        peer: PeerId,
        queue: u32,
    ) -> bool {
        self.owner == *owner && self.queue == queue && peers[self.peer_slot].id() == peer
    }
}

pub(super) struct Attempt {
    pub(super) key: Key,
    pub(super) retired: bool,
    pub(super) remote_record: Option<RecordId>,
    pub(super) expires: u64,
    pub(super) bytes: usize,
}

pub(super) enum Located<'a> {
    Active(usize, &'a Attempt),
    Completed(&'a Key),
}

impl Located<'_> {
    pub(super) fn key(&self) -> &Key {
        match self {
            Self::Active(_, attempt) => &attempt.key,
            Self::Completed(key) => key,
        }
    }
}

pub(super) struct Completion {
    pub(super) route: u64,
    pub(super) retired: bool,
    pub(super) remote_record: Option<RecordId>,
    pub(super) message_id: [u8; 8],
}

pub(super) struct Callbacks {
    // Big-endian MIDs increase monotonically. A ring keeps in-order
    // completions cheap and preserves a sorted search for out-of-order ones.
    active: VecDeque<Attempt>,
    completed: History,
    active_limit: usize,
}

#[derive(Clone, Copy)]
struct Ordinal(NonZeroU64);

impl Ordinal {
    const FIRST: Self = Self(NonZeroU64::MIN);

    fn advance(self, count: usize) -> Self {
        // Each issued MID can enter history only once.
        let count = count as u64;
        debug_assert!(
            self.0.checked_add(count).is_some(),
            "completion ordinal overflow"
        );
        Self(self.0.saturating_add(count))
    }

    fn offset_from(self, first: Self) -> Option<usize> {
        usize::try_from(self.0.get().checked_sub(first.0.get())?).ok()
    }
}

struct Historical {
    key: Key,
    previous: Option<Ordinal>,
}

struct History {
    rows: VecDeque<Historical>,
    // Buckets link completions newest first. An ordinal older than the front
    // terminates its chain, so FIFO eviction needs no index update.
    by_mid: Vec<Option<Ordinal>>,
    first: Ordinal,
    limit: usize,
}

impl History {
    fn new(limit: usize) -> Result<Self, Error> {
        if limit == 0 {
            return Err(Error::InvalidInput);
        }
        slots::check_limit::<Historical>(limit)?;
        slots::check_limit::<Option<Ordinal>>(
            limit.checked_next_power_of_two().ok_or(Error::Capacity)?,
        )?;
        Ok(Self {
            rows: VecDeque::new(),
            by_mid: Vec::new(),
            first: Ordinal::FIRST,
            limit,
        })
    }

    fn reserve_for(&mut self, active: usize) -> Result<(), Error> {
        // Every admitted attempt can enter history without allocation. A
        // full history evicts the oldest completion irrespective of MID.
        let additional = active.min(self.limit - self.rows.len());
        slots::reserve_deque_many(&mut self.rows, self.limit, additional)?;
        let buckets = self.rows.capacity().min(self.limit).next_power_of_two();
        if buckets > self.by_mid.len() {
            self.by_mid
                .try_reserve_exact(buckets - self.by_mid.len())
                .map_err(|_| Error::Capacity)?;
            self.by_mid.resize(buckets, None);
            self.reindex();
        }
        Ok(())
    }

    fn bucket(len: usize, message_id: [u8; 8]) -> usize {
        debug_assert!(len.is_power_of_two());
        // MIDs are generated sequentially here. Fold in the adjacent group
        // of bits so regular skips from interleaved traffic spread as well.
        let mid = u64::from_be_bytes(message_id);
        let folded = mid ^ (mid >> len.trailing_zeros());
        (folded as usize) & (len - 1)
    }

    fn lookup(&self, message_id: [u8; 8]) -> Option<&Key> {
        if self.by_mid.is_empty() {
            return None;
        }
        let mut link = self.by_mid[Self::bucket(self.by_mid.len(), message_id)];
        while let Some(ordinal) = link {
            let row = self.rows.get(ordinal.offset_from(self.first)?)?;
            if row.key.message_id == message_id {
                return Some(&row.key);
            }
            link = row.previous;
        }
        None
    }

    fn push(&mut self, key: Key) {
        if self.rows.len() == self.limit {
            self.rows.pop_front();
            self.first = self.first.advance(1);
        }
        debug_assert!(self.rows.len() < self.rows.capacity());
        let ordinal = self.first.advance(self.rows.len());
        let bucket = Self::bucket(self.by_mid.len(), key.message_id);
        let previous = self.by_mid[bucket].replace(ordinal);
        self.rows.push_back(Historical { key, previous });
    }

    fn forget(&mut self, mut matches: impl FnMut(&Key) -> bool) {
        let before = self.rows.len();
        self.rows.retain(|row| !matches(&row.key));
        if self.rows.len() != before {
            self.first = Ordinal::FIRST;
            self.reindex();
        }
    }

    fn reindex(&mut self) {
        self.by_mid.fill(None);
        for (offset, row) in self.rows.iter_mut().enumerate() {
            let bucket = Self::bucket(self.by_mid.len(), row.key.message_id);
            row.previous = self.by_mid[bucket].replace(self.first.advance(offset));
        }
    }

    fn release_empty(&mut self) {
        if self.rows.is_empty() {
            self.rows = VecDeque::new();
            self.by_mid = Vec::new();
        }
    }
}

/// One admitted slot. The borrow protects its active and history reservations
/// until commit; dropping it leaves both ledgers unchanged apart from capacity.
pub(super) struct Reservation<'a>(&'a mut Callbacks);

impl Reservation<'_> {
    pub(super) fn commit(self, attempt: Attempt) {
        debug_assert!(
            self.0
                .active
                .back()
                .is_none_or(|last| last.key.message_id < attempt.key.message_id)
        );
        self.0.active.push_back(attempt);
    }
}

impl Callbacks {
    pub(super) fn new(active_limit: usize, history_limit: usize) -> Result<Self, Error> {
        slots::check_limit::<Attempt>(active_limit)?;
        Ok(Self {
            active: VecDeque::new(),
            completed: History::new(history_limit)?,
            active_limit,
        })
    }

    pub(super) fn reserve(&mut self, traffic_limit: usize) -> Result<Reservation<'_>, Error> {
        slots::reserve_deque(&mut self.active, traffic_limit.min(self.active_limit))?;
        self.completed.reserve_for(self.active.len() + 1)?;
        Ok(Reservation(self))
    }

    pub(super) fn room(&self, traffic_limit: usize) -> bool {
        self.active.len() < traffic_limit.min(self.active_limit)
    }

    pub(super) fn len(&self) -> usize {
        self.active.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.active.is_empty()
    }

    pub(super) fn get(&self, index: usize) -> Option<&Attempt> {
        self.active.get(index)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &Attempt> {
        self.active.iter()
    }

    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = &mut Attempt> {
        self.active.iter_mut()
    }

    fn active_index(&self, message_id: [u8; 8]) -> Option<usize> {
        if self
            .active
            .front()
            .is_some_and(|first| first.key.message_id == message_id)
        {
            return Some(0);
        }
        self.active
            .binary_search_by_key(&message_id, |a| a.key.message_id)
            .ok()
    }

    pub(super) fn active(&self, message_id: [u8; 8]) -> Option<&Attempt> {
        self.active_index(message_id).map(|i| &self.active[i])
    }

    pub(super) fn lookup(&self, message_id: [u8; 8]) -> Option<Located<'_>> {
        if let Some(i) = self.active_index(message_id) {
            return Some(Located::Active(i, &self.active[i]));
        }
        self.completed.lookup(message_id).map(Located::Completed)
    }

    pub(super) fn complete(&mut self, index: usize) -> Result<Completion, Error> {
        let attempt = self.active.remove(index).ok_or(Error::Stale)?;
        let completion = Completion {
            route: attempt.key.route,
            retired: attempt.retired,
            remote_record: attempt.remote_record,
            message_id: attempt.key.message_id,
        };
        self.completed.push(attempt.key);
        Ok(completion)
    }

    pub(super) fn remove_active(&mut self, message_id: [u8; 8]) {
        if let Some(i) = self.active_index(message_id) {
            self.active.remove(i);
        }
    }

    pub(super) fn forget(&mut self, mut matches: impl FnMut(&Key) -> bool) {
        self.active.retain(|attempt| !matches(&attempt.key));
        self.completed.forget(matches);
        self.release_idle_storage();
    }

    pub(super) fn release_idle_storage(&mut self) {
        if self.active.is_empty() {
            if self.active.capacity() > slots::INITIAL_RESERVATION {
                self.active = VecDeque::new();
            }
            // Admitted attempts already own their history reservation.
            self.completed.release_empty();
        }
    }
}
