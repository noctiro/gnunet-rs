//! Exact direct queue leases and the peers they make reachable.
use super::metadata;
use crate::{Instance, Neighbour, PeerId, Protocol, Token};
use core::{num::NonZeroU64, slice::Iter};
use gnunet_transport::{ClientId, dv_bridge::DirectQueue};

// Scanning fits the default queue budget without index allocation or indirection.
const LINEAR_LIMIT: usize = 64;

/// Equality key for registered direct queue leases at one observation.
/// It conveys no queue authority and grants no source liveness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NeighbourRevision<'id> {
    newest_admission: Option<Token<'id>>,
    remaining: usize,
}

pub(super) struct Neighbours<'id> {
    instance: &'id Instance,
    rows: Vec<Neighbour<'id>>,
    index: Option<Index>,
    limit: usize,
    newest_admission: Option<Token<'id>>,
    reachability: Option<NonZeroU64>,
}

impl<'id> Neighbours<'id> {
    pub(super) fn new(instance: &'id Instance, limit: usize) -> Result<Self, Protocol> {
        Ok(Self {
            instance,
            rows: metadata::empty(limit)?,
            index: None,
            limit,
            newest_admission: None,
            reachability: Some(NonZeroU64::MIN),
        })
    }

    pub(super) fn iter(&self) -> Iter<'_, Neighbour<'id>> {
        self.rows.iter()
    }

    pub(super) fn revision(&self) -> NeighbourRevision<'id> {
        // Each attach supplies a unique lease. Until the next attach, every
        // mutation removes a row, so the remaining count cannot repeat.
        NeighbourRevision {
            newest_admission: self.newest_admission,
            remaining: self.rows.len(),
        }
    }

    pub(super) const fn reachability(&self) -> Option<NonZeroU64> {
        self.reachability
    }

    fn reachability_changed(&mut self) {
        self.reachability = self
            .reachability
            .and_then(|revision| revision.checked_add(1));
    }

    pub(super) fn first(&self, peer: PeerId) -> Option<&Neighbour<'id>> {
        let head = self.rows.first()?;
        if head.peer() == peer {
            return Some(head);
        }
        match &self.index {
            Some(index) => {
                let start = index
                    .by_peer
                    .partition_point(|&i| self.rows[i].peer() < peer);
                let &position = index.by_peer.get(start)?;
                let row = &self.rows[position];
                (row.peer() == peer).then_some(row)
            }
            None => self.rows[1..].iter().find(|row| row.peer() == peer),
        }
    }

    pub(super) fn contains(&self, neighbour: &Neighbour<'id>) -> bool {
        self.position(neighbour).is_some()
    }

    fn position(&self, neighbour: &Neighbour<'id>) -> Option<usize> {
        if !core::ptr::eq(neighbour.token.domain, self.instance) {
            return None;
        }
        match &self.index {
            Some(index) => {
                let &position = index
                    .by_queue
                    .get(index.queue_rank(&self.rows, neighbour))?;
                (&self.rows[position] == neighbour).then_some(position)
            }
            None => self.rows.iter().position(|row| row == neighbour),
        }
    }

    pub(super) fn attach(
        &mut self,
        direct: DirectQueue,
        reverse: bool,
    ) -> Result<Neighbour<'id>, Protocol> {
        let client = direct.owner();
        let queue = direct.queue();
        let conflict = match &self.index {
            Some(index) => index.has_queue(&self.rows, client, queue),
            None => self
                .rows
                .iter()
                .any(|row| row.client() == client && row.queue() == queue),
        };
        if conflict {
            return Err(Protocol::Conflict);
        }
        let newly_reachable = self.first(direct.peer()).is_none();
        metadata::reserve(&mut self.rows, self.limit)?;
        if let Some(index) = &mut self.index {
            index.reserve(self.limit)?;
        } else if self.rows.len() == LINEAR_LIMIT {
            let capacity = self.rows.capacity().min(self.limit);
            self.index = Some(Index::from_rows(&self.rows, capacity)?);
        }
        let neighbour = Neighbour {
            token: self.instance.token()?,
            direct,
            reverse,
        };
        if let Some(index) = &mut self.index {
            index.insert(&self.rows, &neighbour);
        }
        self.newest_admission = Some(neighbour.token);
        self.rows.push(neighbour.clone());
        if newly_reachable {
            self.reachability_changed();
        }
        Ok(neighbour)
    }

    /// Return whether the removed queue was its peer's last reachable lease.
    pub(super) fn detach(&mut self, neighbour: &Neighbour<'id>) -> Result<bool, Protocol> {
        let position = self.position(neighbour).ok_or(Protocol::Stale)?;
        if let Some(index) = &mut self.index {
            index.remove(&self.rows, position);
        }
        self.rows.swap_remove(position);
        let lost_peer = self.first(neighbour.peer()).is_none();
        if lost_peer {
            self.reachability_changed();
        }
        if self.rows.is_empty() {
            self.rows = Vec::new();
            self.index = None;
            self.newest_admission = None;
        }
        Ok(lost_peer)
    }
}

// Rows stay dense in traversal order. The peer index uses that order to
// break ties. Neither index copies peer IDs or retains a second queue lease.
struct Index {
    by_peer: Vec<usize>,
    by_queue: Vec<usize>,
}

impl Index {
    fn from_rows(rows: &[Neighbour<'_>], capacity: usize) -> Result<Self, Protocol> {
        let mut index = Self {
            by_peer: Vec::new(),
            by_queue: Vec::new(),
        };
        // Promotion must leave capacity for the existing rows and the new one.
        for order in [&mut index.by_peer, &mut index.by_queue] {
            order
                .try_reserve_exact(capacity)
                .map_err(|_| Protocol::Capacity)?;
            order.extend(0..rows.len());
        }
        index.by_peer.sort_unstable_by_key(|&i| (rows[i].peer(), i));
        index
            .by_queue
            .sort_unstable_by_key(|&i| queue_key(&rows[i]));
        Ok(index)
    }

    fn reserve(&mut self, limit: usize) -> Result<(), Protocol> {
        metadata::reserve(&mut self.by_peer, limit)?;
        metadata::reserve(&mut self.by_queue, limit)
    }

    fn peer_rank(&self, rows: &[Neighbour<'_>], peer: PeerId, position: usize) -> usize {
        self.by_peer
            .partition_point(|&i| (rows[i].peer(), i) < (peer, position))
    }

    fn queue_rank(&self, rows: &[Neighbour<'_>], neighbour: &Neighbour<'_>) -> usize {
        let key = queue_key(neighbour);
        self.by_queue
            .partition_point(|&i| queue_key(&rows[i]) < key)
    }

    fn has_queue(&self, rows: &[Neighbour<'_>], client: &ClientId, queue: u32) -> bool {
        let key = (client.diagnostic(), queue);
        let start = self
            .by_queue
            .partition_point(|&i| queue_group(&rows[i]) < key);
        self.by_queue[start..]
            .iter()
            .map(|&i| &rows[i])
            .take_while(|row| queue_group(row) == key)
            // A diagnostic serial can repeat across different Engines.
            .any(|row| row.client() == client)
    }

    fn insert(&mut self, rows: &[Neighbour<'_>], neighbour: &Neighbour<'_>) {
        let position = rows.len();
        let peer = self.peer_rank(rows, neighbour.peer(), position);
        let queue = self.queue_rank(rows, neighbour);
        self.by_peer.insert(peer, position);
        self.by_queue.insert(queue, position);
    }

    fn remove(&mut self, rows: &[Neighbour<'_>], position: usize) {
        let removed = &rows[position];
        let rank = self.peer_rank(rows, removed.peer(), position);
        self.by_peer.remove(rank);
        let rank = self.queue_rank(rows, removed);
        self.by_queue.remove(rank);

        // Repair both index entries for the row that will fill this slot.
        let last = rows.len() - 1;
        if position != last {
            let moved = &rows[last];
            let rank = self.queue_rank(rows, moved);
            self.by_queue[rank] = position;
            let rank = self.peer_rank(rows, moved.peer(), last);
            self.by_peer.remove(rank);
            let rank = self.peer_rank(rows, moved.peer(), position);
            self.by_peer.insert(rank, position);
        }
    }
}

fn queue_group(row: &Neighbour<'_>) -> (u64, u32) {
    (row.client().diagnostic(), row.queue())
}

fn queue_key(row: &Neighbour<'_>) -> ((u64, u32), u64) {
    (queue_group(row), row.token.serial)
}

#[cfg(test)]
mod tests;
