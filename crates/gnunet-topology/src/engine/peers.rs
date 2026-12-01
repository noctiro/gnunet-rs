//! Original peer rows and their identity directory.

use super::Row;
use crate::Peer;
use alloc::{rc::Rc, vec::Vec};
use core::num::NonZeroU64;
use gnunet_resources::{PackedSlot, PackedSlots, reclaim_sparse, try_reserve_bounded};
use gnunet_types::Error;

#[derive(Debug)]
struct Domain;

/// Original peer allocation, distinct across eviction and slot reuse.
#[derive(Clone, Debug)]
pub struct Node {
    domain: Rc<Domain>,
    pub(super) slot: PackedSlot,
    serial: NonZeroU64,
}

impl PartialEq for Node {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.domain, &other.domain)
            && self.slot == other.slot
            && self.serial == other.serial
    }
}

impl Eq for Node {}

impl Node {
    /// Diagnostic allocation value; cannot reconstruct authority.
    pub const fn value(&self) -> u64 {
        self.serial.get()
    }
}

pub(super) struct Peers {
    domain: Rc<Domain>,
    rows: PackedSlots<Row>,
    // Sorted by identity. The index stores only locations; the row owns the key.
    by_peer: Vec<PackedSlot>,
}

impl Peers {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            domain: Rc::new(Domain),
            rows: PackedSlots::new(limit)?,
            by_peer: Vec::new(),
        })
    }

    pub(super) fn node(&self, slot: PackedSlot, row: &Row) -> Node {
        Node {
            domain: self.domain.clone(),
            slot,
            serial: row.serial,
        }
    }

    fn position(&self, peer: Peer) -> Result<usize, usize> {
        self.by_peer
            .binary_search_by(|&slot| self.rows.get(slot).map(|row| &row.peer).cmp(&Some(&peer)))
    }

    pub(super) fn find(&self, peer: Peer) -> Option<(PackedSlot, &Row)> {
        let slot = self.by_peer[self.position(peer).ok()?];
        Some((slot, self.rows.get(slot)?))
    }

    pub(super) fn insert(&mut self, peer: Peer, serial: NonZeroU64) -> Result<Node, Error> {
        let index = self.position(peer).err().ok_or(Error::Conflict)?;
        try_reserve_bounded(&mut self.by_peer, self.rows.limit(), 1)?;
        let slot = self.rows.reserve_entry()?.insert(Row::new(peer, serial));
        self.by_peer.insert(index, slot);
        Ok(Node {
            domain: self.domain.clone(),
            slot,
            serial,
        })
    }

    pub(super) fn get(&self, slot: PackedSlot) -> Option<&Row> {
        self.rows.get(slot)
    }

    pub(super) fn get_mut(&mut self, slot: PackedSlot) -> Option<&mut Row> {
        self.rows.get_mut(slot)
    }

    pub(super) fn original(&self, node: &Node) -> Result<&Row, Error> {
        if !Rc::ptr_eq(&self.domain, &node.domain) {
            return Err(Error::Stale);
        }
        self.rows
            .get(node.slot)
            .filter(|row| row.serial == node.serial)
            .ok_or(Error::Stale)
    }

    pub(super) fn original_mut(&mut self, node: &Node) -> Result<&mut Row, Error> {
        self.original(node)?;
        self.rows.get_mut(node.slot).ok_or(Error::Stale)
    }

    pub(super) fn original_pair_mut(
        &mut self,
        first: &Node,
        second: &Node,
    ) -> Result<(&mut Row, &mut Row), Error> {
        self.original(first)?;
        self.original(second)?;
        self.rows
            .get_pair_mut(first.slot, second.slot)
            .ok_or(Error::Stale)
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &Row> {
        self.rows.values()
    }

    pub(super) fn values_mut(&mut self) -> impl Iterator<Item = &mut Row> {
        self.rows.values_mut()
    }

    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = (PackedSlot, &mut Row)> {
        self.rows.iter_mut()
    }

    pub(super) fn round(&self, from: usize) -> impl Iterator<Item = (PackedSlot, &Row)> {
        self.rows.ordered_from(from).chain(
            self.rows
                .ordered_from(0)
                .take_while(move |(slot, _)| slot.offset() < from),
        )
    }

    pub(super) fn retain_mut(&mut self, mut keep: impl FnMut(&mut Row) -> bool) {
        let mut pos = 0;
        while let Some((slot, row)) = self.rows.at_mut(pos) {
            if keep(row) {
                pos += 1;
            } else {
                self.rows.remove(slot);
            }
        }
        if self.rows.len() != self.by_peer.len() {
            if self.rows.is_empty() {
                self.by_peer = Vec::new();
            } else {
                self.by_peer.retain(|&slot| self.rows.get(slot).is_some());
                self.rows.reclaim_sparse_capacity();
                reclaim_sparse(&mut self.by_peer);
            }
        }
    }
}
