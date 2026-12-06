//! Original peer capabilities and their ordered XOR bucket admission.

use super::{Brand, Peer, RoutingIdentity};
use crate::{
    routing::{
        BucketSlots, bucket, peer_key,
        roster::{self, Roster},
    },
    service::reserve_rows,
};
use alloc::vec::Vec;
use core::alloc::Layout;
use gnunet_types::Error;

struct PeerRow<'id> {
    token: Peer<'id>,
    identity: RoutingIdentity,
}

// A position in the current admission order, used within one owner operation.
pub(super) struct PeerIndex(usize);

pub(super) struct Peers<'id> {
    local: RoutingIdentity,
    // Original admission order is also increasing peer serial order.
    rows: Vec<PeerRow<'id>>,
    // The first bucket_size rows of each bucket, before visited filtering.
    admitted: Vec<usize>,
    brand: Brand<'id>,
    limit: usize,
    bucket_size: usize,
}

impl<'id> Peers<'id> {
    pub(super) fn new(
        local: RoutingIdentity,
        brand: Brand<'id>,
        limit: usize,
        bucket_size: usize,
    ) -> Result<Self, Error> {
        Layout::array::<PeerRow<'id>>(limit).map_err(|_| Error::Capacity)?;
        Ok(Self {
            local,
            rows: Vec::new(),
            admitted: Vec::new(),
            brand,
            limit,
            bucket_size,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn is_full(&self) -> bool {
        self.rows.len() == self.limit
    }

    pub(super) fn local(&self) -> &RoutingIdentity {
        &self.local
    }

    pub(super) fn contains_identity(&self, identity: &[u8; 32]) -> bool {
        self.identities().any(|peer| peer.public() == identity)
    }

    pub(super) fn wants_address(&self, public: &[u8; 32]) -> bool {
        public != self.local.public()
            && (self.contains_identity(public)
                || (!self.is_full() && self.bucket_has_room(&peer_key(public))))
    }

    fn bucket_has_room(&self, key: &[u8; 64]) -> bool {
        let local = self.local.key();
        bucket(local, key).is_some_and(|wanted| {
            self.rows.len() < self.bucket_size
                || self
                    .admitted()
                    .filter(|(_, key)| bucket(local, key) == Some(wanted))
                    .take(self.bucket_size)
                    .count()
                    < self.bucket_size
        })
    }

    pub(super) fn index(&self, peer: Peer<'id>) -> Result<PeerIndex, Error> {
        if peer.brand != self.brand {
            return Err(Error::InvalidInput);
        }
        let index = self
            .rows
            .binary_search_by_key(&peer.serial, |row| row.token.serial)
            .map_err(|_| Error::Stale)?;
        if self.rows[index].token != peer {
            return Err(Error::Stale);
        }
        Ok(PeerIndex(index))
    }

    pub(super) fn identity(&self, peer: Peer<'id>) -> Result<&RoutingIdentity, Error> {
        Ok(&self.rows[self.index(peer)?.0].identity)
    }

    pub(super) fn has_routing_slot(&self, peer: Peer<'id>) -> Result<bool, Error> {
        Ok(roster::marked(&self.admitted, self.index(peer)?.0))
    }

    pub(super) fn identities(&self) -> impl Iterator<Item = &RoutingIdentity> {
        self.rows.iter().map(|row| &row.identity)
    }

    pub(super) fn insert(&mut self, token: Peer<'id>, public: [u8; 32]) -> Result<(), Error> {
        let index = self.rows.len();
        let words = roster::word_len(index + 1);
        reserve_rows(&mut self.rows, index + 1, self.limit)?;
        reserve_rows(&mut self.admitted, words, roster::word_len(self.limit))?;
        let identity = RoutingIdentity::new(public);
        // A new row can take an unused slot but cannot displace an earlier row.
        let admitted = self.bucket_has_room(identity.key());
        self.rows.push(PeerRow { token, identity });
        self.admitted.resize(words, 0);
        if admitted {
            roster::mark(&mut self.admitted, index);
        }
        Ok(())
    }

    pub(super) fn remove(&mut self, index: PeerIndex) {
        self.rows.remove(index.0);
        if self.rows.is_empty() {
            self.clear();
        } else {
            self.admitted.truncate(roster::word_len(self.rows.len()));
            self.rebuild();
        }
    }

    pub(super) fn rotate(&mut self, local: RoutingIdentity) {
        self.local = local;
        self.rebuild();
    }

    fn rebuild(&mut self) {
        self.admitted.fill(0);
        let mut slots = BucketSlots::new(self.local.key(), self.bucket_size);
        for (index, row) in self.rows.iter().enumerate() {
            if slots.claim(row.identity.key()) {
                roster::mark(&mut self.admitted, index);
            }
        }
    }

    pub(super) fn clear(&mut self) {
        self.rows = Vec::new();
        self.admitted = Vec::new();
    }
}

impl<'id> Roster for Peers<'id> {
    type Origin = Peer<'id>;

    fn slots(&self) -> usize {
        self.rows.len()
    }

    fn at(&self, index: usize) -> (Self::Origin, &[u8; 64]) {
        let row = &self.rows[index];
        (row.token, row.identity.key())
    }

    fn admitted_indices(&self) -> impl Iterator<Item = usize> + '_ {
        roster::indices(&self.admitted)
    }

    fn copy_admitted(&self, words: &mut [usize]) {
        words.copy_from_slice(&self.admitted);
    }
}
