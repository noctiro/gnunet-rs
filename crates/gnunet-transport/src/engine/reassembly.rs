//! Original-message ownership, expiry and quotas for the heap engine.

use super::{Limits, slots};
use crate::{
    fragment::{Assembly, EXPIRY, Expiry},
    p2p::Fragment,
    receive_body::ReceiveBody,
};
use alloc::vec::Vec;
use core::{num::NonZeroU64, ops::Range};
use gnunet_types::{Error, MonoInstant};

#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct Key {
    // Engine peer slots are stable. DV epochs are only compared in this engine.
    peer: usize,
    id: u64,
    source: Option<NonZeroU64>,
}

struct Entry {
    key: Key,
    assembly: Assembly,
    expires: u64,
    native_expiry: Option<Expiry>,
}

impl Entry {
    fn finish(self) -> Complete {
        Complete {
            body: self.assembly.into_body(),
            expiry: Expiry::monotonic(self.expires),
            native_expiry: self.native_expiry,
        }
    }
}

pub(super) struct Input<'a> {
    pub(super) peer: usize,
    pub(super) source: Option<NonZeroU64>,
    pub(super) now: MonoInstant,
    pub(super) native_expiry: Option<Expiry>,
    pub(super) fragment: Fragment<'a>,
}

impl Input<'_> {
    fn key(&self) -> Key {
        Key {
            peer: self.peer,
            id: u64::from_ne_bytes(self.fragment.message_id),
            source: self.source,
        }
    }
}

pub(super) struct Complete {
    pub(super) body: ReceiveBody,
    pub(super) expiry: Expiry,
    pub(super) native_expiry: Option<Expiry>,
}

pub(super) struct Assemblies {
    // Sorted by key so both repeats and per-peer admission need no full scan.
    rows: Vec<Entry>,
    bytes: usize,
    // Lower bound; retiring a row may cause an early scan.
    scan_at: u64,
}

impl Assemblies {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        slots::check_limit::<Entry>(limit)?;
        Ok(Self {
            rows: Vec::new(),
            bytes: 0,
            scan_at: u64::MAX,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) const fn bytes(&self) -> usize {
        self.bytes
    }

    #[inline]
    pub(super) fn receive(
        &mut self,
        input: Input<'_>,
        limits: &Limits,
        buffered_other: usize,
    ) -> Result<Option<Complete>, Error> {
        self.expire(input.now);
        let key = input.key();
        let index = match self.rows.binary_search_by(|row| row.key.cmp(&key)) {
            Ok(index) => {
                let entry = &mut self.rows[index];
                let complete = entry.assembly.insert(input.fragment)?;
                if let Some(original) = input.native_expiry {
                    entry.native_expiry = Some(
                        entry
                            .native_expiry
                            .map_or(original, |old| old.tighten(original)),
                    );
                }
                if !complete {
                    return Ok(None);
                }
                let entry = self.rows.remove(index);
                self.bytes -= entry.assembly.charge();
                self.release_idle();
                return Ok(Some(entry.finish()));
            }
            Err(index) => index,
        };
        self.admit(index, key, input, limits, buffered_other)
    }

    fn admit(
        &mut self,
        index: usize,
        key: Key,
        input: Input<'_>,
        limits: &Limits,
        buffered_other: usize,
    ) -> Result<Option<Complete>, Error> {
        let Input {
            now,
            native_expiry,
            fragment,
            ..
        } = input;
        if self.len() >= limits.assemblies
            || self.peer_rows(key.peer).len() >= limits.assemblies_per_peer
        {
            return Err(Error::TooLarge);
        }
        let charge = Assembly::charge_for(fragment.total)?;
        let charged = self.bytes.checked_add(charge).ok_or(Error::Overflow)?;
        if buffered_other.checked_add(charged).ok_or(Error::Overflow)? > limits.bytes {
            return Err(Error::TooLarge);
        }

        let expires = now.0.saturating_add(EXPIRY);
        // A complete first fragment still needs admission, but no bitmap slot.
        if fragment.offset == 0 && fragment.body.len() == usize::from(fragment.total) {
            return Ok(Some(Complete {
                body: ReceiveBody::copy_from(fragment.body)?,
                expiry: Expiry::monotonic(expires),
                native_expiry,
            }));
        }

        slots::reserve_vec(&mut self.rows, limits.assemblies)?;
        let mut assembly = Assembly::new(fragment.total)?;
        assembly.insert(fragment)?;
        self.rows.insert(
            index,
            Entry {
                key,
                assembly,
                expires,
                native_expiry,
            },
        );
        self.bytes = charged;
        self.scan_at = self.scan_at.min(expires);
        Ok(None)
    }

    pub(super) fn expire(&mut self, now: MonoInstant) {
        if self.scan_at == u64::MAX || now.0 < self.scan_at {
            return;
        }
        let mut next = u64::MAX;
        self.retain(|row| {
            let keep = row.expires == u64::MAX || now.0 < row.expires;
            if keep {
                next = next.min(row.expires);
            }
            keep
        });
        self.scan_at = next;
    }

    pub(super) fn discard_peer(&mut self, peer: usize) {
        let range = self.peer_rows(peer);
        if !range.is_empty() {
            self.bytes -= self
                .rows
                .drain(range)
                .map(|entry| entry.assembly.charge())
                .sum::<usize>();
            self.release_idle();
        }
    }

    pub(super) fn discard_source(&mut self, epoch: NonZeroU64) {
        self.retain(|row| row.key.source != Some(epoch));
    }

    fn peer_rows(&self, peer: usize) -> Range<usize> {
        let first = self.rows.partition_point(|row| row.key.peer < peer);
        let count = self.rows[first..].partition_point(|row| row.key.peer == peer);
        first..first + count
    }

    fn retain(&mut self, mut keep: impl FnMut(&Entry) -> bool) {
        self.rows.retain(|row| {
            if keep(row) {
                true
            } else {
                self.bytes -= row.assembly.charge();
                false
            }
        });
        self.release_idle();
    }

    fn release_idle(&mut self) {
        if self.is_empty() {
            self.scan_at = u64::MAX;
            if self.rows.capacity() > slots::INITIAL_RESERVATION {
                slots::release_empty(&mut self.rows);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Assert partitioning and count and byte admission"
    )]
    fn identical_ids_have_independent_peers_and_source_epochs() -> Result<(), Error> {
        let limits = Limits {
            assemblies: 4,
            assemblies_per_peer: 2,
            ..Limits::default()
        };
        let mut assemblies = Assemblies::new(limits.assemblies)?;
        let epoch = Some(NonZeroU64::MIN);
        let head = Fragment {
            offset: 0,
            total: 8,
            ack: [0; 16],
            message_id: [3; 8],
            body: &[0, 8, 0, 64],
        };
        let tail = Fragment {
            offset: 4,
            body: b"tail",
            ..head
        };
        let feed = |table: &mut Assemblies, peer, source, fragment| {
            table.receive(
                Input {
                    peer,
                    source,
                    now: MonoInstant(100),
                    native_expiry: None,
                    fragment,
                },
                &limits,
                limits.bytes - 27,
            )
        };

        for (peer, source) in [(7, epoch), (2, None), (7, None)] {
            assert!(feed(&mut assemblies, peer, source, head)?.is_none());
        }
        assert!(matches!(
            assemblies.receive(
                Input {
                    peer: 7,
                    source: None,
                    now: MonoInstant(100),
                    native_expiry: None,
                    fragment: Fragment {
                        message_id: [4; 8],
                        ..head
                    },
                },
                &limits,
                0,
            ),
            Err(Error::TooLarge)
        ));
        assert!(matches!(
            feed(&mut assemblies, 5, None, head),
            Err(Error::TooLarge)
        ));
        assemblies.discard_source(NonZeroU64::MIN);
        assert_eq!((assemblies.len(), assemblies.bytes()), (2, 18));
        assert!(feed(&mut assemblies, 7, None, tail)?.is_some());
        assert!(feed(&mut assemblies, 7, epoch, tail)?.is_none());
        assemblies.discard_peer(2);
        assert_eq!((assemblies.len(), assemblies.bytes()), (1, 9));
        assert!(feed(&mut assemblies, 7, epoch, head)?.is_some());
        assert_eq!((assemblies.len(), assemblies.bytes()), (0, 0));
        Ok(())
    }
}
