//! Size-ordered slabs and indexes over the original immutable packets.

mod backing;

use crate::types::{PacketKind, PacketState, Reference, Serial};
use backing::Backing;
use core::{fmt, iter, num::NonZeroU32};
use gnunet_types::{
    Error,
    slot_heap::{Cell, Heap},
    slot_vacancies::{self, Vacancies},
};

type Link = Option<NonZeroU32>;

fn row(link: NonZeroU32) -> usize {
    link.get() as usize - 1
}

fn link(row: usize) -> Link {
    NonZeroU32::new(row as u32 + 1)
}

/// Only buffered peer packets join this flow's send FIFO. Its count also
/// includes packets already prepared or settled, and inbound raw IP packets.
#[derive(Clone, Copy, Default)]
pub(crate) struct FlowPackets {
    first: Link,
    last: Link,
    retained: u32,
}

impl FlowPackets {
    pub(crate) fn first_peer(self) -> Option<usize> {
        self.first.map(row)
    }

    pub(crate) const fn is_empty(self) -> bool {
        self.retained == 0
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Queue {
    Detached,
    Peer,
    Tun,
    Releasable,
}

impl Queue {
    fn of(state: &PacketState) -> Self {
        use crate::types::Outcome;
        if state.status == Outcome::Buffered {
            match state.kind {
                PacketKind::Peer(_) => Self::Peer,
                PacketKind::Tun { .. } => Self::Tun,
            }
        } else if state.releasable() {
            Self::Releasable
        } else {
            Self::Detached
        }
    }
}

/// Shared variable-sized packet slab; never replicated per flow/channel.
pub struct PacketSlot<'bytes> {
    backing: Backing<'bytes>,
    state: Option<PacketState>,
    previous: Link,
    next: Link,
    peer_next: Link,
    tun_ready: Cell,
    releasable: Cell,
    vacancy: slot_vacancies::Cell,
}

impl<'bytes> PacketSlot<'bytes> {
    /// Fresh shared packet buffer using only caller-owned backing.
    #[must_use]
    pub const fn new(bytes: &'bytes mut [u8]) -> Self {
        Self::with_backing(Backing::Borrowed(bytes))
    }

    /// An empty slot that allocates within `limit` when encoding a packet.
    /// After release, reuse backing only if its capacity fits `reuse_limit`.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub const fn lazy(limit: usize, reuse_limit: usize) -> Self {
        Self::with_backing(Backing::lazy(limit, reuse_limit))
    }

    const fn with_backing(backing: Backing<'bytes>) -> Self {
        Self {
            backing,
            state: None,
            previous: None,
            next: None,
            peer_next: None,
            tun_ready: Cell::EMPTY,
            releasable: Cell::EMPTY,
            vacancy: slot_vacancies::Cell::EMPTY,
        }
    }
}

impl fmt::Debug for PacketSlot<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacketSlot")
            .field("capacity", &self.backing.limit())
            .finish_non_exhaustive()
    }
}

pub(crate) struct PacketPool<'store, 'bytes> {
    slabs: &'store mut [PacketSlot<'bytes>],
    first: Link,
    last: Link,
    tun_ready: Heap,
    releasable: Heap,
    vacancies: Vacancies,
}

#[must_use]
pub(crate) struct Encoded {
    index: usize,
    len: u32,
}

impl<'store, 'bytes> PacketPool<'store, 'bytes> {
    pub(crate) fn new(
        slabs: &'store mut [PacketSlot<'bytes>],
        frame_limit: usize,
    ) -> Result<Self, Error> {
        if u32::try_from(slabs.len()).is_err()
            || slabs.iter().any(|slot| slot.state.is_some())
            || !slabs.iter().any(|slot| slot.backing.limit() >= frame_limit)
        {
            return Err(Error::InvalidInput);
        }
        // Only the empty descriptors move. Backing bytes stay in caller storage.
        slabs.sort_unstable_by_key(|slot| slot.backing.limit());
        let vacancies = Vacancies::new(slabs, |slot| &mut slot.vacancy);
        Ok(Self {
            slabs,
            first: None,
            last: None,
            tun_ready: Heap::default(),
            releasable: Heap::default(),
            vacancies,
        })
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.first.is_none()
    }

    /// Select the smallest available slab that can hold the whole frame.
    fn vacant(&self, len: usize) -> Result<usize, Error> {
        let start = if self.slabs[0].backing.limit() >= len {
            0
        } else {
            self.slabs
                .partition_point(|slot| slot.backing.limit() < len)
        };
        self.vacancies
            .first_at_or_after(self.slabs, start, |slot| &slot.vacancy)
            .ok_or(Error::Capacity)
    }

    /// Prepare the whole packet without occupying a slot or publishing bytes.
    pub(crate) fn encode(
        &mut self,
        len: usize,
        write: impl FnOnce(&mut [u8]) -> Result<usize, Error>,
    ) -> Result<Encoded, Error> {
        let index = self.vacant(len)?;
        let stored_len = u32::try_from(len).map_err(|_| Error::Overflow)?;
        let slot = &mut self.slabs[index];
        debug_assert!(slot.state.is_none(), "encoding needs an empty packet slab");
        let result = write(slot.backing.prepare(len)?);
        match result {
            Ok(written) if written == len => Ok(Encoded {
                index,
                len: stored_len,
            }),
            result => {
                slot.backing.recycle();
                Err(result.err().unwrap_or(Error::InvalidInput))
            }
        }
    }

    /// Retain newly encoded bytes. Attempt and outcome changes never move them.
    pub(crate) fn retain(
        &mut self,
        encoded: Encoded,
        serial: Serial,
        owner: Reference,
        kind: PacketKind,
        flow: &mut FlowPackets,
    ) -> Reference {
        let Encoded { index, len } = encoded;
        let state = PacketState::buffered(serial, owner, kind, len);
        let slot = &mut self.slabs[index];
        debug_assert!(slot.state.is_none(), "retaining needs an empty packet slab");
        debug_assert!(
            len as usize <= slot.backing.bytes().len(),
            "packet must fit its slab"
        );
        slot.state = Some(state);
        slot.previous = self.last;
        slot.next = None;
        let link = link(index);
        if let Some(previous) = self.last {
            self.slabs[row(previous)].next = link;
        } else {
            self.first = link;
        }
        self.last = link;
        flow.retained += 1;
        match Queue::of(&state) {
            Queue::Peer => {
                if let Some(tail) = flow.last {
                    self.slabs[row(tail)].peer_next = link;
                } else {
                    flow.first = link;
                }
                flow.last = link;
            }
            Queue::Tun => self.sync_heap(index, Queue::Tun),
            _ => debug_assert!(false, "newly retained packet must be buffered"),
        }
        self.vacancies
            .occupy(self.slabs, index, |slot| &mut slot.vacancy);
        Reference {
            row: index,
            serial: state.serial,
        }
    }

    pub(crate) fn release(&mut self, index: usize, flow: &mut FlowPackets) {
        let slot = &mut self.slabs[index];
        debug_assert!(
            slot.state.is_some_and(PacketState::releasable),
            "releasing needs a settled packet"
        );
        slot.state = None;
        slot.backing.recycle();
        let (previous, next) = (slot.previous.take(), slot.next.take());
        if let Some(previous) = previous {
            self.slabs[row(previous)].next = next;
        } else {
            self.first = next;
        }
        if let Some(next) = next {
            self.slabs[row(next)].previous = previous;
        } else {
            self.last = previous;
        }
        self.sync_heap(index, Queue::Releasable);
        flow.retained -= 1;
        self.vacancies
            .release(self.slabs, index, |slot| &mut slot.vacancy);
    }

    pub(crate) fn state(&self, row: usize) -> Option<&PacketState> {
        self.slabs.get(row)?.state.as_ref()
    }

    /// Admission order is retained separately. Peer retry always returns to the
    /// head, since one original prepared attempt is allowed per flow.
    pub(crate) fn update(
        &mut self,
        index: usize,
        flow: &mut FlowPackets,
        edit: impl FnOnce(&mut PacketState),
    ) -> Result<(), Error> {
        let slot = self.slabs.get_mut(index).ok_or(Error::StaleGeneration)?;
        let state = slot.state.as_mut().ok_or(Error::StaleGeneration)?;
        let previous = Queue::of(state);
        edit(state);
        let queue = Queue::of(state);
        if previous == queue {
            return Ok(());
        }
        match previous {
            Queue::Detached => {}
            Queue::Peer => {
                debug_assert_eq!(
                    flow.first,
                    link(index),
                    "only the oldest peer packet may leave the ready queue"
                );
                flow.first = slot.peer_next.take();
                if flow.first.is_none() {
                    flow.last = None;
                }
            }
            Queue::Tun | Queue::Releasable => self.sync_heap(index, previous),
        }
        match queue {
            Queue::Detached => {}
            Queue::Peer => {
                self.slabs[index].peer_next = flow.first;
                flow.first = link(index);
                if flow.last.is_none() {
                    flow.last = flow.first;
                }
            }
            Queue::Tun | Queue::Releasable => self.sync_heap(index, queue),
        }
        Ok(())
    }

    fn sync_heap(&mut self, row: usize, queue: Queue) {
        let key = |slot: &PacketSlot<'_>, _| {
            let state = slot.state.as_ref()?;
            (Queue::of(state) == queue).then_some(state.serial)
        };
        match queue {
            Queue::Tun => self
                .tun_ready
                .update(self.slabs, row, |slot| &mut slot.tun_ready, key),
            Queue::Releasable => {
                self.releasable
                    .update(self.slabs, row, |slot| &mut slot.releasable, key)
            }
            _ => debug_assert!(false, "only shared queues have heap indexes"),
        }
    }

    pub(crate) fn first_tun(&self) -> Option<(usize, &PacketState)> {
        let row = self.tun_ready.first(self.slabs, |slot| &slot.tun_ready)?;
        Some((row, self.state(row)?))
    }

    pub(crate) fn first_releasable(
        &self,
        mut allow: impl FnMut(usize, &PacketState) -> bool,
    ) -> Option<(usize, &PacketState)> {
        let mut first: Option<(usize, &PacketState)> = None;
        self.releasable.visit(
            self.slabs,
            |slot| &slot.releasable,
            |row| {
                let Some(state) = self.state(row) else {
                    return false;
                };
                if first.is_some_and(|(_, best)| best.serial < state.serial) {
                    return false;
                }
                if allow(row, state) {
                    first = Some((row, state));
                    return false;
                }
                true
            },
        );
        first
    }

    pub(crate) fn bytes_mut(&mut self, row: usize) -> Option<&mut [u8]> {
        let slot = self.slabs.get_mut(row)?;
        Some(&mut slot.backing.bytes_mut()[..slot.state.as_ref()?.len as usize])
    }

    pub(crate) fn bytes(&self, row: usize) -> Option<&[u8]> {
        let slot = self.slabs.get(row)?;
        Some(&slot.backing.bytes()[..slot.state.as_ref()?.len as usize])
    }

    /// Oldest original first, including prepared and terminal receipts.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (usize, &PacketState)> {
        iter::successors(self.first, |&link| self.slabs[row(link)].next).filter_map(|link| {
            let row = row(link);
            self.state(row).map(|state| (row, state))
        })
    }

    pub(crate) fn first(&self) -> Option<usize> {
        self.first.map(row)
    }

    pub(crate) fn after(&self, index: usize) -> Option<usize> {
        self.slabs.get(index)?.next.map(row)
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::{Backing, FlowPackets, PacketPool, PacketSlot};
    use crate::types::{Outcome, PacketKind, PeerFrame, Reference, Serial};
    use gnunet_types::Error;

    fn allocated(pool: &PacketPool<'_, '_>) -> Option<usize> {
        match &pool.slabs[0].backing {
            Backing::Lazy { bytes, .. } => Some(bytes.capacity()),
            Backing::Borrowed(_) => None,
        }
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Test assertions check actual backing across packet ownership transitions"
    )]
    fn lazy_backing_reuses_small_packets_and_releases_large_allocations() -> Result<(), Error> {
        let mut slots = [PacketSlot::lazy(4096, 256)];
        let mut pool = PacketPool::new(&mut slots, 4096)?;
        let mut flow = FlowPackets::default();
        let owner = Reference {
            row: 0,
            serial: Serial::MIN,
        };
        let kind = PacketKind::Peer(PeerFrame::Unbound { wire_family: None });
        assert_eq!(allocated(&pool), Some(0));

        let rejected = pool.encode(2048, |bytes| {
            bytes.fill(1);
            Err(Error::Malformed)
        });
        assert_eq!(rejected.err(), Some(Error::Malformed));
        assert_eq!(allocated(&pool), Some(0));
        assert!(pool.is_empty());

        let prepared = pool.encode(128, |bytes| {
            bytes.fill(2);
            Ok(bytes.len())
        })?;
        let packet = pool.retain(prepared, Serial::MIN, owner, kind, &mut flow);
        let reusable = allocated(&pool).ok_or(Error::NotReady)?;
        assert!((128..=256).contains(&reusable));
        pool.update(packet.row, &mut flow, |state| {
            state.status = Outcome::Written
        })?;
        pool.release(packet.row, &mut flow);
        assert_eq!(allocated(&pool), Some(reusable));

        let prepared = pool.encode(2048, |bytes| {
            bytes.fill(3);
            Ok(bytes.len())
        })?;
        let packet = pool.retain(prepared, Serial::MIN, owner, kind, &mut flow);
        pool.update(packet.row, &mut flow, |state| {
            state.status = Outcome::Written
        })?;
        assert_eq!(pool.bytes(packet.row), Some([3; 2048].as_slice()));
        assert!(allocated(&pool).is_some_and(|capacity| capacity >= 2048));
        pool.release(packet.row, &mut flow);
        assert_eq!(allocated(&pool), Some(0));
        Ok(())
    }
}
