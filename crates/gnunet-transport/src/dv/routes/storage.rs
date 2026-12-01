//! Backing for stable route indices. The table owns all admission policy.
use super::{Evidence, MAX_ROUTE_PEERS};
use crate::PeerId;
use core::{
    num::{NonZeroU8, NonZeroU64},
    ops::ControlFlow,
};
use gnunet_types::{Error, MonoInstant};

#[cfg(feature = "alloc")]
mod compact;
#[cfg(feature = "alloc")]
pub(super) use compact::IndexedRows;
#[cfg(feature = "alloc")]
pub use compact::{CompactMemory, CompactStorage};

#[derive(Clone)]
pub(super) struct Lease {
    pub(super) serial: NonZeroU64,
    pub(super) until: MonoInstant,
    pub(super) evidence: Evidence,
}

#[derive(Clone, Copy)]
pub(super) struct Stored<'a> {
    pub(super) lease: &'a Lease,
    pub(super) path: &'a [PeerId],
}

impl<'a> Stored<'a> {
    pub(super) fn target(&self) -> &'a PeerId {
        &self.path[self.path.len() - 1]
    }
}

pub(super) struct Path<'a> {
    peers: &'a [PeerId],
    len: NonZeroU8,
}

impl<'a> Path<'a> {
    pub(super) fn new(local: PeerId, peers: &'a [PeerId]) -> Result<Self, Error> {
        let len = u8::try_from(peers.len())
            .ok()
            .and_then(NonZeroU8::new)
            .filter(|len| (2..=MAX_ROUTE_PEERS).contains(&usize::from(len.get())))
            .ok_or(Error::InvalidInput)?;
        for (index, peer) in peers.iter().enumerate() {
            if *peer == local || peers[..index].contains(peer) {
                return Err(Error::Malformed);
            }
        }
        Ok(Self { peers, len })
    }

    pub(super) fn target(&self) -> &'a PeerId {
        &self.peers[self.peers.len() - 1]
    }
}

#[derive(Clone)]
struct InlineLease {
    lease: Lease,
    len: NonZeroU8,
}

/// Caller-provided storage for one route, including its longest possible path.
#[derive(Clone)]
pub struct RouteSlot {
    path: [PeerId; MAX_ROUTE_PEERS],
    lease: Option<InlineLease>,
}

impl Default for RouteSlot {
    fn default() -> Self {
        Self::empty()
    }
}

impl RouteSlot {
    /// One unused route slot; it grants no peer or authentication authority.
    pub const fn empty() -> Self {
        Self {
            path: [PeerId([0; 32]); MAX_ROUTE_PEERS],
            lease: None,
        }
    }
}

trait Row {
    fn stored(&self) -> Option<Stored<'_>>;
    fn clear(&mut self);
}

impl Row for RouteSlot {
    fn stored(&self) -> Option<Stored<'_>> {
        let entry = self.lease.as_ref()?;
        Some(Stored {
            lease: &entry.lease,
            path: &self.path[..usize::from(entry.len.get())],
        })
    }

    fn clear(&mut self) {
        self.lease = None;
    }
}

pub(super) struct Retired {
    pub(super) used: usize,
    pub(super) vacant: usize,
    pub(super) removed: usize,
}

fn retire_rows(rows: &mut [impl Row], mut remove: impl FnMut(Stored<'_>) -> bool) -> Retired {
    let mut result = Retired {
        used: 0,
        vacant: rows.len(),
        removed: 0,
    };
    for (index, row) in rows.iter_mut().enumerate() {
        match row.stored() {
            Some(stored) if !remove(stored) => {
                result.used = index + 1;
                continue;
            }
            Some(_) => {
                row.clear();
                result.removed += 1;
            }
            None => {}
        }
        result.vacant = result.vacant.min(index);
    }
    result
}

pub(super) enum Slots<'a> {
    Inline(&'a mut [RouteSlot]),
    #[cfg(feature = "alloc")]
    Compact(&'a mut CompactStorage),
}

impl Slots<'_> {
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Inline(slots) => slots.len(),
            #[cfg(feature = "alloc")]
            Self::Compact(storage) => storage.len(),
        }
    }

    pub(super) fn view(&self, used: usize) -> Rows<'_> {
        Rows(match self {
            Self::Inline(slots) => Backing::Inline(&slots[..used]),
            #[cfg(feature = "alloc")]
            Self::Compact(storage) => Backing::Compact(storage.view(used)),
        })
    }

    pub(super) fn lease_mut(&mut self, index: usize) -> Option<&mut Lease> {
        match self {
            Self::Inline(slots) => Some(&mut slots.get_mut(index)?.lease.as_mut()?.lease),
            #[cfg(feature = "alloc")]
            Self::Compact(storage) => storage.lease_mut(index),
        }
    }

    pub(super) fn retire(
        &mut self,
        used: usize,
        remove: impl FnMut(Stored<'_>) -> bool,
    ) -> Retired {
        match self {
            Self::Inline(slots) => retire_rows(&mut slots[..used], remove),
            #[cfg(feature = "alloc")]
            Self::Compact(storage) => storage.retire(used, remove),
        }
    }

    pub(super) fn replace(
        &mut self,
        index: usize,
        path: Path<'_>,
        lease: impl FnOnce() -> Result<Lease, Error>,
    ) -> Result<(), Error> {
        match self {
            Self::Inline(slots) => {
                let slot = slots.get_mut(index).ok_or(Error::Capacity)?;
                let lease = lease()?;
                slot.path[..path.peers.len()].copy_from_slice(path.peers);
                slot.lease = Some(InlineLease {
                    lease,
                    len: path.len,
                });
                Ok(())
            }
            #[cfg(feature = "alloc")]
            Self::Compact(storage) => storage.replace(index, path, lease),
        }
    }
}

#[derive(Clone, Copy)]
enum Backing<'a> {
    Inline(&'a [RouteSlot]),
    #[cfg(feature = "alloc")]
    Compact(IndexedRows<'a>),
}

#[derive(Clone, Copy)]
pub(super) struct Rows<'a>(Backing<'a>);

impl<'a> Rows<'a> {
    #[cfg(feature = "alloc")]
    pub(super) fn from_index(index: IndexedRows<'a>) -> Self {
        Self(Backing::Compact(index))
    }

    #[cfg(feature = "alloc")]
    pub(super) fn indexed(self) -> Option<IndexedRows<'a>> {
        match self.0 {
            Backing::Inline(_) => None,
            Backing::Compact(index) => Some(index),
        }
    }

    pub(super) fn len(self) -> usize {
        match self.0 {
            Backing::Inline(slots) => slots.len(),
            #[cfg(feature = "alloc")]
            Backing::Compact(view) => view.rows.len(),
        }
    }

    pub(super) fn get(self, index: usize) -> Option<Stored<'a>> {
        match self.0 {
            Backing::Inline(slots) => slots.get(index)?.stored(),
            #[cfg(feature = "alloc")]
            Backing::Compact(view) => view.rows.get(index)?.stored(),
        }
    }

    pub(super) fn iter(self) -> impl Iterator<Item = (usize, Stored<'a>)> {
        (0..self.len()).filter_map(move |index| Some((index, self.get(index)?)))
    }

    pub(super) fn next_vacant(self, from: usize) -> usize {
        let offset = match self.0 {
            Backing::Inline(slots) => slots[from..].iter().position(|slot| slot.lease.is_none()),
            #[cfg(feature = "alloc")]
            Backing::Compact(view) => view.rows[from..].iter().position(Option::is_none),
        };
        offset.map_or(self.len(), |offset| from + offset)
    }

    /// Visit only the exact target's paths, in original slot order.
    pub(super) fn scan_target<T>(
        self,
        target: &PeerId,
        mut visit: impl FnMut(usize, Stored<'a>) -> ControlFlow<T>,
    ) -> ControlFlow<T> {
        match self.0 {
            Backing::Inline(slots) => slots
                .iter()
                .enumerate()
                .filter_map(|(index, slot)| Some((index, slot.stored()?)))
                .filter(|(_, stored)| stored.target() == target)
                .try_for_each(|(index, stored)| visit(index, stored)),
            #[cfg(feature = "alloc")]
            Backing::Compact(view) => view.scan_target(target, visit),
        }
    }
}
