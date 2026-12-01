//! Stable IPC request rows and the admission order of each client generation.

use crate::{Loss, Outcome, Reference, RequestState};
#[cfg(not(feature = "alloc"))]
use core::num::NonZeroU32;
use core::{fmt, iter, mem};
#[cfg(feature = "alloc")]
pub(crate) use gnunet_resources::PackedSlot as RequestIndex;
#[cfg(feature = "alloc")]
use gnunet_resources::PackedSlots;
use gnunet_types::Error;

#[cfg(not(feature = "alloc"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RequestIndex(NonZeroU32);

#[cfg(not(feature = "alloc"))]
impl RequestIndex {
    fn from_offset(offset: usize) -> Option<Self> {
        NonZeroU32::new(u32::try_from(offset).ok()?.checked_add(1)?).map(Self)
    }

    const fn offset(self) -> usize {
        self.0.get() as usize - 1
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct ClientRequests {
    first: Option<RequestIndex>,
    last: Option<RequestIndex>,
    settled: u32,
}

impl ClientRequests {
    pub(crate) const fn first(self) -> Option<RequestIndex> {
        self.first
    }

    pub(crate) fn note_settled(&mut self) {
        self.settled += 1;
    }
}

#[derive(Debug)]
struct Row {
    state: RequestState,
    previous: Option<RequestIndex>,
    next: Option<RequestIndex>,
}

impl Row {
    fn reference(&self, offset: usize) -> Reference {
        Reference {
            row: offset,
            serial: self.state.serial,
        }
    }
}

#[derive(Debug)]
enum Cell {
    Vacant(Option<RequestIndex>),
    Live(Row),
}

/// Caller-owned storage for one original IPC request and its inline reply.
#[derive(Debug)]
pub struct RequestSlot(Cell);

impl RequestSlot {
    /// An empty request slot.
    #[must_use]
    pub const fn new() -> Self {
        Self(Cell::Vacant(None))
    }

    fn row(&self) -> Option<&Row> {
        match &self.0 {
            Cell::Live(row) => Some(row),
            Cell::Vacant(_) => None,
        }
    }

    fn row_mut(&mut self) -> Option<&mut Row> {
        match &mut self.0 {
            Cell::Live(row) => Some(row),
            Cell::Vacant(_) => None,
        }
    }
}

impl Default for RequestSlot {
    fn default() -> Self {
        Self::new()
    }
}

struct Fixed<'store> {
    slots: &'store mut [RequestSlot],
    free: Option<RequestIndex>,
    issued: usize,
    live: usize,
}

impl Fixed<'_> {
    fn insert(&mut self, build: impl FnOnce() -> Result<Row, Error>) -> Result<Reference, Error> {
        let index = self
            .free
            .or_else(|| RequestIndex::from_offset(self.issued))
            .ok_or(Error::Capacity)?;
        let offset = index.offset();
        let cell = self.slots.get_mut(offset).ok_or(Error::Capacity)?;
        let Cell::Vacant(next_free) = cell.0 else {
            return Err(Error::Conflict);
        };
        let row = build()?;
        let reference = row.reference(offset);
        cell.0 = Cell::Live(row);
        if self.free.is_some() {
            self.free = next_free;
        } else {
            self.issued += 1;
        }
        self.live += 1;
        Ok(reference)
    }

    fn remove(&mut self, index: RequestIndex) -> Option<Row> {
        let cell = &mut self.slots.get_mut(index.offset())?.0;
        let row = match mem::replace(cell, Cell::Vacant(self.free)) {
            Cell::Live(row) => row,
            vacant => {
                *cell = vacant;
                return None;
            }
        };
        self.live -= 1;
        if self.live == 0 {
            self.issued = 0;
            self.free = None;
        } else {
            self.free = Some(index);
        }
        Some(row)
    }
}

enum Backing<'store> {
    Fixed(Fixed<'store>),
    #[cfg(feature = "alloc")]
    Growing(PackedSlots<Row>),
}

/// Bounded request storage, built from caller slots or grown on admission.
pub struct RequestStorage<'store>(Backing<'store>);

impl fmt::Debug for RequestStorage<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (limit, live) = match &self.0 {
            Backing::Fixed(fixed) => (fixed.slots.len(), fixed.live),
            #[cfg(feature = "alloc")]
            Backing::Growing(rows) => (rows.limit(), rows.len()),
        };
        f.debug_struct("RequestStorage")
            .field("limit", &limit)
            .field("live", &live)
            .finish()
    }
}

impl<'store> RequestStorage<'store> {
    /// Use empty fixed rows supplied by the caller, without allocating.
    ///
    /// # Errors
    /// Returns `InvalidInput` for an empty slice or retained requests, and
    /// `Capacity` if the slot count cannot be represented.
    pub fn fixed(slots: &'store mut [RequestSlot]) -> Result<Self, Error> {
        if slots.is_empty() || slots.iter().any(|slot| slot.row().is_some()) {
            return Err(Error::InvalidInput);
        }
        u32::try_from(slots.len()).map_err(|_| Error::Capacity)?;
        Ok(Self(Backing::Fixed(Fixed {
            slots,
            free: None,
            issued: 0,
            live: 0,
        })))
    }

    /// Set a request limit without allocating until a request is admitted.
    ///
    /// # Errors
    /// Returns `InvalidInput` for a zero limit or `Capacity` for an
    /// unrepresentable limit.
    #[cfg(feature = "alloc")]
    pub fn growing(limit: usize) -> Result<Self, Error> {
        if limit == 0 {
            return Err(Error::InvalidInput);
        }
        Ok(Self(Backing::Growing(PackedSlots::new(limit)?)))
    }

    pub(crate) fn is_empty(&self) -> bool {
        match &self.0 {
            Backing::Fixed(fixed) => fixed.live == 0,
            #[cfg(feature = "alloc")]
            Backing::Growing(rows) => rows.is_empty(),
        }
    }

    pub(crate) fn is_full(&self) -> bool {
        match &self.0 {
            Backing::Fixed(fixed) => fixed.live == fixed.slots.len(),
            #[cfg(feature = "alloc")]
            Backing::Growing(rows) => rows.is_full(),
        }
    }

    fn row(&self, index: RequestIndex) -> Option<&Row> {
        match &self.0 {
            Backing::Fixed(fixed) => fixed.slots.get(index.offset())?.row(),
            #[cfg(feature = "alloc")]
            Backing::Growing(rows) => rows.get(index),
        }
    }

    fn row_mut(&mut self, index: RequestIndex) -> Option<&mut Row> {
        match &mut self.0 {
            Backing::Fixed(fixed) => fixed.slots.get_mut(index.offset())?.row_mut(),
            #[cfg(feature = "alloc")]
            Backing::Growing(rows) => rows.get_mut(index),
        }
    }

    pub(crate) fn request(&self, reference: Reference) -> Result<&RequestState, Error> {
        RequestIndex::from_offset(reference.row)
            .and_then(|index| self.row(index))
            .map(|row| &row.state)
            .filter(|state| state.serial == reference.serial)
            .ok_or(Error::StaleGeneration)
    }

    pub(crate) fn request_mut(&mut self, reference: Reference) -> Result<&mut RequestState, Error> {
        RequestIndex::from_offset(reference.row)
            .and_then(|index| self.row_mut(index))
            .map(|row| &mut row.state)
            .filter(|state| state.serial == reference.serial)
            .ok_or(Error::StaleGeneration)
    }

    pub(crate) fn insert(
        &mut self,
        client: &mut ClientRequests,
        build: impl FnOnce() -> Result<RequestState, Error>,
    ) -> Result<Reference, Error> {
        let previous = client.last;
        let build = || {
            Ok(Row {
                state: build()?,
                previous,
                next: None,
            })
        };
        // Reserve the row before building a reply that may also create a lease.
        let reference = match &mut self.0 {
            Backing::Fixed(fixed) => fixed.insert(build)?,
            #[cfg(feature = "alloc")]
            Backing::Growing(rows) => {
                let slot = rows.reserve_entry()?;
                let row = build()?;
                let reference = row.reference(slot.slot().offset());
                slot.insert(row);
                reference
            }
        };
        let index = RequestIndex::from_offset(reference.row).ok_or(Error::Conflict)?;
        if let Some(previous) = previous {
            self.row_mut(previous).ok_or(Error::Conflict)?.next = Some(index);
        } else {
            client.first = Some(index);
        }
        client.last = Some(index);
        Ok(reference)
    }

    pub(crate) fn remove(
        &mut self,
        reference: Reference,
        client: Option<&mut ClientRequests>,
    ) -> Result<(), Error> {
        if !self.request(reference)?.status.terminal() {
            return Err(Error::WouldBlock);
        }
        if client.as_ref().is_some_and(|client| client.settled == 0) {
            return Err(Error::Conflict);
        }
        let index = RequestIndex::from_offset(reference.row).ok_or(Error::StaleGeneration)?;
        let row = match &mut self.0 {
            Backing::Fixed(fixed) => fixed.remove(index).ok_or(Error::Conflict)?,
            #[cfg(feature = "alloc")]
            Backing::Growing(rows) => {
                let row = rows
                    .remove_retaining_initial_capacity(index)
                    .ok_or(Error::Conflict)?;
                if !rows.is_empty() {
                    rows.reclaim_sparse_capacity();
                }
                row
            }
        };
        if let Some(previous) = row.previous {
            self.row_mut(previous).ok_or(Error::Conflict)?.next = row.next;
        }
        if let Some(next) = row.next {
            self.row_mut(next).ok_or(Error::Conflict)?.previous = row.previous;
        }
        if let Some(client) = client {
            if row.previous.is_none() {
                client.first = row.next;
            }
            if row.next.is_none() {
                client.last = row.previous;
            }
            client.settled -= 1;
        }
        Ok(())
    }

    pub(crate) fn for_client(
        &self,
        list: ClientRequests,
    ) -> impl Iterator<Item = (Reference, &RequestState)> {
        let mut next = list.first;
        iter::from_fn(move || {
            let index = next?;
            let row = self.row(index)?;
            next = row.next;
            Some((row.reference(index.offset()), &row.state))
        })
    }

    pub(crate) fn settled(&self, list: ClientRequests) -> Option<Reference> {
        if list.settled == 0 {
            return None;
        }
        self.for_client(list)
            .find_map(|(r, state)| state.status.terminal().then_some(r))
    }

    pub(crate) fn mark_lost(&mut self, list: ClientRequests, reason: Error) -> Result<Loss, Error> {
        let mut loss = Loss {
            outputs: 0,
            exposed: 0,
            reason,
        };
        let mut next = list.first;
        while let Some(index) = next {
            let row = self.row_mut(index).ok_or(Error::Conflict)?;
            next = row.next;
            let state = &mut row.state;
            state.canceled = true;
            if !state.status.terminal() {
                let queued = state.status.queued();
                let exposed = state.status.exposed();
                loss.outputs += 1;
                loss.exposed += usize::from(exposed);
                state.status = Outcome::Lost {
                    queued,
                    exposed,
                    reason,
                };
            }
        }
        Ok(loss)
    }

    pub(crate) fn entry(
        &self,
        index: RequestIndex,
    ) -> Result<(Reference, Option<RequestIndex>), Error> {
        let row = self.row(index).ok_or(Error::StaleGeneration)?;
        Ok((row.reference(index.offset()), row.next))
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = Reference> {
        let mut at = 0;
        iter::from_fn(move || match &self.0 {
            Backing::Fixed(fixed) => loop {
                if at == fixed.issued {
                    return None;
                }
                let offset = at;
                at += 1;
                if let Some(row) = fixed.slots[offset].row() {
                    return Some(row.reference(offset));
                }
            },
            #[cfg(feature = "alloc")]
            Backing::Growing(rows) => {
                let (slot, row) = rows.at(at)?;
                at += 1;
                Some(row.reference(slot.offset()))
            }
        })
    }
}
