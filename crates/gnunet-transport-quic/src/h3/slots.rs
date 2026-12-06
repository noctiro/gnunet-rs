//! Original slot loans and the rows materialized for one HTTP/3 session.
use super::Slot;
use gnunet_types::Error;

#[cfg(feature = "alloc")]
use {
    crate::ClaimedPeer,
    alloc::vec::Vec,
    core::num::NonZeroU16,
    gnunet_resources::{try_reserve_bounded, validate_array_capacity},
};

/// Maximum receive storage for one deferred HTTP/3 session.
#[cfg(feature = "alloc")]
#[derive(Clone, Copy, Debug)]
pub struct SlotReservation {
    slots: NonZeroU16,
    body: u16,
}

#[cfg(feature = "alloc")]
impl SlotReservation {
    /// Reserve `slots` rows of up to `max_body` bytes without allocating them.
    ///
    /// # Errors
    /// Returns an error if the row count is zero, the body limit is below 32,
    /// either exceeds `u16::MAX`, or the row layout cannot be allocated.
    pub fn new(slots: usize, max_body: usize) -> Result<Self, Error> {
        let count = u16::try_from(slots).map_err(|_| Error::InvalidInput)?;
        let slots = NonZeroU16::new(count).ok_or(Error::InvalidInput)?;
        let body = u16::try_from(max_body).map_err(|_| Error::InvalidInput)?;
        if usize::from(body) < ClaimedPeer::WIRE_BYTES {
            return Err(Error::InvalidInput);
        }
        validate_array_capacity::<Slot<'_, '_>>(usize::from(count))?;
        Ok(Self { slots, body })
    }

    /// Maximum simultaneous original streams, including held frames.
    pub const fn capacity(&self) -> usize {
        self.slots.get() as usize
    }

    /// Maximum receive body bytes per row.
    pub const fn body_capacity(&self) -> usize {
        self.body as usize
    }
}

/// Original receive storage loan for one HTTP/3 session.
pub enum SlotLoan<'id, 'slots, 'buf> {
    /// Fixed caller-owned slot slice.
    Borrowed(&'slots mut [Slot<'id, 'buf>]),
    /// Rows allocated on stream admission, with bodies allocated on DATA.
    #[cfg(feature = "alloc")]
    Deferred(SlotReservation),
}

impl SlotLoan<'_, '_, '_> {
    /// Total row capacity, including rows that have not been allocated yet.
    pub fn capacity(&self) -> usize {
        match self {
            Self::Borrowed(rows) => rows.len(),
            #[cfg(feature = "alloc")]
            Self::Deferred(reservation) => reservation.capacity(),
        }
    }

    pub(super) fn validate(&self, max_body: usize) -> Result<(), Error> {
        match self {
            Self::Borrowed(rows) => {
                if rows.is_empty() {
                    return Err(Error::InvalidInput);
                }
                if rows.iter().any(|slot| slot.token.is_some()) {
                    return Err(Error::Conflict);
                }
                if rows.iter().any(|slot| slot.body.capacity() < max_body) {
                    return Err(Error::Capacity);
                }
            }
            #[cfg(feature = "alloc")]
            Self::Deferred(reservation) => {
                if reservation.body_capacity() < max_body {
                    return Err(Error::Capacity);
                }
            }
        }
        Ok(())
    }
}

impl core::fmt::Debug for SlotLoan<'_, '_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Borrowed(rows) => f.debug_tuple("Borrowed").field(&rows.len()).finish(),
            #[cfg(feature = "alloc")]
            Self::Deferred(reservation) => f.debug_tuple("Deferred").field(reservation).finish(),
        }
    }
}

pub(super) enum Slots<'id, 'slots, 'buf> {
    Borrowed(&'slots mut [Slot<'id, 'buf>]),
    #[cfg(feature = "alloc")]
    Deferred {
        reservation: SlotReservation,
        rows: Vec<Slot<'id, 'buf>>,
    },
}

impl<'id, 'slots, 'buf> Slots<'id, 'slots, 'buf> {
    pub(super) fn new(loan: SlotLoan<'id, 'slots, 'buf>) -> Self {
        match loan {
            SlotLoan::Borrowed(rows) => Self::Borrowed(rows),
            #[cfg(feature = "alloc")]
            SlotLoan::Deferred(reservation) => Self::Deferred {
                reservation,
                rows: Vec::new(),
            },
        }
    }

    pub(super) fn as_slice(&self) -> &[Slot<'id, 'buf>] {
        match self {
            Self::Borrowed(rows) => rows,
            #[cfg(feature = "alloc")]
            Self::Deferred { rows, .. } => rows,
        }
    }

    pub(super) fn as_mut_slice(&mut self) -> &mut [Slot<'id, 'buf>] {
        match self {
            Self::Borrowed(rows) => rows,
            #[cfg(feature = "alloc")]
            Self::Deferred { rows, .. } => rows,
        }
    }

    pub(super) fn reserve(&mut self) -> Result<&mut Slot<'id, 'buf>, Error> {
        if let Some(index) = self.as_slice().iter().position(|slot| slot.token.is_none()) {
            return Ok(&mut self.as_mut_slice()[index]);
        }
        match self {
            Self::Borrowed(_) => Err(Error::Capacity),
            #[cfg(feature = "alloc")]
            Self::Deferred { reservation, rows } => {
                try_reserve_bounded(rows, reservation.capacity(), 1)?;
                Ok(rows.push_mut(Slot::lazy(reservation.body)))
            }
        }
    }

    pub(super) fn recycle(self) -> SlotLoan<'id, 'slots, 'buf> {
        match self {
            Self::Borrowed(rows) => {
                for slot in rows.iter_mut() {
                    slot.body.recycle();
                }
                SlotLoan::Borrowed(rows)
            }
            #[cfg(feature = "alloc")]
            Self::Deferred { reservation, .. } => SlotLoan::Deferred(reservation),
        }
    }
}
