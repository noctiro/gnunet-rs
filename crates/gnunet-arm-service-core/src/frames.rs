//! Bounded output reservations and one original lease per client.

use super::{ClientId, ClientKey, Error, Frame, FrameTicket, Owner};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::num::NonZeroU64;

#[derive(Debug)]
enum Storage<'a> {
    Fixed(&'a mut [u8]),
    #[cfg(feature = "alloc")]
    Owned {
        limit: usize,
        bytes: Vec<u8>,
    },
}

#[derive(Clone, Copy, Debug)]
enum State {
    Vacant,
    Reserved(ClientKey),
    Queued {
        client: ClientKey,
        sequence: NonZeroU64,
        len: usize,
    },
}

/// Storage for one required or optional envelope.
#[derive(Debug)]
pub struct FrameSlot<'a> {
    storage: Storage<'a>,
    state: State,
    generation: u64,
}

impl<'a> FrameSlot<'a> {
    /// Use a caller-owned buffer borrowed exclusively for the owner lifetime.
    pub const fn new(buffer: &'a mut [u8]) -> Self {
        Self::with_storage(Storage::Fixed(buffer))
    }

    /// Use an allocation sized for each admitted envelope, up to `limit`.
    /// Vacant slots hold no byte allocation.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub const fn owned(limit: usize) -> Self {
        Self::with_storage(Storage::Owned {
            limit,
            bytes: Vec::new(),
        })
    }

    const fn with_storage(storage: Storage<'a>) -> Self {
        Self {
            storage,
            state: State::Vacant,
            generation: 0,
        }
    }

    pub(super) fn reset(&mut self) {
        self.clear();
        self.generation = 0;
    }

    pub(super) fn client(&self) -> Option<ClientKey> {
        match self.state {
            State::Vacant => None,
            State::Reserved(client) | State::Queued { client, .. } => Some(client),
        }
    }

    pub(super) fn generation(&self) -> u64 {
        self.generation
    }

    pub(super) fn reserved_for(&self, client: ClientKey, generation: u64) -> bool {
        self.generation == generation
            && matches!(self.state, State::Reserved(reserved) if reserved == client)
    }

    pub(super) fn buffer_mut(&mut self) -> &mut [u8] {
        match &mut self.storage {
            Storage::Fixed(bytes) => bytes,
            #[cfg(feature = "alloc")]
            Storage::Owned { bytes, .. } => bytes,
        }
    }

    fn buffer(&self) -> &[u8] {
        match &self.storage {
            Storage::Fixed(bytes) => bytes,
            #[cfg(feature = "alloc")]
            Storage::Owned { bytes, .. } => bytes,
        }
    }

    fn fits(&self, size: usize) -> bool {
        let capacity = match &self.storage {
            Storage::Fixed(bytes) => bytes.len(),
            #[cfg(feature = "alloc")]
            Storage::Owned { limit, .. } => *limit,
        };
        size <= capacity && matches!(self.state, State::Vacant) && self.generation < u64::MAX
    }

    fn reserve(&mut self, client: ClientKey, size: usize) -> Result<(), Error> {
        if !self.fits(size) {
            return Err(Error::Capacity);
        }
        #[cfg(feature = "alloc")]
        if let Storage::Owned { bytes, .. } = &mut self.storage {
            bytes.try_reserve_exact(size).map_err(|_| Error::Capacity)?;
            bytes.resize(size, 0);
        }
        self.generation += 1;
        self.state = State::Reserved(client);
        Ok(())
    }

    fn clear(&mut self) {
        match &mut self.storage {
            Storage::Fixed(bytes) => {
                if let State::Queued { len, .. } = self.state {
                    bytes[..len].fill(0);
                }
            }
            #[cfg(feature = "alloc")]
            Storage::Owned { bytes, .. } => *bytes = Vec::new(),
        }
        self.state = State::Vacant;
    }

    #[cfg(feature = "alloc")]
    fn take_bytes(&mut self, len: usize) -> Result<Vec<u8>, Error> {
        match &mut self.storage {
            Storage::Fixed(bytes) => {
                let mut owned = Vec::new();
                owned.try_reserve_exact(len).map_err(|_| Error::Capacity)?;
                owned.extend_from_slice(&bytes[..len]);
                Ok(owned)
            }
            Storage::Owned { bytes, .. } => {
                bytes.truncate(len);
                Ok(core::mem::take(bytes))
            }
        }
    }
}

impl<'scope, 'spec, 'slots, 'bytes> Owner<'scope, 'spec, 'slots, 'bytes> {
    pub(super) fn reserve(&mut self, client: ClientId, size: usize) -> Result<usize, Error> {
        self.client(client)?;
        let slot = self
            .frames
            .iter()
            .position(|slot| slot.fits(size))
            .ok_or(Error::Capacity)?;
        self.sequence.checked_add(1).ok_or(Error::Exhausted)?;
        self.frames[slot].reserve(client.key(), size)?;
        Ok(slot)
    }

    pub(super) fn publish(&mut self, slot: usize, len: usize) -> Result<(), Error> {
        let sequence = self
            .sequence
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        let slot = &mut self.frames[slot];
        let State::Reserved(client) = slot.state else {
            return Err(Error::Stale);
        };
        if !(4..=slot.buffer().len()).contains(&len) {
            return Err(Error::Capacity);
        }
        slot.state = State::Queued {
            client,
            sequence,
            len,
        };
        self.sequence = sequence.get();
        Ok(())
    }

    pub(super) fn release_slot(&mut self, index: usize) {
        let slot = &mut self.frames[index];
        if let State::Queued {
            client, sequence, ..
        } = slot.state
            && self.clients[client.slot].frame_lease == Some(sequence)
        {
            self.clients[client.slot].frame_lease = None;
        }
        slot.clear();
    }

    /// Lease the earliest output whose client has no current lease. The
    /// generation and bytes remain unchanged until release or disconnect.
    pub fn frame(&mut self) -> Option<Frame<'_, 'scope>> {
        let (index, client, sequence, len) = self
            .frames
            .iter()
            .enumerate()
            .filter_map(|(index, slot)| {
                let State::Queued {
                    client,
                    sequence,
                    len,
                } = slot.state
                else {
                    return None;
                };
                self.clients[client.slot]
                    .frame_lease
                    .is_none()
                    .then_some((index, client, sequence, len))
            })
            .min_by_key(|entry| entry.2)?;

        self.clients[client.slot].frame_lease = Some(sequence);
        let slot = &self.frames[index];
        Some(Frame {
            ticket: FrameTicket {
                scope: self.scope,
                slot: index,
                generation: slot.generation,
            },
            client: ClientId {
                scope: self.scope,
                slot: client.slot,
                generation: client.generation,
            },
            bytes: &slot.buffer()[..len],
        })
    }

    fn lease_len(&self, ticket: FrameTicket) -> Result<usize, Error> {
        if ticket.scope != self.scope {
            return Err(Error::Stale);
        }
        let slot = self.frames.get(ticket.slot).ok_or(Error::Stale)?;
        let State::Queued {
            client,
            sequence,
            len,
        } = slot.state
        else {
            return Err(Error::Stale);
        };
        let recipient = &self.clients[client.slot];
        if slot.generation != ticket.generation
            || recipient.generation != client.generation
            || recipient.frame_lease != Some(sequence)
        {
            return Err(Error::Stale);
        }
        Ok(len)
    }

    /// Borrow the same immutable frame during a partial native write.
    pub fn leased_frame(&self, ticket: FrameTicket) -> Result<&[u8], Error> {
        let len = self.lease_len(ticket)?;
        Ok(&self.frames[ticket.slot].buffer()[..len])
    }

    /// Complete the original handoff or write and release its slot.
    pub fn release_frame(&mut self, ticket: FrameTicket) -> Result<(), Error> {
        self.lease_len(ticket)?;
        self.release_slot(ticket.slot);
        Ok(())
    }

    /// Take this leased frame for persistent TX. Owned slots move their
    /// allocation; fixed slots copy the bytes. On failure the lease stays live.
    #[cfg(feature = "alloc")]
    pub fn take_frame(&mut self, ticket: FrameTicket) -> Result<Vec<u8>, Error> {
        let len = self.lease_len(ticket)?;
        let bytes = self.frames[ticket.slot].take_bytes(len)?;
        self.release_slot(ticket.slot);
        Ok(bytes)
    }
}
