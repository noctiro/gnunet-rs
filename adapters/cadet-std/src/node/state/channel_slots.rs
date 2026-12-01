//! Occupied peer rows and their original application associations.

use super::fixed;
use gnunet_cadet::service::Channel;
use gnunet_types::Error;
use std::{collections::HashMap, iter};

const WORD_BITS: usize = usize::BITS as usize;

pub(super) struct Slots {
    capacity: usize,
    occupied: Vec<usize>,
    applications: HashMap<u64, usize>,
}

/// A maintenance pass can borrow the index just long enough to fetch each
/// word. The pass stops on progress before it can use a changed occupancy bit.
pub(super) struct Sweep {
    word: usize,
    bits: usize,
}

impl Sweep {
    pub(super) fn next(&mut self, slots: &Slots) -> Option<usize> {
        while self.bits == 0 {
            let word = self.word + 1;
            self.bits = *slots.occupied.get(word)?;
            self.word = word;
        }
        let offset = self.bits.trailing_zeros() as usize;
        self.bits &= self.bits - 1;
        Some(self.word * WORD_BITS + offset)
    }
}

impl Slots {
    pub(super) fn new(capacity: usize) -> Result<Self, Error> {
        Ok(Self {
            capacity,
            occupied: fixed(capacity.div_ceil(WORD_BITS), || 0)?,
            applications: HashMap::new(),
        })
    }

    pub(super) fn reserve(&mut self) -> Result<usize, Error> {
        let slot = self
            .occupied
            .iter()
            .enumerate()
            .find(|(_, bits)| **bits != usize::MAX)
            .map(|(word, bits)| word * WORD_BITS + (!bits).trailing_zeros() as usize)
            .filter(|&slot| slot < self.capacity)
            .ok_or(Error::Capacity)?;
        self.applications
            .try_reserve(1)
            .map_err(|_| Error::Capacity)?;
        Ok(slot)
    }

    pub(super) fn attach(&mut self, slot: usize, original: Channel<'_>) {
        let (word, bit) = (slot / WORD_BITS, 1 << (slot % WORD_BITS));
        debug_assert!(
            slot < self.capacity && self.occupied[word] & bit == 0,
            "attach only a vacant row"
        );
        self.occupied[word] |= bit;
        let old = self.applications.insert(original.value(), slot);
        debug_assert!(
            old.is_none(),
            "one native row per original application channel"
        );
    }

    pub(super) fn candidate(&self, original: Channel<'_>) -> Option<usize> {
        self.applications.get(&original.value()).copied()
    }

    pub(super) fn detach(&mut self, slot: usize, original: Channel<'_>) {
        let old = self.applications.remove(&original.value());
        debug_assert_eq!(
            old,
            Some(slot),
            "detach only the original application channel"
        );
    }

    pub(super) fn recycle(&mut self, slot: usize) {
        let (word, bit) = (slot / WORD_BITS, 1 << (slot % WORD_BITS));
        debug_assert!(
            self.occupied[word] & bit != 0,
            "only an occupied row can retire"
        );
        self.occupied[word] &= !bit;
    }

    pub(super) fn occupied_from(&self, start: usize) -> impl Iterator<Item = usize> + '_ {
        let mut sweep = self.sweep_from(start);
        iter::from_fn(move || sweep.next(self))
    }

    pub(super) fn sweep_from(&self, start: usize) -> Sweep {
        let word = start / WORD_BITS;
        let mask = usize::MAX << (start % WORD_BITS);
        let bits = self.occupied.get(word).copied().unwrap_or_default() & mask;
        Sweep { word, bits }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_cadet::service::{ClientSlot, Event, Instance, Limits, MessageSlot, Service};
    use gnunet_wire::official::cadet::{CLIENT_CHANNEL_BOUNDARY, Request};

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Assert selection across word and capacity boundaries"
    )]
    fn scans_only_occupied_rows_across_word_boundaries() -> Result<(), Error> {
        let capacity = WORD_BITS + 2;
        let mut domain = Instance::new();
        let mut clients = [ClientSlot::new(); 1];
        let mut ports = [];
        let mut channel_rows = vec![gnunet_cadet::service::ChannelSlot::new(); capacity];
        let mut bytes = vec![[0; 4]; capacity + 1];
        let mut messages = bytes
            .iter_mut()
            .map(|bytes| MessageSlot::new(bytes))
            .collect::<Vec<_>>();
        let mut service = Service::new(
            &mut domain,
            [1; 32],
            &mut clients,
            &mut ports,
            &mut channel_rows,
            &mut messages,
            Limits {
                window: 1,
                loop_payload_bytes: 4,
                remote_payload_bytes: 4,
            },
        )?;
        let client = service.attach()?;
        let mut slots = Slots::new(capacity)?;
        let mut originals = Vec::new();
        for index in 0..capacity {
            let Event::ChannelCreated(channel) = service.receive(
                client,
                Request::ChannelCreate {
                    channel: CLIENT_CHANNEL_BOUNDARY
                        + u32::try_from(index).map_err(|_| Error::Capacity)?,
                    peer: [2; 32],
                    port: [3; 64],
                    options: 0,
                },
            )?
            else {
                return Err(Error::NotReady);
            };
            let slot = slots.reserve()?;
            assert_eq!(slot, index);
            slots.attach(slot, channel);
            originals.push(channel);
        }
        assert_eq!(slots.reserve(), Err(Error::Capacity));
        let first = WORD_BITS - 1;
        let last = WORD_BITS + 1;
        for (slot, original) in originals.into_iter().enumerate() {
            slots.detach(slot, original);
            if slot != first && slot != last {
                slots.recycle(slot);
            }
        }
        assert_eq!(slots.occupied_from(0).collect::<Vec<_>>(), [first, last]);
        assert_eq!(slots.occupied_from(WORD_BITS).next(), Some(last));
        assert_eq!(slots.occupied_from(capacity).next(), None);
        assert_eq!(slots.reserve()?, 0);
        Ok(())
    }
}
