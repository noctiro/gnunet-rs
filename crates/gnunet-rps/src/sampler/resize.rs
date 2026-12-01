//! Prepare replacement storage or new keys before changing the live sampler.

use super::{Element, Random, Sampler, Vec, add, bytes, reserve, size_of};
use gnunet_types::Error;

enum Storage {
    Keep,
    Extend(Vec<Element>),
    Replace(Sampler),
}

pub(crate) struct Resize {
    count: usize,
    storage: Storage,
}

impl Resize {
    pub(crate) fn bytes(&self) -> Result<usize, Error> {
        match &self.storage {
            Storage::Keep => Ok(0),
            Storage::Extend(slots) => bytes(slots),
            Storage::Replace(sampler) => sampler.retained_bytes(),
        }
    }

    pub(crate) fn publish(self, sampler: &mut Sampler) {
        match self.storage {
            Storage::Keep => {
                sampler.slots.truncate(self.count);
                sampler.scratch.truncate(self.count);
            }
            Storage::Extend(slots) => {
                debug_assert!(
                    self.count <= sampler.slots.capacity()
                        && self.count <= sampler.scratch.capacity()
                );
                sampler.slots.extend(slots.iter().map(Element::copy));
                sampler.scratch.resize(self.count, [0; 64]);
            }
            Storage::Replace(replacement) => *sampler = replacement,
        }
    }
}

impl Sampler {
    pub(crate) fn prepare_resize(
        &self,
        count: usize,
        random: &mut impl Random,
        budget: usize,
    ) -> Result<Resize, Error> {
        if count == 0 || count > Self::MAX_SLOTS {
            return Err(Error::InvalidInput);
        }
        let capacity = self.slots.capacity().min(self.scratch.capacity());
        let storage = if count > capacity {
            Storage::Replace(self.replacement(count, random, budget)?)
        } else if count > self.len() {
            let extra = count - self.len();
            let mut slots = Vec::new();
            if extra
                .checked_mul(size_of::<Element>())
                .ok_or(Error::Overflow)?
                > budget
            {
                return Err(Error::Capacity);
            }
            reserve(&mut slots, extra)?;
            if bytes(&slots)? > budget {
                return Err(Error::Capacity);
            }
            for _ in 0..extra {
                slots.push(Element::new(random)?);
            }
            Storage::Extend(slots)
        } else if count <= capacity / 2 {
            // Shrinking can still drop its keys and remain usable under memory pressure.
            self.replacement(count, random, budget)
                .map_or(Storage::Keep, Storage::Replace)
        } else {
            Storage::Keep
        };
        Ok(Resize { count, storage })
    }

    fn replacement(
        &self,
        count: usize,
        random: &mut impl Random,
        budget: usize,
    ) -> Result<Self, Error> {
        if Self::minimum_bytes(count)? > budget {
            return Err(Error::Capacity);
        }
        let mut slots = Vec::new();
        let mut scratch = Vec::new();
        reserve(&mut slots, count)?;
        reserve(&mut scratch, count)?;
        if add(bytes(&slots)?, bytes(&scratch)?)? > budget {
            return Err(Error::Capacity);
        }
        // The old elements still own their keys and will erase them on drop.
        slots.extend(self.slots.iter().take(count).map(Element::copy));
        while slots.len() < count {
            slots.push(Element::new(random)?);
        }
        scratch.resize(count, [0; 64]);
        Ok(Self { slots, scratch })
    }
}
