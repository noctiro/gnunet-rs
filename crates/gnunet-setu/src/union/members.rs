//! Frozen local members and the changes observed during one reconciliation.

use super::{Limits, vector};
use crate::{
    ibf::Key,
    set::{Element, ElementIndex, Snapshot},
    wire::Element as Borrowed,
};
use alloc::{rc::Rc, vec::Vec};
use gnunet_types::Error;

mod key_lookup;
use key_lookup::KeyLookup;

const SEEN_BITS: usize = u64::BITS as usize;

pub(super) struct Members {
    original: Snapshot,
    seen: Vec<u64>,
    received: ElementIndex,
    received_bytes: usize,
    key_lookup: KeyLookup,
}

impl Members {
    pub(super) const fn new(original: Snapshot) -> Self {
        Self {
            original,
            seen: Vec::new(),
            received: ElementIndex::new(),
            received_bytes: 0,
            key_lookup: KeyLookup::new(),
        }
    }

    pub(super) const fn original(&self) -> &Snapshot {
        &self.original
    }

    pub(super) fn len(&self) -> usize {
        self.original.len() + self.received.as_slice().len()
    }

    pub(super) fn local_seen(&self, index: usize) -> bool {
        self.seen
            .get(index / SEEN_BITS)
            .is_some_and(|word| word & (1 << (index % SEEN_BITS)) != 0)
    }

    pub(super) fn find(&self, hash: &[u8; 64]) -> Option<&Rc<Element>> {
        let local = self.original.elements();
        if let Ok(index) = self.original.index().search(hash) {
            return local.get(index);
        }
        let index = self.received.search(hash).ok()?;
        self.received.as_slice().get(index)
    }

    pub(super) fn round_keys(&self) -> RoundKeys {
        RoundKeys {
            local: self.original.index().clone(),
            received: self.received.clone(),
            local_next: 0,
            received_next: 0,
        }
    }

    pub(super) fn by_key(&mut self, key: Key) -> impl Iterator<Item = &Rc<Element>> {
        let local = self.original.elements();
        let received = self.received.as_slice();
        let (first, second) = match self.key_lookup.find(key, local, received) {
            Some(indexed) => (indexed, &[][..]),
            None => (local, received),
        };
        ordered(
            first.iter().filter(move |element| element.key() == key),
            second.iter().filter(move |element| element.key() == key),
        )
    }

    pub(super) fn release_key_index(&mut self) {
        self.key_lookup = KeyLookup::Disabled;
    }

    pub(super) fn receive(
        &mut self,
        element: Borrowed<'_>,
        hash: [u8; 64],
        limits: &Limits,
        reserve_result: impl FnOnce() -> Result<(), Error>,
    ) -> Result<Option<Rc<Element>>, Error> {
        let local = self.original.elements();
        if let Ok(index) = self.original.index().search(&hash) {
            if self.local_seen(index) {
                return Err(Error::Replay);
            }
            if local[index].borrowed() != element {
                return Err(Error::Authentication);
            }
            if self.seen.is_empty() {
                let words = local.len().div_ceil(SEEN_BITS);
                self.seen = vector(words)?;
                self.seen.resize(words, 0);
            }
            self.seen[index / SEEN_BITS] |= 1 << (index % SEEN_BITS);
            return Ok(None);
        }
        let Err(index) = self.received.search(&hash) else {
            return Err(Error::Replay);
        };
        let bytes = self
            .received_bytes
            .checked_add(element.data.len())
            .filter(|&bytes| bytes <= limits.received_bytes)
            .ok_or(Error::Capacity)?;
        let rows = limits
            .elements
            .checked_sub(local.len())
            .ok_or(Error::Capacity)?;
        if self.received.as_slice().len() >= rows {
            return Err(Error::Capacity);
        }
        reserve_result()?;
        let slot = self.received.reserve_insert(index, rows)?;
        let owned = Rc::new(Element::from_hash(element, hash, self.original.abi())?);
        slot.insert(owned.clone());
        self.received_bytes = bytes;
        self.key_lookup.admitted(&owned, limits.elements);
        Ok(Some(owned))
    }
}

/// The exact membership at the start of one incremental filter build.
pub(super) struct RoundKeys {
    local: ElementIndex,
    received: ElementIndex,
    local_next: usize,
    received_next: usize,
}

impl Iterator for RoundKeys {
    type Item = Key;

    fn next(&mut self) -> Option<Key> {
        let local = self.local.as_slice().get(self.local_next);
        let received = self.received.as_slice().get(self.received_next);
        match (local, received) {
            (Some(local), Some(received)) if received.hash() < local.hash() => {
                self.received_next += 1;
                Some(received.key())
            }
            (Some(local), _) => {
                self.local_next += 1;
                Some(local.key())
            }
            (None, Some(received)) => {
                self.received_next += 1;
                Some(received.key())
            }
            (None, None) => None,
        }
    }
}

// Merge only the records the caller will use, preserving full hash order even
// when distinct elements have the same short IBF key.
fn ordered<'a>(
    local: impl Iterator<Item = &'a Rc<Element>>,
    received: impl Iterator<Item = &'a Rc<Element>>,
) -> impl Iterator<Item = &'a Rc<Element>> {
    let mut local = local.peekable();
    let mut received = received.peekable();
    core::iter::from_fn(move || match (local.peek(), received.peek()) {
        (Some(left), Some(right)) if right.hash() < left.hash() => received.next(),
        _ => local.next().or_else(|| received.next()),
    })
}

#[cfg(test)]
mod tests {
    use super::{Borrowed, Element, Error, Key, Limits, Members};
    use crate::{set::Set, wire::Abi};
    use alloc::vec::Vec;

    fn element(data: &u8) -> Borrowed<'_> {
        Borrowed {
            kind: 7,
            data: core::slice::from_ref(data),
        }
    }

    fn ordered_keys(values: &[u8], abi: Abi) -> Result<Vec<Key>, Error> {
        let mut elements: Vec<_> = values
            .iter()
            .map(|data| Element::new(element(data), abi))
            .collect::<Result<_, _>>()?;
        elements.sort_unstable_by(|left, right| left.hash().cmp(right.hash()));
        Ok(elements.iter().map(Element::key).collect())
    }

    #[test]
    fn building_round_keeps_admitted_members_in_original_order() -> Result<(), Error> {
        let abi = Abi::native();
        let limits = Limits::default();
        let mut source = Set::new(crate::set::Limits::default(), abi)?;
        assert!(source.add(element(&1))?);
        assert!(source.add(element(&4))?);
        let mut members = Members::new(source.snapshot());
        let peer = element(&3);
        let hash = crate::element_hash(peer, abi)?;
        assert!(members.receive(peer, hash, &limits, || Ok(()))?.is_some());

        let mut running = members.round_keys();
        let expected = ordered_keys(&[1, 3, 4], abi)?;
        assert_eq!(running.next(), expected.first().copied());

        let peer = element(&2);
        let hash = crate::element_hash(peer, abi)?;
        assert!(matches!(
            members.receive(peer, hash, &limits, || Err(Error::Capacity)),
            Err(Error::Capacity)
        ));
        assert!(members.find(&hash).is_none());
        assert!(members.receive(peer, hash, &limits, || Ok(()))?.is_some());
        assert!(source.remove(element(&1))?);
        assert!(source.add(element(&5))?);

        assert!(running.eq(expected.into_iter().skip(1)));
        assert!(members.round_keys().eq(ordered_keys(&[1, 2, 3, 4], abi)?));
        Ok(())
    }
}
