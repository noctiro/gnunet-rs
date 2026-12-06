//! Adaptive secondary index for repeated lookups by the shorter IBF key.

use crate::{ibf::Key, set::Element};
use alloc::{rc::Rc, vec::Vec};
use core::cmp::Ordering;
use gnunet_resources::try_reserve_bounded;

pub(super) enum KeyLookup {
    Scanning { probes: u32 },
    Indexed(Vec<Rc<Element>>),
    Disabled,
}

impl KeyLookup {
    pub(super) const fn new() -> Self {
        Self::Scanning { probes: 0 }
    }

    pub(super) fn find(
        &mut self,
        key: Key,
        local: &[Rc<Element>],
        received: &[Rc<Element>],
    ) -> Option<&[Rc<Element>]> {
        if let Self::Scanning { probes } = self {
            let rows = local.len() + received.len();
            let search_levels = usize::BITS - rows.leading_zeros();
            // Two binary bounds must beat one scan, and ordinary sparse
            // differences should not pay to sort an otherwise cold index.
            if rows <= 2 * search_levels as usize {
                return None;
            }
            if *probes < search_levels {
                *probes += 1;
                return None;
            }
            let mut entries = Vec::new();
            if try_reserve_bounded(&mut entries, rows, rows).is_err() {
                *self = Self::Disabled;
                return None;
            }
            entries.extend(local.iter().chain(received).cloned());
            entries.sort_unstable_by(|left, right| order(left, right));
            *self = Self::Indexed(entries);
        }
        let Self::Indexed(entries) = self else {
            return None;
        };
        let start = entries.partition_point(|entry| entry.key().0 < key.0);
        let count = entries[start..].partition_point(|entry| entry.key() == key);
        Some(&entries[start..start + count])
    }

    pub(super) fn admitted(&mut self, element: &Rc<Element>, limit: usize) {
        let Self::Indexed(entries) = self else { return };
        if try_reserve_bounded(entries, limit, 1).is_err() {
            // The primary index already owns the element. Drop this optional
            // view rather than failing an otherwise admissible operation.
            *self = Self::Disabled;
            return;
        }
        let position = entries.partition_point(|row| order(row, element).is_lt());
        entries.insert(position, Rc::clone(element));
    }
}

fn order(left: &Element, right: &Element) -> Ordering {
    left.key()
        .0
        .cmp(&right.key().0)
        .then_with(|| left.hash().cmp(right.hash()))
}

#[cfg(test)]
mod tests {
    use super::{Element, Key, KeyLookup, Rc, Vec};
    use crate::wire::{Abi, Element as Borrowed};
    use gnunet_types::Error;

    fn row(value: u8, key: Key) -> Result<Rc<Element>, Error> {
        let element = Element::from_hash(
            Borrowed {
                kind: 1,
                data: &[value],
            },
            [value; 64],
            Abi::native(),
        )?;
        Ok(Rc::new(element.with_test_key(key)))
    }

    #[test]
    fn warm_lookup_keeps_all_collisions_in_hash_order() -> Result<(), Error> {
        let key = Key(100);
        let local: Vec<_> = (10..40)
            .map(|n| {
                row(
                    n,
                    if n == 10 || n == 39 {
                        key
                    } else {
                        Key(u64::from(n))
                    },
                )
            })
            .collect::<Result<_, _>>()?;
        let mut received = alloc::vec![row(4, key)?];
        let mut lookup = KeyLookup::new();
        assert!(lookup.find(key, &local, &received).is_none());
        for _ in 0..usize::BITS {
            if lookup.find(key, &local, &received).is_some() {
                break;
            }
        }
        let incoming = row(7, key)?;
        received.push(Rc::clone(&incoming));
        lookup.admitted(&incoming, 32);
        let found = lookup.find(key, &local, &received).ok_or(Error::NotReady)?;
        assert!(found.iter().map(|row| row.hash()[0]).eq([4, 7, 10, 39]));
        let absent = lookup
            .find(Key(101), &local, &received)
            .ok_or(Error::NotReady)?;
        assert!(absent.is_empty());
        let overflow = row(8, key)?;
        received.push(Rc::clone(&overflow));
        lookup.admitted(&overflow, 32);
        assert!(lookup.find(key, &local, &received).is_none());
        Ok(())
    }
}
