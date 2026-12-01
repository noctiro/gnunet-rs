//! Shared generational contact table with owned or caller-owned cells.

use super::ContactRow;
use crate::{
    ContactKey, Error,
    slots::{
        Entry, EntryCell,
        bounded::{BoundedTable, EmptyCell, SlotAdmission, SlotPlan},
    },
};
use core::{fmt, num::NonZeroU64};
use gnunet_types::Error as Fault;

/// One opaque cell in caller-owned contact storage.
pub struct ContactCell(Entry<ContactRow>);

impl ContactCell {
    /// An empty cell ready for a new contact table.
    pub const fn empty() -> Self {
        Self(Entry::vacant())
    }
}

impl fmt::Debug for ContactCell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ContactCell([REDACTED])")
    }
}

impl EntryCell<ContactRow> for ContactCell {
    fn entry(&self) -> &Entry<ContactRow> {
        &self.0
    }

    fn entry_mut(&mut self) -> &mut Entry<ContactRow> {
        &mut self.0
    }
}

impl EmptyCell for ContactCell {
    fn empty_cell() -> Self {
        Self::empty()
    }
}

pub(crate) struct ContactTable<'id> {
    slots: BoundedTable<'id, ContactRow, ContactCell>,
    issued: u64,
}

pub(crate) struct ContactPlan {
    pub key: ContactKey,
    pub minimum_bytes: usize,
}

pub(crate) struct ContactAdmission<'table, 'id> {
    slot: SlotAdmission<'table, 'id, ContactRow, ContactCell>,
    issued: &'table mut u64,
    key: ContactKey,
}

impl ContactAdmission<'_, '_> {
    pub fn key(&self) -> ContactKey {
        self.key
    }

    pub fn bytes(&self) -> usize {
        self.slot.bytes()
    }

    pub fn insert(self, row: ContactRow) -> ContactKey {
        self.slot.insert_with_generation(self.key.generation, row);
        *self.issued = self.key.generation.get();
        self.key
    }
}

impl<'id> ContactTable<'id> {
    #[cfg(feature = "alloc")]
    pub fn owned(maximum: usize) -> Self {
        Self {
            slots: BoundedTable::owned(maximum),
            issued: 0,
        }
    }

    pub fn fixed(cells: &'id mut [ContactCell]) -> Self {
        Self {
            slots: BoundedTable::fixed(cells),
            issued: 0,
        }
    }

    pub fn required_bytes(count: usize) -> Result<usize, Error> {
        BoundedTable::<ContactRow, ContactCell>::required_bytes(count)
    }

    pub fn bytes(&self) -> Result<usize, Error> {
        self.slots.bytes()
    }

    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn backed_slots(&self) -> usize {
        self.slots.backed_slots()
    }

    pub fn slot_at(&self, index: usize) -> Option<ContactKey> {
        self.slots
            .slot_at(index)
            .and_then(|slot| ContactKey::from_slot(slot).ok())
    }

    pub fn get(&self, key: ContactKey) -> Result<&ContactRow, Error> {
        self.slots.get(key.slot())
    }

    pub fn get_mut(&mut self, key: ContactKey) -> Result<&mut ContactRow, Error> {
        self.slots.get_mut(key.slot())
    }

    pub fn iter(&self) -> impl Iterator<Item = (ContactKey, &ContactRow)> {
        self.slots
            .iter()
            .filter_map(|(slot, row)| Some((ContactKey::from_slot(slot).ok()?, row)))
    }

    #[cfg(feature = "alloc")]
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut ContactRow> {
        self.slots.iter_mut().map(|(_, row)| row)
    }

    pub fn remove(&mut self, key: ContactKey) -> Result<ContactRow, Error> {
        self.slots.remove(key.slot())
    }

    fn next_generation(&self) -> Result<NonZeroU64, Error> {
        self.issued
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or_else(|| Fault::Overflow.into())
    }

    pub fn plan_slot(&self) -> Result<ContactPlan, Error> {
        let SlotPlan { key, minimum_bytes } = self.slots.plan_slot()?;
        Ok(ContactPlan {
            key: ContactKey {
                index: key.index,
                generation: self.next_generation()?,
            },
            minimum_bytes,
        })
    }

    pub fn prepare_admission(&mut self, budget: usize) -> Result<ContactAdmission<'_, 'id>, Error> {
        let generation = self.next_generation()?;
        let slot = self.slots.prepare_admission(budget)?;
        Ok(ContactAdmission {
            key: ContactKey {
                index: slot.key().index,
                generation,
            },
            slot,
            issued: &mut self.issued,
        })
    }

    pub fn issued(&self) -> u64 {
        self.issued
    }

    pub fn restore_generation(&mut self, issued: u64) {
        self.issued = issued;
    }

    pub fn check_issued(&self, key: ContactKey) -> Result<(), Error> {
        if key.generation.get() > self.issued {
            return Err(Fault::Malformed.into());
        }
        Ok(())
    }

    pub fn reserve_restore(&mut self, minimum: usize, budget: usize) -> Result<usize, Error> {
        self.slots.reserve_restore(minimum, budget)
    }

    pub fn restore_entry(&mut self, key: ContactKey, row: ContactRow) -> Result<(), Error> {
        self.check_issued(key)?;
        self.slots
            .restore_entry(key.index, key.generation.get(), row)
    }

    pub fn finish_restore(&mut self) {
        self.slots.finish_restore();
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Check name replacement and slot retirement with bounded storage"
    )]
    fn fixed_name_replacement_and_retirement_preserve_pool_capacity() -> Result<(), Error> {
        use crate::{
            Instance, OriginalPool, OriginalPoolInstance, OriginalSlot,
            model::{insert_contact_fixture, structural_core},
            state::ByteStore,
        };

        let mut instance = Instance::new();
        let mut name_instance = OriginalPoolInstance::new();
        let mut slots = [OriginalSlot::EMPTY; 2];
        let mut bytes = [0; 6];
        let mut contacts = [ContactCell::empty(), ContactCell::empty()];
        let mut core = structural_core(&mut instance)?;
        core.contacts = ContactTable::fixed(&mut contacts);
        core.charge(core.contacts.bytes()?)?;
        core.names = ByteStore::Fixed(OriginalPool::new(
            &mut name_instance,
            &mut slots,
            &mut bytes,
        ));
        let baseline = core.charged_bytes();
        let room = core.room([1; 64], None)?;
        let contact = |key| ContactRow {
            key: [key; 36],
            name: None,
            anonymous_context: None,
            #[cfg(feature = "alloc")]
            local: false,
            canonical: true,
        };
        let first = insert_contact_fixture(&mut core, contact(1))?;
        let second = insert_contact_fixture(&mut core, contact(2))?;
        core.replace_contact_name(first, b"foo")?;
        core.replace_contact_name(second, b"bar")?;
        let charged = core.charged_bytes();
        assert_eq!(
            core.replace_contact_name(first, b"long"),
            Err(Fault::Capacity.into())
        );
        assert_eq!(core.contact_name_at(first)?, Some(b"foo".as_slice()));
        assert_eq!(core.charged_bytes(), charged);
        core.replace_contact_name(first, b"")?;
        assert_eq!(core.contact_name_at(first)?, Some(b"".as_slice()));
        core.replace_contact_name(second, b"longer")?;
        assert_eq!(core.charged_bytes(), charged);

        core.forget_room(room)?;
        assert_eq!(core.charged_bytes(), baseline);
        let replacement = insert_contact_fixture(&mut core, contact(3))?;
        assert_eq!(core.contact_name_at(replacement)?, None);
        core.replace_contact_name(replacement, b"reuse!")?;
        let more = insert_contact_fixture(&mut core, contact(4))?;
        core.replace_contact_name(more, b"")?;
        Ok(())
    }
}
