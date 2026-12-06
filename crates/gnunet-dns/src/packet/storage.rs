use crate::{Arena, Error};

// A contiguous slice can stay in the input when it outlives the decoded view.
// Compressed references still count as expansion even when borrowed.
pub(super) trait Storage<'i, 'a> {
    fn wire(&mut self, bytes: &'i [u8]) -> Result<&'a [u8], Error>;
    fn compressed(&mut self, bytes: &'i [u8]) -> Result<&'a [u8], Error> {
        self.wire(bytes)
    }
    fn expanded(&mut self, bytes: &[u8]) -> Result<&'a [u8], Error>;
}

impl<'a> Storage<'_, 'a> for Arena<'a> {
    fn wire(&mut self, bytes: &[u8]) -> Result<&'a [u8], Error> {
        self.copy(bytes)
    }

    fn expanded(&mut self, bytes: &[u8]) -> Result<&'a [u8], Error> {
        self.copy(bytes)
    }
}

pub(super) struct Borrowed<'s, 'a>(pub(super) &'s mut Arena<'a>);

impl<'i: 'a, 'a> Storage<'i, 'a> for Borrowed<'_, 'a> {
    fn wire(&mut self, bytes: &'i [u8]) -> Result<&'a [u8], Error> {
        Ok(bytes)
    }

    fn expanded(&mut self, bytes: &[u8]) -> Result<&'a [u8], Error> {
        self.0.copy(bytes)
    }
}

pub(super) struct ExpansionBudget<S> {
    storage: S,
    remaining: usize,
    count_wire_fields: bool,
}

impl<S> ExpansionBudget<S> {
    #[cfg(feature = "alloc")]
    pub(super) const fn all_fields(storage: S, maximum: usize) -> Self {
        Self {
            storage,
            remaining: maximum,
            count_wire_fields: true,
        }
    }

    pub(super) const fn expanded_fields(storage: S, maximum: usize) -> Self {
        Self {
            storage,
            remaining: maximum,
            count_wire_fields: false,
        }
    }

    fn charge(&mut self, bytes: usize) -> Result<(), Error> {
        self.remaining = self.remaining.checked_sub(bytes).ok_or(Error::Capacity)?;
        Ok(())
    }
}

impl<'i, 'a, S: Storage<'i, 'a>> Storage<'i, 'a> for ExpansionBudget<S> {
    fn wire(&mut self, bytes: &'i [u8]) -> Result<&'a [u8], Error> {
        if self.count_wire_fields {
            self.charge(bytes.len())?;
        }
        self.storage.wire(bytes)
    }

    fn compressed(&mut self, bytes: &'i [u8]) -> Result<&'a [u8], Error> {
        self.charge(bytes.len())?;
        self.storage.compressed(bytes)
    }

    fn expanded(&mut self, bytes: &[u8]) -> Result<&'a [u8], Error> {
        self.charge(bytes.len())?;
        self.storage.expanded(bytes)
    }
}
