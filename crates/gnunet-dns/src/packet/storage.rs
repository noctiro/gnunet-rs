use crate::{Arena, Error};

// Expanded data always needs independent space. A wire slice can stay in the
// input when that input outlives the decoded view.
pub(super) trait Storage<'i, 'a> {
    fn wire(&mut self, bytes: &'i [u8]) -> Result<&'a [u8], Error>;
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

#[cfg(feature = "alloc")]
pub(super) struct ExpansionBudget<S> {
    storage: S,
    remaining: usize,
}

#[cfg(feature = "alloc")]
impl<S> ExpansionBudget<S> {
    pub(super) const fn new(storage: S, maximum: usize) -> Self {
        Self {
            storage,
            remaining: maximum,
        }
    }

    fn charge(&mut self, bytes: usize) -> Result<(), Error> {
        self.remaining = self.remaining.checked_sub(bytes).ok_or(Error::Capacity)?;
        Ok(())
    }
}

#[cfg(feature = "alloc")]
impl<'i, 'a, S: Storage<'i, 'a>> Storage<'i, 'a> for ExpansionBudget<S> {
    fn wire(&mut self, bytes: &'i [u8]) -> Result<&'a [u8], Error> {
        self.charge(bytes.len())?;
        self.storage.wire(bytes)
    }

    fn expanded(&mut self, bytes: &[u8]) -> Result<&'a [u8], Error> {
        self.charge(bytes.len())?;
        self.storage.expanded(bytes)
    }
}
