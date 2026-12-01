//! Hash-ordered element ownership shared between snapshots and mutations.

use super::Element;
use alloc::{rc::Rc, vec::Vec};
use gnunet_resources::try_reserve_bounded;
use gnunet_types::Error;

#[derive(Clone)]
pub(crate) struct ElementIndex {
    entries: Option<Rc<Vec<Rc<Element>>>>,
}

pub(crate) struct Insertion<'a> {
    entries: &'a mut Vec<Rc<Element>>,
    at: usize,
}

impl Insertion<'_> {
    pub(crate) fn insert(self, element: Rc<Element>) {
        self.entries.insert(self.at, element);
    }
}

impl ElementIndex {
    pub(crate) const fn new() -> Self {
        Self { entries: None }
    }

    pub(crate) fn as_slice(&self) -> &[Rc<Element>] {
        self.entries.as_deref().map_or(&[], Vec::as_slice)
    }

    pub(crate) fn search(&self, hash: &[u8; 64]) -> Result<usize, usize> {
        self.as_slice()
            .binary_search_by(|entry| entry.hash().cmp(hash))
    }

    pub(crate) fn reserve_insert(
        &mut self,
        at: usize,
        limit: usize,
    ) -> Result<Insertion<'_>, Error> {
        if at > self.as_slice().len() {
            return Err(Error::Stale);
        }
        Ok(Insertion {
            entries: self.prepare(limit, 1)?,
            at,
        })
    }

    pub(crate) fn remove(&mut self, at: usize, limit: usize) -> Result<(), Error> {
        let len = self.as_slice().len();
        if at >= len {
            return Err(Error::Stale);
        }
        if len == 1 {
            self.entries = None;
        } else {
            drop(self.prepare(limit, 0)?.remove(at));
        }
        Ok(())
    }

    fn prepare(&mut self, limit: usize, additional: usize) -> Result<&mut Vec<Rc<Element>>, Error> {
        if self.entries.as_mut().and_then(Rc::get_mut).is_none() {
            // Reserve the detached generation before replacing the current owner.
            let original = self.as_slice();
            let needed = original
                .len()
                .checked_add(additional)
                .ok_or(Error::Capacity)?;
            let mut detached = Vec::new();
            try_reserve_bounded(&mut detached, limit, needed)?;
            detached.extend(original.iter().cloned());
            self.entries = Some(Rc::new(detached));
        }
        let entries = self
            .entries
            .as_mut()
            .and_then(Rc::get_mut)
            .ok_or(Error::Conflict)?;
        try_reserve_bounded(entries, limit, additional)?;
        Ok(entries)
    }
}
