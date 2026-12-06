//! Actual immutable typed elements and inexpensive stable operation snapshots.
use crate::{
    ibf::{Key, Order},
    wire::{Abi, Element as Borrowed},
};
use alloc::{rc::Rc, vec::Vec};
use gnunet_types::Error;

mod index;
pub(crate) use index::ElementIndex;

/// One owned, immutable source element; no operation can mutate a prior snapshot.
#[derive(Debug)]
pub struct Element {
    kind: u16,
    data: Vec<u8>,
    hash: [u8; 64],
    key: Key,
}
impl Element {
    /// Copy one bounded element and compute the source's actual native16
    /// size/type + data SHA512, then the official HKDF-derived IBF key.
    pub fn new(element: Borrowed<'_>, abi: Abi) -> Result<Self, Error> {
        abi.validate()?;
        let hash = crate::element_hash(element, abi)?;
        Self::from_hash(element, hash, abi)
    }
    pub(super) fn from_hash(
        element: Borrowed<'_>,
        hash: [u8; 64],
        abi: Abi,
    ) -> Result<Self, Error> {
        let order = match abi.order {
            crate::wire::Order::Little => Order::Little,
            crate::wire::Order::Big => Order::Big,
        };
        let key = Key::from_element_hash(&hash, order)?;
        let mut data = Vec::new();
        data.try_reserve_exact(element.data.len())
            .map_err(|_| Error::Capacity)?;
        data.extend_from_slice(element.data);
        Ok(Self {
            kind: element.kind,
            data,
            hash,
            key,
        })
    }
    /// Exact official borrowed typed data.
    #[must_use]
    pub fn borrowed(&self) -> Borrowed<'_> {
        Borrowed {
            kind: self.kind,
            data: &self.data,
        }
    }
    /// Actual source-compatible SHA512 element fingerprint, not peer authority.
    #[must_use]
    pub const fn hash(&self) -> &[u8; 64] {
        &self.hash
    }
    /// Actual unsalted64-bit IBF key, not an element uniqueness guarantee.
    #[must_use]
    pub const fn key(&self) -> Key {
        self.key
    }

    #[cfg(test)]
    pub(crate) fn with_test_key(mut self, key: Key) -> Self {
        self.key = key;
        self
    }
}
/// Explicit per-set/operation content resources.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum unique elements retained in a set or union snapshot.
    pub elements: usize,
    /// Maximum actual owned element bytes.
    pub bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            elements: 4096,
            bytes: 16 * 1024 * 1024,
        }
    }
}
/// Mutable local set. An operation retains the original membership across mutations.
pub struct Set {
    elements: ElementIndex,
    bytes: usize,
    limits: Limits,
    abi: Abi,
    generation: u64,
}
impl Set {
    /// Validate the budgets for an empty set; metadata grows with membership.
    pub fn new(limits: Limits, abi: Abi) -> Result<Self, Error> {
        abi.validate()?;
        if limits.elements == 0 {
            return Err(Error::Capacity);
        }
        Ok(Self {
            elements: ElementIndex::new(),
            bytes: 0,
            limits,
            abi,
            generation: 0,
        })
    }

    /// Add a typed element once; duplicate identical elements are harmless.
    pub fn add(&mut self, element: Borrowed<'_>) -> Result<bool, Error> {
        let hash = crate::element_hash(element, self.abi)?;
        match self.elements.search(&hash) {
            Ok(index) => {
                if self.elements.as_slice()[index].borrowed() != element {
                    return Err(Error::Authentication);
                }
                Ok(false)
            }
            Err(index) => {
                let bytes = self
                    .bytes
                    .checked_add(element.data.len())
                    .ok_or(Error::Capacity)?;
                if self.len() == self.limits.elements || bytes > self.limits.bytes {
                    return Err(Error::Capacity);
                }
                let next = self.generation.checked_add(1).ok_or(Error::Overflow)?;
                let owned = Element::from_hash(element, hash, self.abi)?;
                self.elements
                    .reserve_insert(index, self.limits.elements)?
                    .insert(Rc::new(owned));
                self.bytes = bytes;
                self.generation = next;
                Ok(true)
            }
        }
    }
    /// Internal Rust mutation preserving existing snapshots. Active SETU has no
    /// REMOVE IPC; a host must not invent a new wire command for this method.
    ///
    /// # Errors
    ///
    /// Returns an error if hashing fails, the generation is exhausted, or a
    /// new membership allocation is needed and cannot be reserved.
    pub fn remove(&mut self, element: Borrowed<'_>) -> Result<bool, Error> {
        let hash = crate::element_hash(element, self.abi)?;
        let Ok(index) = self.elements.search(&hash) else {
            return Ok(false);
        };
        if self.elements.as_slice()[index].borrowed() != element {
            return Err(Error::Authentication);
        }
        let next = self.generation.checked_add(1).ok_or(Error::Overflow)?;
        self.elements.remove(index, self.limits.elements)?;
        self.bytes -= element.data.len();
        self.generation = next;
        Ok(true)
    }
    /// Retain the current membership without copying or allocating.
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            elements: self.elements.clone(),
            bytes: self.bytes,
            generation: self.generation,
            abi: self.abi,
        }
    }
    /// Current distinct element count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.elements.as_slice().len()
    }
    /// Whether this set is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.elements.as_slice().is_empty()
    }
}
/// Original immutable membership and source generation for one operation.
pub struct Snapshot {
    elements: ElementIndex,
    bytes: usize,
    generation: u64,
    abi: Abi,
}
impl Snapshot {
    pub(super) const fn index(&self) -> &ElementIndex {
        &self.elements
    }

    pub(super) fn elements(&self) -> &[Rc<Element>] {
        self.elements.as_slice()
    }

    pub(super) const fn bytes(&self) -> usize {
        self.bytes
    }

    pub(super) const fn abi(&self) -> Abi {
        self.abi
    }

    /// Original element count, independent of later local mutations.
    #[must_use]
    pub fn len(&self) -> usize {
        self.elements().len()
    }
    /// Whether the original snapshot is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.elements().is_empty()
    }
    /// Original local membership generation, not a peer/wire sequence number.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }
}
