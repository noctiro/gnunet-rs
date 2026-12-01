use gnunet_resources::PackedSlot;
use gnunet_types::Error;
use std::{
    fmt,
    sync::atomic::{AtomicU64, Ordering},
};
/// Stable caller-owned allocation domain, reusable by bounded dynamic clients.
/// Checked unique IDs are private Rust metadata and never enter official wire.
#[derive(Debug, Default)]
pub struct Instance {
    next: AtomicU64,
}
impl Instance {
    /// Fresh domain. No key/clock/native operation occurs.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next: AtomicU64::new(0),
        }
    }
    fn allocate(&self) -> Result<u64, Error> {
        self.next
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map(|old| old + 1)
            .map_err(|_| Error::Overflow)
    }
}
#[derive(Clone, Copy)]
pub(crate) struct Scope<'id> {
    pub domain: &'id Instance,
    pub owner: u64,
}
impl<'id> Scope<'id> {
    pub fn new(domain: &'id Instance) -> Result<Self, Error> {
        Ok(Self {
            domain,
            owner: domain.allocate()?,
        })
    }
    pub fn epoch(self) -> Result<Epoch<'id>, Error> {
        Ok(Epoch {
            scope: self,
            serial: self.domain.allocate()?,
        })
    }
    pub fn operation(self, slot: PackedSlot) -> Result<Operation<'id>, Error> {
        Ok(Operation {
            scope: self,
            serial: self.domain.allocate()?,
            slot,
        })
    }
    pub fn same(self, other: Self) -> bool {
        core::ptr::eq(self.domain, other.domain) && self.owner == other.owner
    }
}
/// Original actually attached physical NAMECACHE MQ.
#[derive(Clone, Copy)]
pub struct Epoch<'id> {
    scope: Scope<'id>,
    serial: u64,
}

impl Epoch<'_> {
    /// Original diagnostic allocation, not a wire RID or authority constructor.
    #[must_use]
    pub const fn diagnostic(self) -> u64 {
        self.serial
    }
}

impl PartialEq for Epoch<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.scope.same(other.scope) && self.serial == other.serial
    }
}

impl Eq for Epoch<'_> {}

impl fmt::Debug for Epoch<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Epoch")
            .field("allocation", &self.serial)
            .finish_non_exhaustive()
    }
}

/// Original bounded NAMECACHE operation.
#[derive(Clone, Copy)]
pub struct Operation<'id> {
    scope: Scope<'id>,
    pub(crate) serial: u64,
    pub(crate) slot: PackedSlot,
}

impl Operation<'_> {
    /// Original diagnostic allocation, not a wire RID or authority constructor.
    #[must_use]
    pub const fn diagnostic(self) -> u64 {
        self.serial
    }
}

impl PartialEq for Operation<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.scope.same(other.scope) && self.serial == other.serial && self.slot == other.slot
    }
}

impl Eq for Operation<'_> {}

impl fmt::Debug for Operation<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Operation")
            .field("allocation", &self.serial)
            .finish_non_exhaustive()
    }
}
