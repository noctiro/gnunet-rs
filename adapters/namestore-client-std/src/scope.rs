use gnunet_resources::PackedSlot;
use gnunet_types::Error;
use std::{
    num::NonZeroU64,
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
    fn allocate(&self) -> Result<NonZeroU64, Error> {
        let previous = self
            .next
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Error::Overflow)?;
        NonZeroU64::new(previous + 1).ok_or(Error::Overflow)
    }
}
#[derive(Clone, Copy)]
pub(crate) struct Scope<'id> {
    domain: &'id Instance,
    owner: NonZeroU64,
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
    pub fn control(self) -> Result<Control<'id>, Error> {
        Ok(Control {
            scope: self,
            serial: self.domain.allocate()?,
        })
    }
    pub fn same(self, other: Self) -> bool {
        core::ptr::eq(self.domain, other.domain) && self.owner == other.owner
    }
}
macro_rules! token {
    ($name:ident, $doc:literal $(, $field:ident: $ty:ty)*) => {
        #[doc=$doc]
        #[derive(Clone, Copy)]
        pub struct $name<'id> {
            pub(crate) scope: Scope<'id>,
            pub(crate) serial: NonZeroU64,
            $(pub(crate) $field: $ty,)*
        }
        impl PartialEq for $name<'_> {
            fn eq(&self, other: &Self) -> bool {
                self.scope.same(other.scope) && self.serial == other.serial
                    $(&& self.$field == other.$field)*
            }
        }
        impl Eq for $name<'_> {}
        impl std::fmt::Debug for $name<'_> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("allocation", &self.serial)
                    .finish_non_exhaustive()
            }
        }
        impl $name<'_> {
            /// Original diagnostic allocation, not a wire RID or authority constructor.
            #[must_use]
            pub const fn diagnostic(self) -> u64 {
                self.serial.get()
            }
        }
    };
}
token!(Epoch, "Original actually attached physical NAMESTORE MQ.");
token!(Operation, "Original bounded NAMESTORE operation.", slot: PackedSlot);

token!(
    Control,
    "One original immutable NAMESTORE stream NEXT/STOP frame."
);
