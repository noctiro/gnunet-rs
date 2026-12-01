//! Non-ZST original client scopes, never encoded as private wire fields.
use gnunet_resources::PackedSlot;
use gnunet_types::Error;
/// Exclusively borrowed identity storage for one original native client.
#[derive(Debug)]
pub struct Instance {
    _private: u8,
}
impl Instance {
    /// Fresh client brand, without global counters or native effects.
    #[must_use]
    pub const fn new() -> Self {
        Self { _private: 0 }
    }
}
impl Default for Instance {
    fn default() -> Self {
        Self::new()
    }
}
macro_rules! token {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug)]
        pub struct $name<'a> {
            owner: &'a Instance,
            serial: u64,
        }
        impl PartialEq for $name<'_> {
            fn eq(&self, other: &Self) -> bool {
                core::ptr::eq(self.owner, other.owner) && self.serial == other.serial
            }
        }
        impl Eq for $name<'_> {}
        impl $name<'_> {
            /// Diagnostic serial, incapable of reconstructing original authority.
            #[must_use]
            pub const fn diagnostic(self) -> u64 {
                self.serial
            }
        }
    };
}
/// One original STORE, iterator or monitor intent; not a raw wire RID.
#[derive(Clone, Copy, Debug)]
pub struct Operation<'a> {
    owner: &'a Instance,
    rid: u32,
    slot: PackedSlot,
}
impl PartialEq for Operation<'_> {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self.owner, other.owner) && self.rid == other.rid
    }
}
impl Eq for Operation<'_> {}
impl Operation<'_> {
    /// Diagnostic serial, incapable of reconstructing original authority.
    #[must_use]
    pub const fn diagnostic(self) -> u64 {
        self.rid as u64 + 1
    }
    pub(crate) const fn rid(self) -> u32 {
        self.rid
    }
    pub(crate) const fn slot(self) -> PackedSlot {
        self.slot
    }
}
token!(
    Epoch,
    "One actually attached physical MQ of this original client."
);
token!(
    WriteId,
    "One immutable original native frame, including its exact original MQ."
);
pub(crate) struct Scope<'a> {
    owner: Option<&'a Instance>,
    next_rid: u64,
    epoch: u64,
    write: u64,
}
impl<'a> Scope<'a> {
    pub(crate) fn new(instance: &'a mut Instance) -> Self {
        Self {
            owner: Some(instance),
            next_rid: 0,
            epoch: 0,
            write: 0,
        }
    }
    /// Transfer the only issuer, keeping counters used by outstanding receipts.
    pub(crate) fn take(&mut self) -> Result<Self, Error> {
        Ok(Self {
            owner: Some(self.owner.take().ok_or(Error::Closed)?),
            next_rid: self.next_rid,
            epoch: self.epoch,
            write: self.write,
        })
    }
    pub(crate) fn rid(&self) -> Result<u32, Error> {
        self.owner.ok_or(Error::Closed)?;
        u32::try_from(self.next_rid).map_err(|_| Error::Overflow)
    }
    pub(crate) fn operation(&mut self, rid: u32, slot: PackedSlot) -> Result<Operation<'a>, Error> {
        if self.rid()? != rid {
            return Err(Error::Stale);
        }
        self.next_rid += 1;
        Ok(Operation {
            owner: self.owner.ok_or(Error::Closed)?,
            rid,
            slot,
        })
    }
    pub(crate) fn epoch(&mut self) -> Result<Epoch<'a>, Error> {
        let owner = self.owner.ok_or(Error::Closed)?;
        self.epoch = self.epoch.checked_add(1).ok_or(Error::Overflow)?;
        Ok(Epoch {
            owner,
            serial: self.epoch,
        })
    }
    pub(crate) fn write(&mut self) -> Result<WriteId<'a>, Error> {
        let owner = self.owner.ok_or(Error::Closed)?;
        self.write = self.write.checked_add(1).ok_or(Error::Overflow)?;
        Ok(WriteId {
            owner,
            serial: self.write,
        })
    }
}
