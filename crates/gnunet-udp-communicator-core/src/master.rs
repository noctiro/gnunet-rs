use alloc::vec::Vec;
use gnunet_session_crypto::Prk;
use gnunet_types::Error;

/// Owns one PRK in fallibly allocated storage. Moving or growing the master
/// table moves only this handle; the PRK erases its original slot on drop.
pub(crate) struct Master(Vec<Prk>);

impl Master {
    pub(crate) fn new(key: Prk) -> Result<Self, Error> {
        let mut slot = Vec::new();
        slot.try_reserve_exact(1).map_err(|_| Error::Capacity)?;
        slot.push(key);
        Ok(Self(slot))
    }

    pub(crate) fn key(&self) -> &Prk {
        &self.0[0]
    }
}
