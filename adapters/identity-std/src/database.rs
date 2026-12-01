//! Recovery of the IDENTITY inventory and its original writer lease.

use crate::{Error, backend, snapshot};
use gnunet_identity::{Core, Limits};
use gnunet_types::Error as Fault;
use std::path::Path;

/// Validated inventory and the store that supplied it.
pub struct Recovered {
    core: Core,
    store: backend::Store,
    recovered_temporaries: usize,
}

impl Recovered {
    /// Number of recognized pending snapshots retired during recovery.
    #[must_use]
    pub const fn recovered_temporaries(&self) -> usize {
        self.recovered_temporaries
    }

    /// Transfer the inventory and its exclusive store to the service frontend.
    #[must_use]
    pub fn into_parts(self) -> (Core, backend::Store) {
        (self.core, self.store)
    }
}

/// Largest possible serialized body for these inventory limits.
///
/// # Errors
/// Returns [`Fault::Overflow`] if the size cannot be represented.
pub fn maximum_body_bytes(limits: Limits) -> Result<usize, Fault> {
    limits
        .name_bytes
        .checked_add(snapshot::ROW_BYTES)
        .and_then(|len| len.checked_mul(limits.egos))
        .and_then(|len| len.checked_add(snapshot::EMPTY_BYTES))
        .ok_or(Fault::Overflow)
}

/// Recover the private inventory under one exclusive writer lease.
/// A newly created directory commits an empty inventory before startup.
///
/// # Errors
/// Refuses an invalid inventory or an existing marked directory without an image.
/// Returns any storage failure from recovery or first publication.
pub fn recover(
    directory: impl AsRef<Path>,
    storage: backend::Limits,
    limits: Limits,
) -> Result<Recovered, Error> {
    if storage.body_bytes < snapshot::EMPTY_BYTES {
        return Err(Fault::Capacity.into());
    }
    let (mut store, loaded) =
        backend::Store::open_decoded(backend::Namespace::Identity, directory, storage, |body| {
            snapshot::decode(body, limits)
        })?;
    let recovered_temporaries = loaded.recovered_temporaries();
    let created = loaded.created_directory();
    let core = match loaded.into_body() {
        Some(egos) => Core::new(limits, egos)?,
        None if created => {
            let core = Core::new(limits, Vec::new())?;
            let image = snapshot::prepare(&core.snapshot(), storage.body_bytes)?;
            let committed = store.commit(0, image).map_err(Error::Storage)?;
            if committed.namespace() != backend::Namespace::Identity
                || committed.generation() != 1
                || store.generation() != 1
            {
                return Err(Fault::OutcomeUnknown.into());
            }
            core
        }
        None => return Err(Fault::OutcomeUnknown.into()),
    };
    Ok(Recovered {
        core,
        store,
        recovered_temporaries,
    })
}
