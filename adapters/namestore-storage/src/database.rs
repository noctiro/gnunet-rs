//! One service or offline owner of the original NAMESTORE writer lease.
mod configuration;
#[cfg(feature = "postgres")]
pub mod postgres;
#[cfg(any(feature = "postgres", feature = "sqlite"))]
mod sql_rows;
#[cfg(feature = "sqlite")]
pub mod sqlite;
#[cfg(test)]
mod tests;
pub use crate::Error;
pub use configuration::{Options, Selection};

use crate::{backend, critical_type, snapshot};
use gnunet_namestore::{Core, Limits, RecordType, Row};
use gnunet_types::Error as Fault;

type Opened<T> = (backend::Store, backend::Loaded<Option<T>>);

/// One explicit offline operation on the selected Rust NAMESTORE.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Maintenance {
    /// Open and close the backend using its configured initialization policy.
    Open,
    /// Initialize an absent canonical image, or validate an existing one.
    Initialize,
    /// Publish an empty inventory in place of the original canonical image.
    Reset,
}

/// Validated service inventory and the same exclusive store that supplied it.
pub struct Recovered {
    core: Core,
    store: backend::Store,
    recovered_temporaries: usize,
}

impl Recovered {
    /// Number of recognized pending snapshots retired during the original open.
    #[must_use]
    pub const fn recovered_temporaries(&self) -> usize {
        self.recovered_temporaries
    }

    /// Transfer the recovered inventory and its writer to the service frontend.
    #[must_use]
    pub fn into_parts(self) -> (Core, backend::Store) {
        (self.core, self.store)
    }
}

impl Options {
    /// Open and recover service authority under one exclusive writer lease.
    /// A new store commits an empty image; existing stores require an intact one.
    ///
    /// # Errors
    /// Returns the original native, storage or inventory validation failure.
    pub fn recover(&self) -> Result<Recovered, Error> {
        self.recover_with(critical_type)
    }

    /// Recover with an embedder's original record registry. The same predicate
    /// remains on the recovered core for its future request handling.
    ///
    /// # Errors
    /// Returns the original native, storage or inventory validation failure.
    pub fn recover_with(&self, critical: fn(RecordType) -> bool) -> Result<Recovered, Error> {
        let (mut store, loaded) = self.open_rows()?;
        let recovered_temporaries = loaded.recovered_temporaries();
        let created = loaded.created_directory();
        let core = match loaded.into_body() {
            Some(rows) => Core::new(self.limits, rows, critical)?,
            None if created => publish_empty(&mut store, self.limits, critical)?,
            None => {
                return Err(Fault::Storage.into());
            }
        };
        Ok(Recovered {
            core,
            store,
            recovered_temporaries,
        })
    }

    /// Complete one offline action while holding the original writer lease.
    /// Reset replaces the original image in one transaction. Its error preserves
    /// the store's publication exposure, including an uncertain replacement.
    ///
    /// # Errors
    /// Returns the original native, storage or inventory validation failure.
    pub fn maintain(&self, action: Maintenance) -> Result<(), Error> {
        match action {
            Maintenance::Open | Maintenance::Initialize => {
                let (mut store, loaded) = self.open_rows()?;
                if let Some(rows) = loaded.into_body() {
                    let _validated = Core::new(self.limits, rows, critical_type)?;
                } else {
                    let _empty = publish_empty(&mut store, self.limits, critical_type)?;
                }
            }
            Maintenance::Reset => {
                // The envelope must be intact even if the inventory is unreadable.
                let (mut store, _) = self.open_decoded(|_| Ok(()))?;
                let _empty = publish_empty(&mut store, self.limits, critical_type)?;
            }
        }
        Ok(())
    }

    fn open_rows(&self) -> Result<Opened<Vec<Row>>, Error> {
        self.open_decoded(|body| snapshot::decode(body, self.limits))
    }

    fn open_decoded<T>(
        &self,
        decode: impl FnOnce(&mut backend::RecoveryBody<'_>) -> Result<T, Error>,
    ) -> Result<Opened<T>, Error> {
        gnunet_native::filesystem::private_parents(&self.directory)?;
        backend::Store::open_decoded(
            backend::Namespace::Namestore,
            &self.directory,
            self.backend,
            decode,
        )
    }
}

fn publish_empty(
    store: &mut backend::Store,
    limits: Limits,
    critical: fn(RecordType) -> bool,
) -> Result<Core, Error> {
    let core = Core::new(limits, Vec::new(), critical)?;
    let image = snapshot::encode_snapshot(&core.snapshot()?, snapshot::MIN_BODY_BYTES)?;
    let generation = store.generation();
    let receipt = store.commit(generation, image).map_err(Error::Storage)?;
    if receipt.namespace() != backend::Namespace::Namestore
        || generation.checked_add(1) != Some(receipt.generation())
        || store.generation() != receipt.generation()
    {
        return Err(Fault::OutcomeUnknown.into());
    }
    Ok(core)
}
