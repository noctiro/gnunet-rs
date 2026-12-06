//! Recover the selected storage and import configured HELLOs before starting its worker.
use crate::{Failure, reporting::Reports, settings::Settings};
use gnunet_hello::SignatureProfile;
use gnunet_peerstore::Storage;
use gnunet_peerstore_host::{
    backend::Store,
    bootstrap::{Event, Import},
};
use gnunet_service_runtime::clock::RuntimeClock;

pub(crate) fn open(
    settings: &Settings,
    clock: &dyn RuntimeClock,
    reports: &Reports,
) -> Result<Store, Failure> {
    let mut storage = Store::open(&settings.location, settings.backend)?;
    let now = clock.sample()?.now;
    let storage_error = |storage: &mut Store, classified| -> Failure {
        match storage.take_failure() {
            Some(failure) => Box::new(failure),
            None => Box::new(classified),
        }
    };
    // Release expired capacity before the startup imports consume it.
    storage
        .expire(now.as_micros())
        .map_err(|error| storage_error(&mut storage, error))?;
    for event in Import::open(settings.hellos.as_ref(), SignatureProfile::Gnunet029, now)? {
        match event? {
            Event::Included(included) => {
                storage
                    .import_hello(&included)
                    .map_err(|error| storage_error(&mut storage, error))?;
            }
            Event::Skipped { path, reason } => {
                reports.warning(
                    "peerstore.hello.invalid",
                    format_args!("peerstore skip included HELLO {path:?}: {reason:?}"),
                );
                reports.startup_check()?;
            }
        }
    }
    Ok(storage)
}
