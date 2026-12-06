//! Shared native lifecycle for normal streaming command processes.
mod stdout;
use gnunet_service_startup::{ClientError, ClientStartup};
pub(crate) use stdout::Stdout;

#[expect(
    unsafe_code,
    reason = "The selected command captures inheritance exactly once before native initialization"
)]
pub(crate) fn capture() -> Result<ClientStartup, ClientError> {
    // SAFETY: STATISTICS and TRANSPORT call this first in their mutually exclusive
    // process entry paths, before configuration, threads, logging or runtime setup.
    unsafe { ClientStartup::capture() }
}
