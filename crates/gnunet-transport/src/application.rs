//! TRANSPORT policy for untrusted peer and address hints.
use gnunet_types::Error;

#[cfg(feature = "alloc")]
mod demand;
#[cfg(feature = "alloc")]
pub(crate) use demand::Demands;
#[cfg(feature = "alloc")]
pub use demand::{Discovery, DiscoveryCursor};
/// Result of considering an untrusted address for a live original suggestion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressAdmission {
    /// A new immutable1206 request was admitted, with no authentication claim.
    Issued,
    /// Existing original queue/create already covers this address.
    Existing,
    /// No matching communicator, own peer or unsupported address prefix.
    Unsupported,
    /// Permanently incompatible with the current local resource configuration.
    Declined(Error),
    /// Temporary finite control/create/output capacity is unavailable.
    Deferred,
}
