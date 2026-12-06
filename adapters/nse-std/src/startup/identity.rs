//! Read-only configured-account verification, independent of service work.
use gnunet_config::Configuration;
use gnunet_service_runtime::account;
#[cfg(unix)]
use gnunet_service_runtime::account::Identity as ProcessIdentity;
use std::error::Error;
/// Current process does not have the selected native account's actual primary
/// IDs. This is not a supplementary/saved-ID or capability guarantee.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfiguredIdentityMismatch {
    /// Actual UID selected by native account lookup.
    pub expected_uid: u32,
    /// Actual primary GID selected by native account lookup.
    pub expected_gid: u32,
    /// Actual current real/effective process IDs.
    pub actual: ProcessIdentity,
}
#[cfg(unix)]
impl std::fmt::Display for ConfiguredIdentityMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "NSE USERNAME requires uid={} gid={} before deferred Unix/proof/native service initialization; actual={:?}",
            self.expected_uid, self.expected_gid, self.actual
        )
    }
}
#[cfg(unix)]
impl Error for ConfiguredIdentityMismatch {}
/// Verify that the embedding caller already applied the configured account
/// before proof/workers/native service initialization. This read-only check never
/// changes process identity from an async host. The standard executable can
/// retain its original inherited/prebound TCP listeners before applying the
/// native sequence; new Unix paths and proof/native clients still follow this
/// actual real/effective UID/GID check. Refusal never invents a privilege report.
pub fn verify_configured_identity(config: &Configuration) -> Result<(), Box<dyn Error>> {
    #[cfg(windows)]
    account::verify_configured_identity(config, b"NSE")?;
    #[cfg(unix)]
    account::verify_configured_identity(config, b"NSE").map_err(|error| -> Box<dyn Error> {
        match error {
            account::IdentityError::Configuration(error) => error.into(),
            account::IdentityError::Lookup(error) => error.into(),
            account::IdentityError::Mismatch(mismatch) => Box::new(ConfiguredIdentityMismatch {
                expected_uid: mismatch.expected_uid,
                expected_gid: mismatch.expected_gid,
                actual: mismatch.actual,
            }),
        }
    })?;
    Ok(())
}
