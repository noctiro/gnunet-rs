//! Resolve the service configuration and the native process policy from it.

use gnunet_client::resolver::FamilyProfile;
use gnunet_config::{Configuration, Environment, ProcessEnvironment, ProjectData};
#[cfg(unix)]
use gnunet_service_runtime::account::Identity;
use gnunet_service_runtime::{account, credentials::UnixAccess};
use std::{error::Error, path::Path, sync::Arc};

/// Official service name used for configuration, listeners and diagnostics.
pub const SECTION: &[u8] = b"resolver";
/// Build the local IPC family profile from the target SDK's socket ABI.
pub fn native_family() -> Result<FamilyProfile, gnunet_types::Error> {
    let (inet, inet6) = gnunet_native::addresses::internet_address_families();
    FamilyProfile::new(inet, inet6)
}
/// Read official configuration defaults plus the selected user configuration.
/// No private upstream/path keys are introduced.
pub fn configuration(selected: Option<&Path>) -> Result<Configuration, Box<dyn Error>> {
    let project = Arc::new(ProjectData::default());
    let mut cfg = Configuration::create(project.clone(), Default::default())?;
    let user = if let Some(p) = selected {
        Some(p.to_path_buf())
    } else {
        let raw = match ProcessEnvironment.variable(b"XDG_CONFIG_HOME") {
            Some(mut b) => {
                b.push(b'/');
                b.extend_from_slice(&project.config_file);
                b
            }
            None => project.user_config_file.clone(),
        };
        let p = cfg.expand_filename(&raw, &ProcessEnvironment)?;
        p.is_file().then_some(p)
    };
    cfg.load(user.as_deref())?;
    Ok(cfg)
}
/// Explicit current-account mismatch; checking does not change process IDs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg(unix)]
pub struct ConfiguredIdentityMismatch {
    /// Configured native account's actual UID.
    pub expected_uid: u32,
    /// Configured native account's actual primary GID.
    pub expected_gid: u32,
    /// Actual real/effective IDs at this service construction boundary.
    pub actual: Identity,
}
#[cfg(unix)]
impl std::fmt::Display for ConfiguredIdentityMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Resolver USERNAME requires uid={} gid={} before target-account listeners/machine files/host; actual={:?}",
            self.expected_uid, self.expected_gid, self.actual
        )
    }
}
#[cfg(unix)]
impl Error for ConfiguredIdentityMismatch {}
/// Require the selected account's actual current real/effective IDs. Generic
/// async embedding never changes the whole process identity behind its caller.
#[cfg(unix)]
pub fn verify_configured_identity(config: &Configuration) -> Result<(), Box<dyn Error>> {
    account::verify_configured_identity(config, SECTION).map_err(|error| -> Box<dyn Error> {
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
/// Validate the configured account against the real Windows primary-token SID.
/// No process identity mutation or thread impersonation is performed.
#[cfg(windows)]
pub fn verify_configured_identity(config: &Configuration) -> Result<(), Box<dyn Error>> {
    account::verify_configured_identity(config, SECTION)?;
    Ok(())
}
/// Read this same Resolver section's kernel and Unix-filesystem matching intent.
/// Absent fields are false. The process entry uses these exact booleans for
/// finish_with_access; the Host applies them to original accepted credentials.
pub fn unix_access(config: &Configuration) -> Result<UnixAccess, Box<dyn Error>> {
    let flag = |key: &[u8]| {
        config
            .get_optional_yesno(SECTION, key)
            .map(|value| value.unwrap_or(false))
    };
    Ok(UnixAccess {
        match_uid: flag(b"UNIX_MATCH_UID")?,
        match_gid: flag(b"UNIX_MATCH_GID")?,
    })
}
