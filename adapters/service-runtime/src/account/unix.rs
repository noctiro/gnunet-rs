//! Read the original account and compare real/effective primary IDs.
use super::configured_user;
use gnunet_config::Configuration;
use nix::unistd;
use std::{
    ffi::{CString, OsStr, OsString},
    fmt, io,
    os::unix::ffi::OsStrExt,
};

/// Observed real/effective process IDs; no supplementary or saved-ID promise.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    /// Real UID.
    pub uid: u32,
    /// Effective UID.
    pub euid: u32,
    /// Real GID.
    pub gid: u32,
    /// Effective GID.
    pub egid: u32,
}

impl Identity {
    /// Read the current IDs without changing any credentials.
    pub fn current() -> Self {
        Self {
            uid: unistd::getuid().as_raw(),
            euid: unistd::geteuid().as_raw(),
            gid: unistd::getgid().as_raw(),
            egid: unistd::getegid().as_raw(),
        }
    }
}

/// Observed account from the native account database.
#[derive(Debug)]
pub struct Account {
    name: CString,
    uid: u32,
    gid: u32,
}

impl Account {
    /// UID returned by the original lookup.
    pub const fn uid(&self) -> u32 {
        self.uid
    }

    /// Primary GID returned by the original lookup.
    pub const fn gid(&self) -> u32 {
        self.gid
    }

    /// Original opaque NUL-terminated account name, already validated.
    pub fn into_name(self) -> CString {
        self.name
    }
}

/// Invalid configured account name or an unavailable native account.
#[derive(Debug)]
pub enum AccountLookupError {
    /// The opaque Unix name contains a NUL.
    InvalidName,
    /// The native lookup failed or returned no matching account.
    Unavailable {
        /// Original opaque account name.
        name: OsString,
        /// Native lookup error when one occurred.
        cause: Option<io::Error>,
    },
}

impl fmt::Display for AccountLookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName => f.write_str("USERNAME contains NUL"),
            Self::Unavailable { .. } => f.write_str("native USERNAME account lookup unavailable"),
        }
    }
}

impl std::error::Error for AccountLookupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidName => None,
            Self::Unavailable { cause, .. } => {
                cause.as_ref().map(|error| error as &dyn std::error::Error)
            }
        }
    }
}

/// Look up one Unix account through the native account database. This can
/// consult the configured account NSS service; it never mutates credentials.
///
/// # Errors
/// Returns an invalid account name, the original lookup error or no account.
pub fn resolve_user(name: &OsStr) -> Result<Account, AccountLookupError> {
    let cname = CString::new(name.as_bytes()).map_err(|_| AccountLookupError::InvalidName)?;
    let user = gnunet_native::accounts::user_by_name(&cname)
        .map_err(|cause| AccountLookupError::Unavailable {
            name: name.to_owned(),
            cause: Some(cause),
        })?
        .ok_or_else(|| AccountLookupError::Unavailable {
            name: name.to_owned(),
            cause: None,
        })?;
    Ok(Account {
        name: cname,
        uid: user.uid(),
        gid: user.gid(),
    })
}

/// Current process IDs do not all match the configured account.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IdentityMismatch {
    /// UID selected by native account lookup.
    pub expected_uid: u32,
    /// Primary GID selected by native account lookup.
    pub expected_gid: u32,
    /// Actual current real/effective process IDs.
    pub actual: Identity,
}

impl IdentityMismatch {
    fn verify(expected_uid: u32, expected_gid: u32, actual: Identity) -> Result<(), Self> {
        if actual.uid != expected_uid
            || actual.euid != expected_uid
            || actual.gid != expected_gid
            || actual.egid != expected_gid
        {
            return Err(Self {
                expected_uid,
                expected_gid,
                actual,
            });
        }
        Ok(())
    }
}

impl fmt::Display for IdentityMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "configured USERNAME requires uid={} gid={}; actual={:?}",
            self.expected_uid, self.expected_gid, self.actual
        )
    }
}

impl std::error::Error for IdentityMismatch {}

/// Failed configured-account verification; the process identity is unchanged.
#[derive(Debug)]
pub enum IdentityError {
    /// The configured account name could not be read.
    Configuration(gnunet_config::Error),
    /// The selected Unix account could not be resolved.
    Lookup(AccountLookupError),
    /// The current real/effective IDs do not match the account.
    Mismatch(IdentityMismatch),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configuration(error) => error.fmt(f),
            Self::Lookup(error) => error.fmt(f),
            Self::Mismatch(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for IdentityError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Configuration(error) => Some(error),
            Self::Lookup(error) => Some(error),
            Self::Mismatch(error) => Some(error),
        }
    }
}

/// Verify real/effective UID and GID against a configured Unix account.
/// A missing USERNAME requires no account or process ID query.
///
/// # Errors
/// Returns the configuration, account lookup or identity mismatch failure.
pub fn verify_configured_identity(
    config: &Configuration,
    section: &[u8],
) -> Result<(), IdentityError> {
    let Some(name) = configured_user(config, section).map_err(IdentityError::Configuration)? else {
        return Ok(());
    };
    let account = resolve_user(&name).map_err(IdentityError::Lookup)?;
    IdentityMismatch::verify(account.uid(), account.gid(), Identity::current())
        .map_err(IdentityError::Mismatch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_match_checks_all_four_primary_ids() -> Result<(), Box<dyn std::error::Error>> {
        let matching = Identity {
            uid: 41,
            euid: 41,
            gid: 83,
            egid: 83,
        };
        IdentityMismatch::verify(41, 83, matching)?;
        for actual in [
            Identity {
                uid: 42,
                ..matching
            },
            Identity {
                euid: 42,
                ..matching
            },
            Identity {
                gid: 84,
                ..matching
            },
            Identity {
                egid: 84,
                ..matching
            },
        ] {
            if IdentityMismatch::verify(41, 83, actual)
                != Err(IdentityMismatch {
                    expected_uid: 41,
                    expected_gid: 83,
                    actual,
                })
            {
                return Err("the configured account did not check all primary IDs".into());
            }
        }
        Ok(())
    }
}
