//! Family fallback for concrete native listener selections.

use super::IpBindings;
use std::net::SocketAddr;

/// Which selected listeners must open successfully.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpBindPlan {
    /// Every selected address must bind.
    Required(IpBindings),
    /// Skip an unavailable native family if at least one listener binds.
    Available(IpBindings),
}

/// Classify a listener failure at its source, before losing native context.
#[derive(Debug)]
pub enum BindAttemptError<E> {
    /// The operating system could not create a socket in this family.
    FamilyUnavailable(E),
    /// Socket setup, policy, binding, or another required operation failed.
    Failed(E),
}

impl<E> BindAttemptError<E> {
    /// Convert the cause while preserving the failure classification.
    pub fn map<T>(self, change: impl FnOnce(E) -> T) -> BindAttemptError<T> {
        match self {
            Self::FamilyUnavailable(error) => BindAttemptError::FamilyUnavailable(change(error)),
            Self::Failed(error) => BindAttemptError::Failed(change(error)),
        }
    }

    /// Return the cause when the caller requires the selected listener.
    #[must_use]
    pub fn into_error(self) -> E {
        match self {
            Self::FamilyUnavailable(error) | Self::Failed(error) => error,
        }
    }
}

impl IpBindPlan {
    /// The addresses selected before attempting native socket creation.
    #[must_use]
    pub const fn requested(self) -> IpBindings {
        match self {
            Self::Available(addresses) | Self::Required(addresses) => addresses,
        }
    }

    /// Open each selected listener through its owner. The owner retains the
    /// actual descriptors and drops them if this operation fails.
    ///
    /// # Errors
    /// Returns the first required failure, or the first unavailable-family
    /// error if no listener could open. The callback observes skipped families.
    pub fn try_bind<E>(
        self,
        mut open: impl FnMut(SocketAddr) -> Result<(), BindAttemptError<E>>,
        mut skipped: impl FnMut(SocketAddr, &E),
    ) -> Result<(), E> {
        let mut bound = false;
        let mut unavailable = None;
        for address in self.requested().addresses() {
            match open(address) {
                Ok(()) => bound = true,
                Err(BindAttemptError::FamilyUnavailable(error))
                    if matches!(self, Self::Available(_)) =>
                {
                    skipped(address, &error);
                    unavailable.get_or_insert(error);
                }
                Err(error) => return Err(error.into_error()),
            }
        }
        if !bound && let Some(error) = unavailable {
            return Err(error);
        }
        Ok(())
    }
}

impl From<IpBindings> for IpBindPlan {
    fn from(addresses: IpBindings) -> Self {
        Self::Required(addresses)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::IpFamilies;
    use std::io::ErrorKind;

    #[test]
    fn only_available_plans_skip_native_family_creation_failures() -> Result<(), ErrorKind> {
        let binds = IpBindings::wildcard(12345, IpFamilies::Both);
        let available = IpBindPlan::Available(binds);
        for missing in binds.addresses() {
            let attempt = |address| {
                if address == missing {
                    Err(BindAttemptError::FamilyUnavailable(ErrorKind::Unsupported))
                } else {
                    Ok(())
                }
            };
            let mut skipped = None;
            available.try_bind(attempt, |address, cause| skipped = Some((address, *cause)))?;
            assert_eq!(skipped, Some((missing, ErrorKind::Unsupported)));
            assert_eq!(
                IpBindPlan::Required(binds).try_bind(attempt, |_, _| {}),
                Err(ErrorKind::Unsupported),
            );
        }
        assert_eq!(
            available.try_bind(
                |_| Err(BindAttemptError::FamilyUnavailable(ErrorKind::Unsupported)),
                |_, _| {},
            ),
            Err(ErrorKind::Unsupported),
        );
        for kind in [
            ErrorKind::Unsupported,
            ErrorKind::AddrInUse,
            ErrorKind::PermissionDenied,
        ] {
            assert_eq!(
                available.try_bind(
                    |address| if address.is_ipv4() {
                        Ok(())
                    } else {
                        Err(BindAttemptError::Failed(kind))
                    },
                    |_, _| {},
                ),
                Err(kind),
            );
        }
        Ok(())
    }
}
