//! GNUnet's 32-bit byte rate, independent of clocks and operating systems.

use crate::{Bytes, Duration, Error, RelativeTime};

/// Bytes per second. Ordering and arithmetic use host values, not wire octets.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Bandwidth(u32);

impl Bandwidth {
    /// No available throughput. A TRANSPORT preference may still request a link.
    pub const ZERO: Self = Self(0);
    /// Maximum representable GNUnet rate, not an infinity sentinel.
    pub const MAX: Self = Self(u32::MAX);

    /// Construct a byte rate in host order.
    #[must_use]
    pub const fn from_bytes_per_second(value: u32) -> Self {
        Self(value)
    }

    /// Return the byte rate in host order.
    #[must_use]
    pub const fn bytes_per_second(self) -> u32 {
        self.0
    }

    /// Decode the four network-order bytes of a bandwidth preference.
    #[must_use]
    pub const fn from_be_bytes(bytes: [u8; 4]) -> Self {
        Self(u32::from_be_bytes(bytes))
    }

    /// Encode the official network-order bandwidth field.
    #[must_use]
    pub const fn to_be_bytes(self) -> [u8; 4] {
        self.0.to_be_bytes()
    }

    /// Combine quotas without admitting a wrapped rate.
    pub fn checked_add(self, other: Self) -> Result<Self, Error> {
        self.0.checked_add(other.0).map(Self).ok_or(Error::Overflow)
    }

    /// Reproduce the public C bandwidth sum's unsigned 32-bit addition.
    /// Prefer [`Self::checked_add`] for resource admission.
    #[must_use]
    pub const fn wrapping_add(self, other: Self) -> Self {
        Self(self.0.wrapping_add(other.0))
    }

    /// Bytes earned over a finite interval, rounding a half byte up.
    /// Intermediate products are widened; only an unrepresentable result fails.
    pub fn available_for(self, interval: Duration) -> Result<Bytes, Error> {
        let product = u128::from(self.0) * u128::from(interval.0);
        let second = u128::from(Duration::SECOND.0);
        let bytes = (product + second / 2) / second;
        u64::try_from(bytes).map(Bytes).map_err(|_| Error::Overflow)
    }

    /// Time to transmit the given bytes, rounded down to whole microseconds.
    /// A zero rate always returns [`RelativeTime::FOREVER`]. A finite result
    /// reaching or exceeding that reserved value returns [`Error::Overflow`].
    pub fn delay_for(self, size: Bytes) -> Result<RelativeTime, Error> {
        if self == Self::ZERO {
            return Ok(RelativeTime::FOREVER);
        }
        let micros = u128::from(size.0) * u128::from(Duration::SECOND.0) / u128::from(self.0);
        let delay = RelativeTime::from_micros(u64::try_from(micros).map_err(|_| Error::Overflow)?);
        if delay.is_forever() {
            return Err(Error::Overflow);
        }
        Ok(delay)
    }
}
