//! Resource bounds and configuration for GNUnet DNS interception.
use gnunet_types::Error as Fault;
use std::time::{Duration, Instant};

/// Number of resolver cache slots supported by the DNS gateway.
pub const UPSTREAM_SOCKETS: usize = 16;
#[cfg(feature = "configuration")]
pub mod configuration;
#[cfg(all(
    feature = "apple-provider",
    any(
        target_os = "macos",
        all(target_os = "ios", not(target_abi = "macabi")),
        target_os = "visionos"
    )
))]
pub mod flows;

/// Explicit native per-MQ bounds. One original immutable callback frame per MQ.
#[derive(Clone, Copy, Debug)]
pub struct ServerLimits {
    /// Actual local MQ ceiling.
    pub clients: usize,
    /// Full official frame ceiling,20..65535.
    pub frame_bytes: usize,
    /// Syscall slice cap, positive.
    pub io_slice_bytes: usize,
    /// First accepted through actual INIT/read partial bound.
    pub input_lifetime: Duration,
    /// Actual callback queue through reply bound, never reset by progress.
    pub callback_lifetime: Duration,
    /// Canonical expiration poll cap.
    pub maintenance: Duration,
}
impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            clients: 16,
            frame_bytes: 65535,
            io_slice_bytes: 65535,
            input_lifetime: Duration::from_secs(10),
            callback_lifetime: Duration::from_secs(30),
            maintenance: Duration::from_millis(50),
        }
    }
}
impl ServerLimits {
    /// Validate native socket and deadline bounds before admitting a client.
    ///
    /// # Errors
    /// Returns invalid input for an unsupported bound.
    pub fn validate(self) -> Result<(), Fault> {
        if !(1..=gnunet_dns_interception::MAX_CLIENTS).contains(&self.clients)
            || !(20..=65535).contains(&self.frame_bytes)
            || self.io_slice_bytes == 0
            || self.maintenance.is_zero()
        {
            return Err(Fault::InvalidInput);
        }
        for d in [
            self.input_lifetime,
            self.callback_lifetime,
            self.maintenance,
        ] {
            if d.is_zero() || Instant::now().checked_add(d).is_none() {
                return Err(Fault::InvalidInput);
            }
        }
        Ok(())
    }
}
/// Original request policy, independent from per-MQ IO and caller waits.
#[derive(Clone, Copy, Debug)]
pub struct GatewayLimits {
    /// Canonical request lifetime from engine admission.
    pub request_lifetime: Duration,
    /// Native hard-stop from the first host receive observation, including output.
    pub request_hard_lifetime: Duration,
    /// Actual DNSSTUB cache count1..16.
    pub resolver_sockets: usize,
}
impl Default for GatewayLimits {
    fn default() -> Self {
        Self {
            request_lifetime: Duration::from_secs(30),
            request_hard_lifetime: Duration::from_secs(45),
            resolver_sockets: UPSTREAM_SOCKETS,
        }
    }
}

impl GatewayLimits {
    /// Check resolver capacity and both deadlines against the caller's clock.
    ///
    /// # Errors
    /// Returns invalid input for an inconsistent policy, or overflow if a
    /// deadline cannot be represented by the clock or GNUnet microsecond counter.
    pub fn validate(self, now: Instant) -> Result<(), Fault> {
        if !(1..=UPSTREAM_SOCKETS).contains(&self.resolver_sockets)
            || self.request_lifetime.is_zero()
            || self.request_hard_lifetime < self.request_lifetime
        {
            return Err(Fault::InvalidInput);
        }
        for duration in [self.request_lifetime, self.request_hard_lifetime] {
            if now.checked_add(duration).is_none() || u64::try_from(duration.as_micros()).is_err() {
                return Err(Fault::Overflow);
            }
        }
        Ok(())
    }
}
