//! Bounds shared by Apple provider preflight and live UDP/TCP admission.
use gnunet_apple_dns_proxy::{MAX_TCP_CHUNK_BYTES, ReadLimits};
use gnunet_dns_interception as core;
use gnunet_types::Error as Fault;
use std::{
    io,
    time::{Duration, Instant},
};

/// Bounds for original application flows and each asynchronous read batch.
#[derive(Clone, Copy, Debug)]
pub struct FlowLimits {
    /// Maximum live flows, including closing flows with outstanding callbacks.
    pub flows: usize,
    /// Original native read bounds, independent of the engine payload budget.
    pub read: ReadLimits,
    /// Finite time allowed for opening an accepted application flow.
    pub open_timeout: Duration,
    /// Hard lifetime of an explicitly enabled original-destination DNS exchange.
    pub multicast_timeout: Option<Duration>,
}
impl Default for FlowLimits {
    fn default() -> Self {
        Self {
            flows: 32,
            read: ReadLimits {
                datagrams: 16,
                datagram_bytes: core::MAX_DNS_BYTES,
                batch_bytes: 128 * 1024,
            },
            open_timeout: Duration::from_secs(5),
            multicast_timeout: None,
        }
    }
}
impl FlowLimits {
    /// Validate the whole UDP flow set without allocating rows or starting callbacks.
    ///
    /// # Errors
    /// Returns invalid input or overflow for an unsupported bound.
    pub fn validate(self) -> Result<(), Fault> {
        if self.flows == 0
            || self.read.validate().is_err()
            || !(12..=core::MAX_DNS_BYTES).contains(&self.read.datagram_bytes)
            || self.open_timeout.is_zero()
            || Instant::now().checked_add(self.open_timeout).is_none()
            || self.multicast_timeout.is_some_and(|lifetime| {
                lifetime.is_zero() || Instant::now().checked_add(lifetime).is_none()
            })
        {
            return Err(Fault::InvalidInput);
        }
        self.flows
            .checked_mul(self.read.batch_bytes)
            .ok_or(Fault::Overflow)?;
        Ok(())
    }
}

/// Per-flow memory and absolute operation bounds; reads share the idle bound.
#[derive(Clone, Copy, Debug)]
pub struct RelayLimits {
    /// Maximum bytes per transfer, independent of the native application delivery size.
    pub buffer_bytes: usize,
    /// Fixed original flow-open and upstream-readiness deadline.
    pub open_timeout: Duration,
    /// Fixed write/half-close deadline; partial progress does not renew it.
    pub write_timeout: Duration,
    /// Maximum interval without observed byte or EOF activity.
    pub idle_timeout: Duration,
}
impl Default for RelayLimits {
    fn default() -> Self {
        Self {
            buffer_bytes: 64 * 1024,
            open_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(300),
        }
    }
}
impl RelayLimits {
    /// Validate one relay's buffer and deadlines before opening its flow.
    ///
    /// # Errors
    /// Returns invalid input for an unsupported buffer or deadline.
    pub fn validate(self, now: Instant) -> io::Result<Self> {
        if !(1..=MAX_TCP_CHUNK_BYTES).contains(&self.buffer_bytes) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        for duration in [self.open_timeout, self.write_timeout, self.idle_timeout] {
            if duration.is_zero() || now.checked_add(duration).is_none() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
        }
        Ok(self)
    }

    /// Validate the pool's slot representation and aggregate relay buffer bound.
    ///
    /// # Errors
    /// Returns invalid input for an unsupported pool.
    pub fn validate_pool(self, capacity: usize, now: Instant) -> io::Result<()> {
        self.validate(now)?;
        if capacity == 0 || u32::try_from(capacity).is_err() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // One application delivery, one in-flight upstream write copy, and
        // one received chunk plus its native application write copy.
        self.buffer_bytes
            .checked_mul(3)
            .and_then(|bytes| bytes.checked_add(MAX_TCP_CHUNK_BYTES))
            .and_then(|bytes| bytes.checked_mul(capacity))
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_capacity_does_not_expand_ipc_admission() {
        let mut limits = FlowLimits::default();
        limits.read.datagram_bytes = core::MAX_DNS_BYTES + 1;

        assert!(limits.read.validate().is_ok());
        assert_eq!(limits.validate(), Err(Fault::InvalidInput));
    }
}
