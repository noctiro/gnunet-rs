use crate::Failure;
use gnunet_config::Configuration;
use gnunet_topology_host::{Lifetime, Limits};
use std::time::Duration;
pub(super) struct Settings {
    pub limits: Limits,
    pub lifetime: Lifetime,
    pub startup: Duration,
    pub resolver: gnunet_resolver_broker::Limits,
}
fn startup(c: &Configuration) -> Result<Duration, Failure> {
    let n = c
        .get_optional_time(b"topology-rust", b"STARTUP_TIMEOUT")?
        .unwrap_or(30_000_000);
    if n == 0
        || n == u64::MAX
        || std::time::Instant::now()
            .checked_add(Duration::from_micros(n))
            .is_none()
    {
        return Err("TOPOLOGY time limits must be finite nonzero".into());
    }
    Ok(Duration::from_micros(n))
}
impl Settings {
    pub fn read(c: &Configuration) -> Result<Self, Failure> {
        let limits = Limits::configured(c)?;
        Ok(Self {
            limits,
            lifetime: Lifetime::configured(c)?,
            startup: startup(c)?,
            resolver: gnunet_resolver_broker::Limits {
                max_frame_bytes: 65535,
                io_chunk_bytes: limits.io_slice,
                max_queued_frames: 8,
            },
        })
    }
}
