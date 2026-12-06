//! Standalone store, Resolver, statistics and process shutdown settings.
use crate::{Failure, statistics};
use gnunet_config::Configuration;
use gnunet_revocation_host::configuration::{RuntimeSettings, configured_duration};
use std::{path::PathBuf, time::Duration};

pub(super) struct Settings {
    pub runtime: RuntimeSettings,
    pub store: PathBuf,
    pub grace: Duration,
    pub resolver: gnunet_resolver_broker::Limits,
    pub statistics: statistics::Limits,
    pub statistics_grace: Duration,
}
impl Settings {
    pub fn read(c: &Configuration) -> Result<Self, Failure> {
        let runtime = RuntimeSettings::read(c)?;
        let store = if c.get(b"revocation-rust", b"STORE_DIRECTORY").is_some() {
            c.get_filename(
                b"revocation-rust",
                b"STORE_DIRECTORY",
                &gnunet_config::ProcessEnvironment,
            )?
        } else {
            let path = c.get_filename(
                b"revocation",
                b"DATABASE",
                &gnunet_config::ProcessEnvironment,
            )?;
            let mut path = path.into_os_string();
            path.push(".rust-store");
            PathBuf::from(path)
        };
        let resolver = gnunet_resolver_broker::Limits {
            max_frame_bytes: 65535,
            io_chunk_bytes: runtime.limits.io_slice_bytes,
            max_queued_frames: 8,
        };
        let timing = |key: &[u8]| configured_duration(c, key, Duration::from_secs(5));
        Ok(Self {
            runtime,
            store,
            grace: timing(b"SHUTDOWN_GRACE")?,
            resolver,
            statistics: statistics::Limits {
                operation: timing(b"STATISTICS_TIMEOUT")?,
                ..Default::default()
            },
            statistics_grace: timing(b"STATISTICS_SHUTDOWN_GRACE")?,
        })
    }
}
