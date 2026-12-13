//! Standalone dependency policy for CADET endpoint discovery.

use gnunet_config::{Configuration, usize_or};
use gnunet_setu_host::startup;
use std::error::Error;

pub(super) struct Settings {
    pub service: startup::Settings,
    pub resolver: gnunet_resolver_broker::Limits,
}

impl Settings {
    pub fn read(config: &Configuration) -> Result<Self, Box<dyn Error>> {
        let service = startup::Settings::read(config)?;
        let default = gnunet_resolver_broker::Limits::default();
        let size = |key: &[u8], fallback| -> Result<usize, Box<dyn Error>> {
            Ok(usize_or(
                config.get_optional_size(b"setu-rust", key)?,
                fallback,
            )?)
        };
        let max_queued_frames = usize_or(
            config.get_optional_number(b"setu-rust", b"RESOLVER_OUTPUT_FRAMES")?,
            default.max_queued_frames,
        )?;
        Ok(Self {
            service,
            resolver: gnunet_resolver_broker::Limits {
                max_frame_bytes: size(b"RESOLVER_FRAME_BYTES", default.max_frame_bytes)?,
                io_chunk_bytes: size(b"RESOLVER_IO_SLICE_BYTES", default.io_chunk_bytes)?,
                max_queued_frames,
            },
        })
    }
}
