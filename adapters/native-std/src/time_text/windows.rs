//! Wide native calendar output with shared local byte encoding and date assembly.
use crate::{
    calendar::{Calendar as NativeCalendar, Zone},
    os_bytes,
};
use std::{fmt, io, sync::Arc};

/// Native calendar used for bounded byte-oriented formatting.
pub struct Calendar {
    local: Result<NativeCalendar, Arc<io::Error>>,
}
#[derive(Debug)]
struct RetainedError(Arc<io::Error>);
impl fmt::Display for RetainedError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(output)
    }
}
impl std::error::Error for RetainedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}

impl Calendar {
    pub(super) fn from_epoch(seconds: i64, utc: bool) -> io::Result<Self> {
        Ok(Self {
            local: NativeCalendar::from_epoch(seconds, if utc { Zone::Utc } else { Zone::Local })
                .map_err(Arc::new),
        })
    }
    /// Format native calendar text within the specified byte capacity (including the terminator).
    pub fn format(&self, pattern: &[u8], capacity: usize) -> io::Result<Vec<u8>> {
        let local = self
            .local
            .as_ref()
            .map_err(|error| io::Error::new(error.kind(), RetainedError(Arc::clone(error))))?;
        let pattern = os_bytes::decode(
            &pattern[..pattern
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(pattern.len())],
        )?;
        let result = local.format(&pattern, capacity.min(32768))?;
        let bytes = os_bytes::encode(&result).into_owned();
        if bytes.len() >= capacity {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "calendar output exceeds byte capacity",
            ));
        }
        Ok(bytes)
    }
}
