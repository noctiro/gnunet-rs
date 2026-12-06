use crate::{Error, Fault};

pub(crate) const MAX_URI_BYTES: usize = 8192;
pub(crate) const MAX_SOAP_BODY_BYTES: usize = 1024 * 1024;
const MIN_HTTP1_BUFFER_BYTES: usize = 8192;

/// Finite protocol and per-job native work budgets.
#[derive(Clone, Copy, Debug)]
pub struct HttpLimits {
    /// Maximum original/redirect URL bytes, at most 8192.
    pub uri_bytes: usize,
    /// Complete decoded HTTP body cap; official default 500000.
    pub body_bytes: usize,
    /// Maximum immutable SOAP request-body bytes (also capped at 1 MiB).
    pub request_body_bytes: usize,
    /// Native bytes in each direction, including proxy/TLS overhead.
    pub wire_bytes: usize,
    /// Maximum distinct address socket attempts for the entire redirect/proxy job.
    pub probes: usize,
    /// HTTP request/response header count cap.
    pub headers: usize,
    /// Mature HTTP parser read-buffer cap, at least 8192.
    pub header_bytes: usize,
    /// Maximum nonempty HTTP body frames; empty/trailer frames share this budget.
    pub frames: usize,
    /// Maximum redirect count; official default four.
    pub redirects: usize,
}
impl Default for HttpLimits {
    fn default() -> Self {
        Self {
            uri_bytes: MAX_URI_BYTES,
            body_bytes: 500_000,
            request_body_bytes: 65536,
            wire_bytes: 4 * 1024 * 1024,
            probes: 128,
            headers: 64,
            header_bytes: 32768,
            frames: 16384,
            redirects: 4,
        }
    }
}
impl HttpLimits {
    /// Validate explicit finite memory/work/native byte bounds.
    pub fn validate(self) -> Result<(), Error> {
        if self.uri_bytes == 0
            || self.uri_bytes > MAX_URI_BYTES
            || self.body_bytes == 0
            || self.body_bytes > 16 * 1024 * 1024
            || self.request_body_bytes > MAX_SOAP_BODY_BYTES
            || self.wire_bytes < self.body_bytes
            || self.wire_bytes > 64 * 1024 * 1024
            || self.probes == 0
            || self.probes > 4096
            || self.headers == 0
            || self.headers > 256
            || self.header_bytes < MIN_HTTP1_BUFFER_BYTES
            || self.header_bytes > 262140
            || self.frames == 0
            || self.frames > 16 * 1024 * 1024
            || self.redirects > 16
        {
            return Err(Fault::InvalidInput.into());
        }
        Ok(())
    }
}
