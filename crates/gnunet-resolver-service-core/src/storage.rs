//! Explicit profile and caller scratch shared by borrowed resolver storage.
mod backing;

pub use backing::BoundedStorage;
use gnunet_types::Error;

/// Per-object/resource policy; aggregate bytes and metadata counts come from
/// caller slices, independently of the maximum legal individual DNS RDATA width.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Native C-string byte maximum, independently of DNS wire-name width.
    pub max_name_bytes: usize,
    /// Maximum one RDATA blob (65535 supports the entire DNS width).
    pub max_record_bytes: usize,
    /// Maximum CNAME edges followed per request across cache and DNS exchanges.
    /// The next alias after this limit ends the request without rows.
    pub cname_hops: usize,
}
impl Limits {
    /// Validate DNS widths without allocating or selecting any IDNA backend.
    pub fn validate(self) -> Result<Self, Error> {
        if self.max_name_bytes > 65535 || self.max_record_bytes > 65535 {
            return Err(Error::TooLarge);
        }
        Ok(self)
    }
}
/// Caller-owned name conversion storage. The core never retains either slice.
pub struct TextScratch<'a> {
    /// Holds one search expansion, IDNA result, or native name at a time.
    pub work: &'a mut [u8],
    /// Wire name arena, independent of text and RDATA storage.
    pub wire_name: &'a mut [u8],
}
