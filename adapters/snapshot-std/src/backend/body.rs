//! Immutable bytes or an owned encoder of the same bounded image.

use std::io::{self, Write};
use zeroize::Zeroizing;

type Encode = dyn Fn(&mut dyn Write) -> io::Result<()> + Send;

/// One owned snapshot body. The disk worker can serialize retained input
/// directly without allocating a second complete image.
pub struct Body {
    len: usize,
    data: Data,
}

enum Data {
    Bytes(Zeroizing<Vec<u8>>),
    Encoded(Box<Encode>),
}

impl Body {
    /// Retain a repeatable encoder of exactly `len` bytes. Capture immutable
    /// owned state so writing and exact readback see the same bytes. The
    /// supplied writer is the only destination. Any error must be returned.
    #[must_use]
    pub fn encoded(
        len: usize,
        encode: impl Fn(&mut dyn Write) -> io::Result<()> + Send + 'static,
    ) -> Self {
        Self {
            len,
            data: Data::Encoded(Box::new(encode)),
        }
    }

    /// Number of bytes the body owns or will encode.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the body contains zero bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(super) fn contiguous(&self) -> Option<&[u8]> {
        match &self.data {
            Data::Bytes(bytes) => Some(bytes),
            Data::Encoded(_) => None,
        }
    }

    pub(super) fn write(&self, out: &mut dyn Write) -> io::Result<()> {
        match &self.data {
            Data::Bytes(bytes) => out.write_all(bytes),
            Data::Encoded(encode) => encode(out),
        }
    }
}

impl From<Zeroizing<Vec<u8>>> for Body {
    fn from(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self {
            len: bytes.len(),
            data: Data::Bytes(bytes),
        }
    }
}
