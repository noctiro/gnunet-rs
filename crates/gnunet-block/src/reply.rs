use crate::Hash;

/// Borrowed query and candidate bytes for a BLOCK reply evaluation.
#[derive(Clone, Copy, Debug)]
pub struct Reply<'a> {
    /// Query hash.
    pub query: &'a Hash,
    /// Optional extended query. An absent query and an empty one are distinct.
    pub xquery: Option<&'a [u8]>,
    block: &'a [u8],
    payload_hash: Option<&'a Hash>,
}

impl<'a> Reply<'a> {
    /// Borrow the complete block without hashing or validating it.
    #[must_use]
    pub const fn new(query: &'a Hash, xquery: Option<&'a [u8]>, block: &'a [u8]) -> Self {
        Self {
            query,
            xquery,
            block,
            payload_hash: None,
        }
    }

    /// Reuse the caller's SHA-512 of exactly these block bytes for duplicate
    /// filtering. This digest does not establish validity or key association.
    #[must_use]
    pub const fn with_payload_hash(mut self, hash: &'a Hash) -> Self {
        self.payload_hash = Some(hash);
        self
    }

    /// Complete bytes of the candidate passed to this handler.
    #[must_use]
    pub const fn block(self) -> &'a [u8] {
        self.block
    }

    /// Caller-supplied digest of the complete candidate, if available.
    #[must_use]
    pub const fn payload_hash(self) -> Option<&'a Hash> {
        self.payload_hash
    }

    #[cfg(feature = "plugins")]
    pub(crate) const fn nested(self, block: &'a [u8]) -> Self {
        // A wrapper's digest cannot be used for the nested bytes.
        Self::new(self.query, self.xquery, block)
    }
}
