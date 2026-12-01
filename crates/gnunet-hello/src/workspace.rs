//! Explicit storage for HELLO address normalization.
use crate::{Hello, Limits};
#[cfg(feature = "alloc")]
use crate::{binary::Binary, url};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
#[cfg(feature = "alloc")]
use core::fmt;
#[cfg(feature = "alloc")]
use gnunet_crypto::EddsaPublicKey;
use gnunet_types::Error;

/// Caller-selected address backing for consumers that can run without an allocator.
#[derive(Debug)]
pub enum Scratch<'a> {
    /// Copy addresses into the original fixed slice and enforce its capacity.
    Fixed(&'a mut [u8]),
    /// Borrow canonical binary input; acquire reusable storage when decoding is needed.
    #[cfg(feature = "alloc")]
    Growable(&'a mut Workspace),
}

impl Scratch<'_> {
    /// Parse a binary HELLO block under the selected backing and caller limits.
    ///
    /// # Errors
    /// Refuses invalid, duplicate or out-of-budget addresses and storage failure.
    pub fn parse_block<'a>(
        &'a mut self,
        input: &'a [u8],
        limits: Limits,
    ) -> Result<Hello<'a>, Error> {
        match self {
            Self::Fixed(storage) => Hello::parse_block(input, storage, limits),
            #[cfg(feature = "alloc")]
            Self::Growable(work) => work.parse_block(input, limits).map_err(Error::from),
        }
    }

    /// Decode an official HELLO URL under the selected backing and caller limits.
    ///
    /// # Errors
    /// Refuses invalid URLs, duplicate or out-of-budget addresses and storage failure.
    pub fn parse_url<'a>(&'a mut self, input: &[u8], limits: Limits) -> Result<Hello<'a>, Error> {
        match self {
            Self::Fixed(storage) => Hello::parse_url(input, storage, limits),
            #[cfg(feature = "alloc")]
            Self::Growable(work) => work.parse_url(input, limits).map_err(Error::from),
        }
    }
}

/// A growable HELLO parser can reject input or fail to allocate its own storage.
#[cfg(feature = "alloc")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkspaceError {
    /// Invalid HELLO representation or a caller-supplied limit was exceeded.
    Input(Error),
    /// The allocator could not supply space for an address batch or its packed bytes.
    Allocation,
}

#[cfg(feature = "alloc")]
impl From<Error> for WorkspaceError {
    fn from(error: Error) -> Self {
        Self::Input(error)
    }
}

#[cfg(feature = "alloc")]
impl From<WorkspaceError> for Error {
    fn from(error: WorkspaceError) -> Self {
        match error {
            WorkspaceError::Input(error) => error,
            WorkspaceError::Allocation => Self::Capacity,
        }
    }
}

#[cfg(feature = "alloc")]
impl fmt::Display for WorkspaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(error) => fmt::Display::fmt(error, f),
            Self::Allocation => f.write_str("cannot allocate HELLO workspace"),
        }
    }
}

#[cfg(feature = "alloc")]
impl core::error::Error for WorkspaceError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Input(error) => Some(error),
            Self::Allocation => None,
        }
    }
}

/// Borrows canonical binary HELLO addresses and allocates only for normalization.
#[cfg(feature = "alloc")]
#[derive(Debug, Default)]
pub struct Workspace {
    addresses: Vec<u8>,
}

#[cfg(feature = "alloc")]
impl Workspace {
    /// Heap capacity retained for reusable address normalization or URL decoding.
    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        self.addresses.capacity()
    }

    /// Parse a HELLO block using the input or reusable normalization storage.
    ///
    /// # Errors
    /// Refuses invalid, duplicate or out-of-budget addresses and allocation failure.
    pub fn parse_block<'a>(
        &'a mut self,
        input: &'a [u8],
        limits: Limits,
    ) -> Result<Hello<'a>, WorkspaceError> {
        self.parse(Binary::block(input, limits)?, limits)
    }

    /// Parse exactly one HELLO_URI or DHT_P2P_HELLO frame.
    /// DHT frames require the claimed peer from their envelope.
    ///
    /// # Errors
    /// Refuses invalid framing, a missing DHT peer, and invalid or oversized address sets.
    pub fn parse_message<'a>(
        &'a mut self,
        input: &'a [u8],
        claimed_peer: Option<EddsaPublicKey>,
        limits: Limits,
    ) -> Result<Hello<'a>, WorkspaceError> {
        self.parse(Binary::message(input, claimed_peer, limits)?, limits)
    }

    /// Decode a HELLO URL into reusable storage sized for the packed addresses.
    ///
    /// # Errors
    /// Refuses invalid URLs, duplicate or out-of-budget addresses and storage failure.
    pub fn parse_url(&mut self, input: &[u8], limits: Limits) -> Result<Hello<'_>, WorkspaceError> {
        let url = url::Parsed::decode(input, limits)?;
        let ordered = url.ordered(limits)?;
        Ok(ordered.write(url.header, self.storage(ordered.packed_len())?)?)
    }

    fn parse<'a>(
        &'a mut self,
        binary: Binary<'a>,
        limits: Limits,
    ) -> Result<Hello<'a>, WorkspaceError> {
        if let Some(canonical) = binary.canonical(limits)? {
            return Ok(canonical);
        }
        let ordered = binary.ordered(limits)?;
        Ok(ordered.write(binary.header, self.storage(ordered.packed_len())?)?)
    }

    fn storage(&mut self, bytes: usize) -> Result<&mut [u8], WorkspaceError> {
        if bytes > self.addresses.len() {
            self.addresses
                .try_reserve_exact(bytes - self.addresses.len())
                .map_err(|_| WorkspaceError::Allocation)?;
            self.addresses.resize(bytes, 0);
        }
        Ok(&mut self.addresses[..bytes])
    }
}
