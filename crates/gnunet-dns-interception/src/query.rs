//! DNS query validation and owned bodies, without native framing.
use crate::MAX_DNS_BYTES;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::fmt;
use gnunet_dns::Header;
use gnunet_types::Error;
#[cfg(feature = "alloc")]
use zeroize::Zeroizing;

/// Borrowed DNS query with a complete query header and official IPC size bound.
/// This validates neither questions/records nor DNSSEC; consumers parse those
/// fields under their own bounded grammar. It carries no source authority.
#[derive(Clone, Copy)]
pub struct Query<'a> {
    bytes: &'a [u8],
}

impl<'a> Query<'a> {
    /// Minimum byte count for the DNS header required by this validator.
    pub const MIN_BYTES: usize = gnunet_dns::HEADER_LEN;

    /// Validate the original body without allocating, copying or changing it.
    ///
    /// # Errors
    /// Refuses truncated headers, response messages and bodies exceeding the
    /// official interception IPC ceiling.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Error> {
        query_header(bytes)?;
        Ok(Self { bytes })
    }

    /// Exact original DNS datagram bytes, with no IP, UDP or helper envelope.
    pub const fn bytes(self) -> &'a [u8] {
        self.bytes
    }
}

impl fmt::Debug for Query<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Query")
            .field("bytes", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// A validated DNS body with its own zeroizing allocation and no native framing.
/// It carries no source or reply authority.
#[cfg(feature = "alloc")]
pub struct OwnedQuery(Zeroizing<Vec<u8>>);

#[cfg(feature = "alloc")]
impl OwnedQuery {
    /// Validate a DNS-only buffer, taking ownership of its original allocation.
    ///
    /// # Errors
    /// Propagates [`Query::decode`] errors and erases the refused buffer.
    pub fn new(bytes: Zeroizing<Vec<u8>>) -> Result<Self, Error> {
        Query::decode(&bytes)?;
        Ok(Self(bytes))
    }

    /// Make one compact copy of a checked body from reusable or framed storage.
    ///
    /// # Errors
    /// Returns [`Error::Capacity`] if the body cannot be allocated.
    pub fn copy_from(query: Query<'_>) -> Result<Self, Error> {
        copy_body(query.bytes(), usize::MAX).map(Self)
    }

    /// Exact original DNS datagram bytes, without any envelope.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn into_buffer(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

#[cfg(feature = "alloc")]
impl fmt::Debug for OwnedQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedQuery")
            .field("bytes", &self.bytes().len())
            .finish_non_exhaustive()
    }
}

pub(crate) fn bounded_header(bytes: &[u8]) -> Result<Header, Error> {
    if bytes.len() > MAX_DNS_BYTES {
        return Err(Error::TooLarge);
    }
    Header::decode(bytes)
}

pub(crate) fn query_header(bytes: &[u8]) -> Result<Header, Error> {
    let header = bounded_header(bytes)?;
    if header.flags.query_or_response() {
        return Err(Error::Malformed);
    }
    Ok(header)
}

#[cfg(feature = "alloc")]
pub(crate) fn copy_body(bytes: &[u8], free: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    if bytes.len() > free {
        return Err(Error::Capacity);
    }
    let mut buffer = Zeroizing::new(Vec::new());
    buffer
        .try_reserve_exact(bytes.len())
        .map_err(|_| Error::Capacity)?;
    if buffer.capacity() > free {
        return Err(Error::Capacity);
    }
    buffer.extend_from_slice(bytes);
    Ok(buffer)
}
