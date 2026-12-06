use crate::{BlockHeader, Hello, Limits, binary::Binary};
use core::cmp::Ordering;
use gnunet_eddsa::{EddsaPrivateKey, EddsaPublicKey, EddsaSignature};
use gnunet_types::Error;
use gnunet_wire::official::AbsoluteTime;

pub(super) const URI_SEPARATOR: &[u8; 3] = b"://";

// One validated address with its packed length and NUL-terminated encoding.
pub(super) trait Record: Copy {
    fn packed_len(self) -> usize;
    fn write(self, output: &mut [u8]);
    #[cfg(feature = "alloc")]
    fn compare(self, other: Self) -> Ordering;
}

/// One validated opaque address URI; the scheme does not identify an available communicator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Address<'a> {
    bytes: &'a [u8],
    scheme_len: usize,
}
impl<'a> Address<'a> {
    /// Validate and borrow one complete official opaque HELLO URI.
    pub fn from_uri(uri: &'a [u8]) -> Result<Self, Error> {
        let scheme_len = check_uri(uri)?;
        Ok(Self {
            bytes: uri,
            scheme_len,
        })
    }
    /// Validate a URI's ASCII scheme before assembling the rest of the address.
    ///
    /// # Errors
    /// Returns `Malformed` if the scheme does not follow the RFC3986 grammar.
    pub fn validate_scheme(scheme: &[u8]) -> Result<(), Error> {
        check_scheme(scheme)
    }
    /// Complete URI bytes, excluding the NUL terminator.
    #[must_use]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.bytes
    }
    /// ASCII scheme bytes preceding `://`.
    #[must_use]
    pub fn scheme(self) -> &'a [u8] {
        &self.bytes[..self.scheme_len]
    }
    /// Opaque bytes after `://`; these may be empty or non-UTF-8.
    #[must_use]
    pub fn body(self) -> &'a [u8] {
        &self.bytes[self.scheme_len + URI_SEPARATOR.len()..]
    }
}

/// Borrowed unique addresses in descending order, with one NUL per address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AddressSet<'a> {
    bytes: &'a [u8],
    count: usize,
}

impl<'a> AddressSet<'a> {
    /// Check canonical address bytes without copying them.
    ///
    /// # Errors
    /// Rejects malformed, duplicate or unordered addresses and violations of the
    /// address byte or count limit.
    pub fn from_canonical(bytes: &'a [u8], limits: Limits) -> Result<Self, Error> {
        Self::check_order(bytes, limits)?.ok_or(Error::Malformed)
    }

    pub(super) fn check_order(bytes: &'a [u8], limits: Limits) -> Result<Option<Self>, Error> {
        let mut previous: Option<&[u8]> = None;
        let mut count = 0_usize;
        let mut used = 0;
        for record in checked_records(bytes) {
            let record = record?.bytes();
            if let Some(prior) = previous {
                match prior.cmp(record) {
                    Ordering::Greater => {}
                    Ordering::Equal => return Err(Error::Malformed),
                    Ordering::Less => return Ok(None),
                }
            }
            used += record.len();
            if count >= limits.maximum_addresses || used > limits.maximum_address_bytes {
                return Err(Error::Capacity);
            }
            count += 1;
            previous = Some(record);
        }
        Ok(Some(Self::new(bytes, count)))
    }

    pub(super) const fn new(bytes: &'a [u8], count: usize) -> Self {
        Self { bytes, count }
    }

    /// Packed canonical bytes, including the terminating NULs.
    #[must_use]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.bytes
    }

    /// Number of distinct addresses.
    #[must_use]
    pub const fn len(self) -> usize {
        self.count
    }

    /// Whether there are no addresses.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.count == 0
    }

    /// Iterate over the canonical address claims.
    #[must_use]
    pub const fn addresses(self) -> Addresses<'a> {
        Addresses::new(self.bytes, self.count)
    }

    /// Size of a raw HELLO block containing this set.
    ///
    /// # Errors
    /// Returns `Overflow` if the complete block size cannot be represented.
    pub fn block_len(self) -> Result<usize, Error> {
        crate::BLOCK_HEADER_LEN
            .checked_add(self.bytes.len())
            .ok_or(Error::Overflow)
    }

    /// Attach public metadata without claiming it or the addresses are authenticated.
    #[must_use]
    pub const fn with_header(self, header: BlockHeader) -> Hello<'a> {
        Hello {
            header,
            addresses: self,
        }
    }

    /// Compute the address hash for the selected official signature profile.
    #[must_use]
    pub fn address_hash(self, profile: crate::SignatureProfile) -> [u8; 64] {
        profile.hash(self.as_bytes())
    }

    /// Sign the official HELLO purpose region while borrowing these addresses.
    ///
    /// # Errors
    /// Propagates signature construction or signing failure.
    pub fn sign(
        self,
        key: &EddsaPrivateKey,
        expiration: AbsoluteTime,
        profile: crate::SignatureProfile,
    ) -> Result<Hello<'a>, Error> {
        let region = crate::signed_payload(expiration, &self.address_hash(profile))?;
        let signature = key.sign(crate::SIGNATURE_PURPOSE, &region)?;
        Ok(self.with_header(BlockHeader {
            peer: key.public_key(),
            signature,
            expiration,
        }))
    }
}

/// Iteration in the actual reference implementation's descending `strcmp` order.
#[derive(Clone, Debug)]
pub struct Addresses<'a> {
    bytes: &'a [u8],
    count: usize,
}
impl<'a> Addresses<'a> {
    pub(crate) const fn new(bytes: &'a [u8], count: usize) -> Self {
        Self { bytes, count }
    }
}
impl<'a> Iterator for Addresses<'a> {
    type Item = Address<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        let end = self.bytes.iter().position(|b| *b == 0)?;
        let bytes = &self.bytes[..end];
        self.bytes = &self.bytes[end + 1..];
        self.count -= 1;
        let scheme_len = bytes.iter().position(|b| *b == b':')?;
        Some(Address { bytes, scheme_len })
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.count, Some(self.count))
    }
}
impl ExactSizeIterator for Addresses<'_> {}
impl core::iter::FusedIterator for Addresses<'_> {}

/// Result of adding an address to an official builder set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddAddress {
    /// A new address was inserted in canonical order.
    Added,
    /// The identical address already exists; the builder is unchanged.
    AlreadyPresent,
}

/// A bounded, allocation-free sorted set in caller-owned byte storage.
///
/// Failed additions preserve all existing addresses. Dropping the builder releases
/// its borrow; addresses are public data and are not erased as secrets.
pub struct HelloBuilder<'a> {
    pub(crate) storage: &'a mut [u8],
    pub(crate) used: usize,
    pub(crate) count: usize,
    pub(crate) limits: Limits,
}
impl<'a> HelloBuilder<'a> {
    /// Start an empty set. Both caller limits and the actual slice capacity apply.
    #[must_use]
    pub fn new(storage: &'a mut [u8], limits: Limits) -> Self {
        Self {
            storage,
            used: 0,
            count: 0,
            limits,
        }
    }
    /// Load the addresses of a raw HELLO block into a builder and return its public metadata.
    /// Canonical address bytes are copied directly. Other address orders are normalized.
    /// This operation does not authenticate the metadata or addresses.
    ///
    /// # Errors
    /// Rejects invalid or duplicate addresses, insufficient storage and caller-limit violations.
    /// A failed parse may change the contents of `storage`.
    pub fn from_block(
        input: &[u8],
        storage: &'a mut [u8],
        limits: Limits,
    ) -> Result<(Self, BlockHeader), Error> {
        let binary = Binary::block(input, limits)?;
        Ok((binary.builder_into(storage, limits)?, binary.header))
    }
    /// Add a NUL-free URI with the RFC3986 scheme grammar, including official `http3`.
    pub fn add_address(&mut self, uri: &[u8]) -> Result<AddAddress, Error> {
        check_uri(uri)?;
        self.insert_uri(uri)
    }
    fn insert_uri(&mut self, uri: &[u8]) -> Result<AddAddress, Error> {
        let Err(insert) = self.search(uri) else {
            return Ok(AddAddress::AlreadyPresent);
        };
        let length = uri.len().checked_add(1).ok_or(Error::Overflow)?;
        let end = self.preflight(length)?;
        if insert != self.used {
            self.storage.copy_within(insert..self.used, insert + length);
        }
        self.storage[insert..insert + uri.len()].copy_from_slice(uri);
        self.storage[insert + uri.len()] = 0;
        self.used = end;
        self.count += 1;
        Ok(AddAddress::Added)
    }
    /// Remove an exact address; missing addresses leave the set unchanged.
    pub fn remove_address(&mut self, uri: &[u8]) -> Result<bool, Error> {
        if uri.contains(&0) {
            return Err(Error::InvalidInput);
        }
        let Ok(offset) = self.search(uri) else {
            return Ok(false);
        };
        let length = uri.len() + 1;
        self.storage.copy_within(offset + length..self.used, offset);
        self.used -= length;
        self.count -= 1;
        Ok(true)
    }
    fn search(&self, uri: &[u8]) -> Result<usize, usize> {
        let mut offset = 0;
        for record in packed_records(self.address_bytes()) {
            match record[..record.len() - 1].cmp(uri) {
                Ordering::Greater => offset += record.len(),
                Ordering::Equal => return Ok(offset),
                Ordering::Less => break,
            }
        }
        Err(offset)
    }
    /// Borrow all canonical addresses.
    #[must_use]
    pub fn addresses(&self) -> Addresses<'_> {
        self.address_set().addresses()
    }
    /// Number of unique addresses.
    #[must_use]
    pub const fn address_count(&self) -> usize {
        self.count
    }
    /// NUL-delimited canonical address bytes used by the conditional signature profile.
    #[must_use]
    pub fn address_bytes(&self) -> &[u8] {
        &self.storage[..self.used]
    }
    /// Borrow this builder's already checked canonical address set.
    #[must_use]
    pub fn address_set(&self) -> AddressSet<'_> {
        AddressSet::new(self.address_bytes(), self.count)
    }
    /// Raw block size, without the HELLO_URI or DHT message envelope.
    pub fn block_len(&self) -> Result<usize, Error> {
        self.address_set().block_len()
    }
    /// Actual C `builder_address_list_cmp` semantics: every address in this set is in `other`.
    #[must_use]
    pub fn is_subset_of(&self, other: &Self) -> bool {
        match self.count.cmp(&other.count) {
            Ordering::Greater => return false,
            Ordering::Equal => return self.address_bytes() == other.address_bytes(),
            Ordering::Less => {}
        }
        let mut theirs = packed_records(other.address_bytes());
        'address: for ours in packed_records(self.address_bytes()) {
            for candidate in theirs.by_ref() {
                match candidate.cmp(ours) {
                    Ordering::Greater => {}
                    Ordering::Equal => continue 'address,
                    Ordering::Less => return false,
                }
            }
            return false;
        }
        true
    }
    /// Hash according to an explicitly selected official compilation profile.
    #[must_use]
    pub fn address_hash(&self, profile: crate::SignatureProfile) -> [u8; 64] {
        self.address_set().address_hash(profile)
    }
    /// Attach externally supplied public metadata without claiming signature validity.
    #[must_use]
    pub fn with_signature(
        &self,
        peer: EddsaPublicKey,
        signature: EddsaSignature,
        expiration: AbsoluteTime,
    ) -> Hello<'_> {
        self.with_header(BlockHeader {
            peer,
            signature,
            expiration,
        })
    }
    /// Pair these canonical addresses with a raw block's public metadata.
    /// This operation does not authenticate the set or its metadata.
    #[must_use]
    pub fn with_header(&self, header: BlockHeader) -> Hello<'_> {
        self.address_set().with_header(header)
    }
    /// Sign the exact official purpose7 region; the profile controls address coverage.
    pub fn sign(
        &self,
        key: &EddsaPrivateKey,
        expiration: AbsoluteTime,
        profile: crate::SignatureProfile,
    ) -> Result<Hello<'_>, Error> {
        self.address_set().sign(key, expiration, profile)
    }
    fn preflight(&self, length: usize) -> Result<usize, Error> {
        if self.count >= self.limits.maximum_addresses {
            return Err(Error::Capacity);
        }
        let end = self.used.checked_add(length).ok_or(Error::Overflow)?;
        if end > self.storage.len() || end > self.limits.maximum_address_bytes {
            return Err(Error::Capacity);
        }
        Ok(end)
    }
    pub(super) fn insert_record(&mut self, record: impl Record) -> Result<(), Error> {
        let length = record.packed_len();
        let end = self.preflight(length)?;
        record.write(&mut self.storage[self.used..end]);
        let candidate = &self.storage[self.used..end - 1];
        let Err(insert) = self.search(candidate) else {
            return Err(Error::Malformed);
        };
        if insert != self.used {
            self.storage[insert..end].rotate_right(length);
        }
        self.used = end;
        self.count += 1;
        Ok(())
    }
    pub(super) fn parse_raw(&mut self, bytes: &[u8]) -> Result<(), Error> {
        for record in checked_records(bytes) {
            let record = record?;
            if self.insert_uri(record.uri())? == AddAddress::AlreadyPresent {
                return Err(Error::Malformed);
            }
        }
        Ok(())
    }
    pub(crate) fn finish(self, header: BlockHeader) -> Hello<'a> {
        AddressSet::new(&self.storage[..self.used], self.count).with_header(header)
    }
}

pub(super) fn check_scheme(scheme: &[u8]) -> Result<(), Error> {
    let Some((&first, rest)) = scheme.split_first() else {
        return Err(Error::Malformed);
    };
    // The official HTTP/3 communicator uses "http3". The pinned C HELLO
    // checker rejects its digit; URI syntax, unlike that bug, permits it.
    if !first.is_ascii_alphabetic()
        || rest
            .iter()
            .any(|b| !b.is_ascii_alphanumeric() && !matches!(*b, b'+' | b'-' | b'.'))
    {
        return Err(Error::Malformed);
    }
    Ok(())
}
fn check_uri(uri: &[u8]) -> Result<usize, Error> {
    if uri.contains(&0) {
        return Err(Error::Malformed);
    }
    scheme_len(uri)
}

fn scheme_len(uri: &[u8]) -> Result<usize, Error> {
    let end = uri
        .iter()
        .position(|b| *b == b':')
        .ok_or(Error::Malformed)?;
    if !uri[end..].starts_with(URI_SEPARATOR) {
        return Err(Error::Malformed);
    }
    check_scheme(&uri[..end])?;
    Ok(end)
}

fn packed_records(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    bytes.split_inclusive(|byte| *byte == 0)
}

#[derive(Clone, Copy)]
pub(super) struct PackedAddress<'a>(&'a [u8]);

impl<'a> PackedAddress<'a> {
    pub(super) const fn bytes(self) -> &'a [u8] {
        self.0
    }

    fn uri(self) -> &'a [u8] {
        &self.0[..self.0.len() - 1]
    }
}

#[cfg(feature = "alloc")]
impl Record for PackedAddress<'_> {
    fn packed_len(self) -> usize {
        self.0.len()
    }

    fn compare(self, other: Self) -> Ordering {
        self.0.cmp(other.0)
    }

    fn write(self, output: &mut [u8]) {
        output.copy_from_slice(self.0);
    }
}

pub(super) fn checked_records(
    bytes: &[u8],
) -> impl Iterator<Item = Result<PackedAddress<'_>, Error>> {
    packed_records(bytes).map(|record| {
        let [uri @ .., 0] = record else {
            return Err(Error::Truncated);
        };
        scheme_len(uri)?;
        Ok(PackedAddress(record))
    })
}

/// The public C helper extracts bytes before the first `-`, rather than the URI scheme.
#[must_use]
pub fn address_to_prefix(address: &[u8]) -> Option<&[u8]> {
    let end = address.iter().position(|&byte| matches!(byte, 0 | b'-'))?;
    (address[end] == b'-').then_some(&address[..end])
}
