//! Exact ordered labels shared by the host's private FS manifests.
use gnunet_fs::{Keyword, Keywords, Limits, Uri};
use gnunet_types::Error;

const HEADER: usize = size_of::<u32>();
const MANDATORY: u32 = 1 << 31;

#[derive(Clone, Copy)]
pub(crate) struct KeywordLimits {
    uri: Limits,
    max_label_bytes: usize,
    max_total_bytes: usize,
}

impl KeywordLimits {
    pub(crate) const fn new(uri: Limits, max_label_bytes: usize, max_total_bytes: usize) -> Self {
        Self {
            uri,
            max_label_bytes,
            max_total_bytes,
        }
    }

    pub(crate) fn max_encoded_bytes(self) -> usize {
        self.max_total_bytes.min(
            self.uri
                .max_input_bytes
                .saturating_add(self.uri.max_keywords.saturating_mul(HEADER)),
        )
    }

    fn check(self, count: usize, label: usize, total: usize) -> Result<(), Error> {
        if count > self.uri.max_keywords
            || label > self.uri.max_keyword_bytes.min(self.max_label_bytes)
            || total > self.uri.max_input_bytes
        {
            return Err(Error::Capacity);
        }
        Ok(())
    }
}

/// A literal FS keyword and its separate mandatory-search flag.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeywordLabel<'a> {
    /// Exact bytes used to derive the keyword's lookup key.
    pub label: &'a [u8],
    /// Whether a search requires this term.
    pub mandatory: bool,
}

/// A checked immutable keyword list retaining order and duplicate occurrences.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnedKeywords {
    // Each record is a big-endian length with a mandatory bit, then raw bytes.
    bytes: Box<[u8]>,
    count: usize,
}

impl OwnedKeywords {
    pub(crate) fn from_terms(terms: Keywords<'_>, limits: KeywordLimits) -> Result<Self, Error> {
        let count = terms.len();
        let mut total = 0usize;
        for term in terms.iter() {
            let len = term.len();
            total = total.checked_add(len).ok_or(Error::Overflow)?;
            limits.check(count, len, total)?;
            if len >= MANDATORY as usize {
                return Err(Error::Capacity);
            }
        }
        let size = count
            .checked_mul(HEADER)
            .and_then(|headers| headers.checked_add(total))
            .ok_or(Error::Overflow)?;
        if size > limits.max_encoded_bytes() {
            return Err(Error::Capacity);
        }
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(size).map_err(|_| Error::Capacity)?;
        for term in terms.iter() {
            let label_start = bytes.len() + HEADER;
            bytes.extend_from_slice(&[0; HEADER]);
            bytes.extend(term.bytes());
            let tag = u32::try_from(bytes.len() - label_start).map_err(|_| Error::Overflow)?
                | if term.mandatory() { MANDATORY } else { 0 };
            bytes[label_start - HEADER..label_start].copy_from_slice(&tag.to_be_bytes());
        }
        Ok(Self {
            bytes: bytes.into_boxed_slice(),
            count,
        })
    }

    pub(crate) fn from_encoded(bytes: &[u8], limits: KeywordLimits) -> Result<Self, Error> {
        let count = checked_count(bytes, limits)?;
        let mut owned = Vec::new();
        owned
            .try_reserve_exact(bytes.len())
            .map_err(|_| Error::Capacity)?;
        owned.extend_from_slice(bytes);
        Ok(Self {
            bytes: owned.into_boxed_slice(),
            count,
        })
    }

    pub(crate) const fn as_encoded(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn validate(&self, limits: KeywordLimits) -> Result<(), Error> {
        if self.bytes.len() > limits.max_encoded_bytes() {
            return Err(Error::Capacity);
        }
        let mut total = 0;
        for term in self.iter() {
            total += term.label.len();
            limits.check(self.count, term.label.len(), total)?;
        }
        Ok(())
    }

    /// Number of retained terms, including repetitions.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Whether this list contains no terms. A checked list is always nonempty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Borrow labels in their original order without decoding a URI.
    pub fn iter(&self) -> impl Iterator<Item = KeywordLabel<'_>> + Clone {
        let mut bytes = self.as_encoded();
        std::iter::from_fn(move || {
            let (term, tail) = split(bytes)?;
            bytes = tail;
            Some(term)
        })
    }

    pub(crate) fn fill<'a>(&'a self, terms: &mut Vec<Keyword<'a>>) -> Result<(), Error> {
        terms.clear();
        terms
            .try_reserve_exact(self.count)
            .map_err(|_| Error::Capacity)?;
        for term in self.iter() {
            terms.push(Keyword::new(term.label, term.mandatory)?);
        }
        Ok(())
    }

    /// Offer a canonical public KSK URI when it preserves every original term.
    ///
    /// # Errors
    /// Returns a resource or encoding error. Terms outside the URI grammar
    /// produce `Ok(None)` and remain available through [`Self::iter`].
    pub fn uri_bytes(&self) -> Result<Option<Vec<u8>>, Error> {
        let mut terms = Vec::new();
        self.fill(&mut terms)?;
        let uri = Uri::Keywords(Keywords::new(&terms)?);
        let size = match uri.encoded_len() {
            Ok(size) => size,
            Err(Error::InvalidInput) => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut output = Vec::new();
        output
            .try_reserve_exact(size)
            .map_err(|_| Error::Capacity)?;
        output.resize(size, 0);
        uri.encode(&mut output)?;
        Ok(Some(output))
    }
}

fn split(bytes: &[u8]) -> Option<(KeywordLabel<'_>, &[u8])> {
    let (header, body) = bytes.split_first_chunk::<HEADER>()?;
    let tag = u32::from_be_bytes(*header);
    let (label, rest) = body.split_at_checked((tag & !MANDATORY) as usize)?;
    Some((
        KeywordLabel {
            label,
            mandatory: tag & MANDATORY != 0,
        },
        rest,
    ))
}

fn checked_count(mut bytes: &[u8], limits: KeywordLimits) -> Result<usize, Error> {
    if bytes.is_empty() {
        return Err(Error::Malformed);
    }
    if bytes.len() > limits.max_encoded_bytes() {
        return Err(Error::Capacity);
    }
    let mut count = 0;
    let mut total = 0;
    while !bytes.is_empty() {
        let (term, rest) = split(bytes).ok_or(Error::Malformed)?;
        count += 1;
        total += term.label.len();
        limits.check(count, term.label.len(), total)?;
        Keyword::new(term.label, term.mandatory)?;
        bytes = rest;
    }
    Ok(count)
}
