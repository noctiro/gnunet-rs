//! Verified HELLO inventory in publication traversal order.

use super::Limits;
use crate::Error;
use alloc::vec::Vec;
use gnunet_hello::{AbsoluteTime, Hello, SignatureCoverage, SignatureProfile};
use gnunet_resources::{reclaim_sparse, try_reserve_bounded, validate_array_capacity};

/// One complete original HELLO, admitted only by actual signature verification.
pub struct HelloFrame {
    peer: [u8; 32],
    expires: u64,
    checked: u64,
    coverage: SignatureCoverage,
    bytes: Vec<u8>,
    uri: Vec<u8>,
}
impl HelloFrame {
    /// Verify exact original bytes using the existing HELLO parser/signature
    /// implementation. The chosen profile's coverage is retained unchanged.
    pub fn verify(
        input: &[u8],
        scratch: &mut [u8],
        limits: gnunet_hello::Limits,
        profile: SignatureProfile,
        now: u64,
    ) -> Result<Self, Error> {
        let parsed = Hello::parse_message(input, None, scratch, limits)?;
        let checked = parsed.verify_at(profile, AbsoluteTime::from_micros(now))?;
        if parsed.expiration().as_micros() <= now {
            return Err(Error::Timeout);
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(input.len())
            .map_err(|_| Error::Capacity)?;
        bytes.extend_from_slice(input);
        let length = parsed.url_len()?;
        let mut uri = Vec::new();
        uri.try_reserve_exact(length).map_err(|_| Error::Capacity)?;
        uri.resize(length, 0);
        let actual = parsed.write_url(&mut uri)?.len();
        uri.truncate(actual);
        Ok(Self {
            peer: *parsed.peer().as_bytes(),
            expires: parsed.expiration().as_micros(),
            checked: now,
            coverage: checked.coverage(),
            bytes,
            uri,
        })
    }
    /// Original exact message.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Derived official GNUnet HELLO URI; immutable after the original check.
    pub fn uri(&self) -> &[u8] {
        &self.uri
    }
    fn retained_bytes(&self) -> usize {
        self.bytes.capacity().saturating_add(self.uri.capacity())
    }
    /// Verified public identity.
    pub const fn peer(&self) -> [u8; 32] {
        self.peer
    }
    /// Original signed expiration, not extended by cache/store time.
    pub const fn expires(&self) -> u64 {
        self.expires
    }
    /// Actual check observation time.
    pub const fn checked_at(&self) -> u64 {
        self.checked
    }
    /// Exact signature coverage; MetadataOnly never authenticates addresses.
    pub const fn coverage(&self) -> SignatureCoverage {
        self.coverage
    }
}
impl core::fmt::Debug for HelloFrame {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HelloFrame")
            .field("peer", &self.peer)
            .field("expires", &self.expires)
            .field("coverage", &self.coverage)
            .field("bytes", &self.bytes.len())
            .finish()
    }
}

pub(super) struct Inventory {
    frames: Vec<HelloFrame>,
    bytes: usize,
    next_expiry: Option<u64>,
    revision: u64,
}

impl Inventory {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        validate_array_capacity::<HelloFrame>(limit)?;
        Ok(Self {
            frames: Vec::new(),
            bytes: 0,
            next_expiry: None,
            revision: 0,
        })
    }

    pub(super) fn live(&self, now: u64) -> impl Iterator<Item = &HelloFrame> {
        self.frames
            .iter()
            .filter(move |frame| frame.checked <= now && now < frame.expires)
    }

    pub(super) const fn len(&self) -> usize {
        self.frames.len()
    }

    pub(super) const fn next_expiry(&self) -> Option<u64> {
        self.next_expiry
    }

    pub(super) const fn revision(&self) -> u64 {
        self.revision
    }

    pub(super) fn accept(
        &mut self,
        frame: HelloFrame,
        now: u64,
        limits: &Limits,
    ) -> Result<bool, Error> {
        if frame.checked > now || frame.expires <= now {
            return Err(Error::Stale);
        }
        let old = self.frames.iter().position(|h| h.peer == frame.peer);
        if old.is_some_and(|i| self.frames[i].bytes == frame.bytes) {
            return Ok(false);
        }
        let old_bytes = old.map_or(0, |i| self.frames[i].retained_bytes());
        let bytes = self
            .bytes
            .checked_sub(old_bytes)
            .and_then(|n| n.checked_add(frame.retained_bytes()))
            .ok_or(Error::Overflow)?;
        if bytes > limits.hello_bytes {
            return Err(Error::Capacity);
        }
        let revision = self.revision.checked_add(1).ok_or(Error::Overflow)?;
        let expires = frame.expires;
        let refresh = if let Some(i) = old {
            let previous = self.frames[i].expires;
            self.frames[i] = frame;
            self.next_expiry == Some(previous) && expires > previous
        } else {
            try_reserve_bounded(&mut self.frames, limits.hellos, 1)?;
            self.frames.push(frame);
            false
        };
        if refresh {
            self.refresh_expiry();
        } else {
            self.next_expiry = Some(self.next_expiry.map_or(expires, |old| old.min(expires)));
        }
        self.bytes = bytes;
        self.revision = revision;
        Ok(true)
    }

    pub(super) fn remove(&mut self, peer: [u8; 32]) -> Result<bool, Error> {
        let Some(index) = self.frames.iter().position(|h| h.peer == peer) else {
            return Ok(false);
        };
        let revision = self.revision.checked_add(1).ok_or(Error::Overflow)?;
        let bytes = self
            .bytes
            .checked_sub(self.frames[index].retained_bytes())
            .ok_or(Error::Overflow)?;
        let old = self.frames.swap_remove(index);
        if self.next_expiry == Some(old.expires) {
            self.refresh_expiry();
        }
        self.bytes = bytes;
        self.revision = revision;
        drop(old);
        reclaim_sparse(&mut self.frames);
        Ok(true)
    }

    pub(super) fn expire(&mut self, now: u64) -> Result<bool, Error> {
        if self.next_expiry.is_none_or(|expires| now < expires) {
            return Ok(false);
        }
        let revision = self.revision.checked_add(1).ok_or(Error::Overflow)?;
        let mut next_expiry = u64::MAX;
        let mut bytes = self.bytes;
        self.frames.retain(|frame| {
            if frame.expires <= now {
                bytes -= frame.retained_bytes();
                return false;
            }
            next_expiry = next_expiry.min(frame.expires);
            true
        });
        self.next_expiry = (!self.frames.is_empty()).then_some(next_expiry);
        self.bytes = bytes;
        self.revision = revision;
        reclaim_sparse(&mut self.frames);
        Ok(true)
    }

    fn refresh_expiry(&mut self) {
        self.next_expiry = self.frames.iter().map(|frame| frame.expires).min();
    }
}
