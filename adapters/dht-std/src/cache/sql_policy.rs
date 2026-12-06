//! Backend-neutral row accounting and placement limits.

use super::CacheLimits;
use gnunet_dht::{routing::bucket, service::CACHE_PROXIMITY_BUCKETS};
use gnunet_types::Error;
use gnunet_wire::official::{MAX_MESSAGE_SIZE, dht::PATH_ELEMENT_LEN};

pub(super) const PROXIMITY_CAP: i16 = (CACHE_PROXIMITY_BUCKETS - 1) as i16;

pub(super) fn proximity(anchor: &[u8; 64], key: &[u8; 64]) -> i16 {
    let cap = PROXIMITY_CAP as usize;
    bucket(anchor, key).map_or(cap, |bits| bits.min(cap)) as i16
}

impl CacheLimits {
    pub(super) fn valid_lengths(self, payload: usize, path: usize) -> bool {
        payload
            <= self
                .block_bytes
                .min(self.payload_bytes)
                .min(MAX_MESSAGE_SIZE)
            && path <= self.path_bytes.min(MAX_MESSAGE_SIZE)
            && path.is_multiple_of(PATH_ELEMENT_LEN)
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct Usage {
    pub(super) records: usize,
    pub(super) payload: usize,
    pub(super) path: usize,
}

impl Usage {
    pub(super) fn fits(self, limits: CacheLimits) -> bool {
        self.records <= limits.records
            && self.payload <= limits.payload_bytes
            && self.path <= limits.path_bytes
    }

    pub(super) fn charge(self, payload: usize, path: usize) -> Result<Self, Error> {
        Ok(Self {
            records: self.records.checked_add(1).ok_or(Error::Overflow)?,
            payload: self.payload.checked_add(payload).ok_or(Error::Overflow)?,
            path: self.path.checked_add(path).ok_or(Error::Overflow)?,
        })
    }

    pub(super) fn release(self, payload: usize, path: usize) -> Result<Self, Error> {
        Ok(Self {
            records: self.records.checked_sub(1).ok_or(Error::InvalidInput)?,
            payload: self
                .payload
                .checked_sub(payload)
                .ok_or(Error::InvalidInput)?,
            path: self.path.checked_sub(path).ok_or(Error::InvalidInput)?,
        })
    }
}
