//! Bounded flat original-message reassembly, independent of communicator tokens.
use crate::{
    Times,
    fragment_coverage::{Span, bitmap_len},
    p2p::Fragment,
    receive_body::ReceiveBody,
};
use alloc::vec::Vec;
use gnunet_types::Error;
use gnunet_wire::official::{AbsoluteTime, HEADER_LEN};

pub(crate) const EXPIRY: u64 = crate::direct_fragment::REASSEMBLY_LIFETIME.0;

#[derive(Clone, Copy)]
pub(crate) struct Expiry {
    pub(crate) mono: u64,
    pub(crate) absolute: Option<AbsoluteTime>,
}
impl Expiry {
    pub(crate) const fn monotonic(mono: u64) -> Self {
        Self {
            mono,
            absolute: None,
        }
    }

    pub(crate) fn tighten(self, other: Self) -> Self {
        Self {
            mono: self.mono.min(other.mono),
            absolute: match (self.absolute, other.absolute) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            },
        }
    }

    pub(crate) fn expired(self, times: Times) -> bool {
        (self.mono != u64::MAX && times.monotonic().0 >= self.mono)
            || self.absolute.is_some_and(|at| times.absolute() >= at)
    }
}

pub(crate) struct Assembly {
    body: ReceiveBody,
    seen: Vec<u8>,
    missing: usize,
}
impl Assembly {
    pub(crate) fn new(total: u16) -> Result<Self, Error> {
        let length = usize::from(total);
        if length < HEADER_LEN {
            return Err(Error::Malformed);
        }
        let coverage = bitmap_len(length);
        let body = ReceiveBody::zeroed(length)?;
        let mut seen = Vec::new();
        seen.try_reserve_exact(coverage)
            .map_err(|_| Error::Capacity)?;
        seen.resize(coverage, 0);
        Ok(Self {
            body,
            seen,
            missing: length,
        })
    }
    pub(crate) fn charge(&self) -> usize {
        self.body.charge() + self.seen.capacity()
    }
    pub(crate) fn charge_for(total: u16) -> Result<usize, Error> {
        let length = usize::from(total);
        if length < HEADER_LEN {
            return Err(Error::Malformed);
        }
        length
            .checked_add(bitmap_len(length))
            .ok_or(Error::Overflow)
    }
    pub(crate) fn insert(&mut self, fragment: Fragment<'_>) -> Result<bool, Error> {
        let body = self.body.bytes_mut();
        if usize::from(fragment.total) != body.len() {
            return Err(Error::Malformed);
        }
        let span = Span::new(usize::from(fragment.offset), body.len(), fragment.body)?;
        self.missing -= span.insert(body, &mut self.seen)?;
        Ok(self.missing == 0)
    }
    pub(crate) fn into_body(self) -> ReceiveBody {
        self.body
    }
}
