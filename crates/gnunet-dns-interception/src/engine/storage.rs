//! Bounded storage for the shared phase machine.

use crate::Query;
#[cfg(feature = "alloc")]
use crate::{OwnedQuery, query::copy_body};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use gnunet_types::Error;
use zeroize::Zeroize;
#[cfg(feature = "alloc")]
use zeroize::Zeroizing;

pub(super) enum Directory<T, const N: usize> {
    Fixed([T; N]),
    #[cfg(feature = "alloc")]
    Shared(Vec<T>),
}

impl<T: Default, const N: usize> Directory<T, N> {
    pub(super) fn inline() -> Self {
        Self::Fixed(core::array::from_fn(|_| T::default()))
    }

    #[cfg(feature = "alloc")]
    pub(super) fn shared(len: usize) -> Result<Self, Error> {
        let mut rows = Vec::new();
        rows.try_reserve_exact(len).map_err(|_| Error::Capacity)?;
        rows.resize_with(len, T::default);
        Ok(Self::Shared(rows))
    }
}

impl<T, const N: usize> Deref for Directory<T, N> {
    type Target = [T];

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Fixed(rows) => rows,
            #[cfg(feature = "alloc")]
            Self::Shared(rows) => rows,
        }
    }
}

impl<T, const N: usize> DerefMut for Directory<T, N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Fixed(rows) => rows,
            #[cfg(feature = "alloc")]
            Self::Shared(rows) => rows,
        }
    }
}

pub(super) enum Input<'a> {
    Borrowed(Query<'a>),
    #[cfg(feature = "alloc")]
    Owned(OwnedQuery),
}

impl Input<'_> {
    pub(super) fn bytes(&self) -> &[u8] {
        match self {
            Self::Borrowed(query) => query.bytes(),
            #[cfg(feature = "alloc")]
            Self::Owned(query) => query.bytes(),
        }
    }
}

pub(super) enum Payload {
    Fixed(usize),
    #[cfg(feature = "alloc")]
    Shared(Zeroizing<Vec<u8>>),
}

impl Payload {
    pub(super) fn charge(&self) -> usize {
        match self {
            Self::Fixed(len) => *len,
            #[cfg(feature = "alloc")]
            Self::Shared(bytes) => bytes.capacity(),
        }
    }
}

pub(super) enum Payloads<'space> {
    Fixed {
        bytes: &'space mut [u8],
        lane: usize,
    },
    #[cfg(feature = "alloc")]
    Shared,
}

impl Payloads<'_> {
    pub(super) fn get<'a>(&'a self, row: usize, payload: &'a Payload) -> Result<&'a [u8], Error> {
        match (self, payload) {
            (Self::Fixed { bytes, lane }, Payload::Fixed(len)) => {
                cell(bytes, *lane, row)?.get(..*len).ok_or(Error::Conflict)
            }
            #[cfg(feature = "alloc")]
            (Self::Shared, Payload::Shared(bytes)) => Ok(bytes),
            #[cfg(feature = "alloc")]
            _ => Err(Error::Conflict),
        }
    }

    pub(super) fn insert(
        &mut self,
        row: usize,
        free: usize,
        input: Input<'_>,
    ) -> Result<Payload, Error> {
        match (self, input) {
            (Self::Fixed { bytes: arena, lane }, input) => {
                let bytes = input.bytes();
                if bytes.len() > free {
                    return Err(Error::Capacity);
                }
                let cell = cell_mut(arena, *lane, row)?;
                cell.get_mut(..bytes.len())
                    .ok_or(Error::Capacity)?
                    .copy_from_slice(bytes);
                Ok(Payload::Fixed(bytes.len()))
            }
            #[cfg(feature = "alloc")]
            (Self::Shared, Input::Borrowed(query)) => {
                copy_body(query.bytes(), free).map(Payload::Shared)
            }
            #[cfg(feature = "alloc")]
            (Self::Shared, Input::Owned(query)) => {
                let buffer = query.into_buffer();
                if buffer.capacity() > free {
                    return Err(Error::Capacity);
                }
                Ok(Payload::Shared(buffer))
            }
        }
    }

    pub(super) fn replace(
        &mut self,
        row: usize,
        current: &mut Payload,
        free: usize,
        bytes: &[u8],
    ) -> Result<(), Error> {
        match (self, current) {
            (Self::Fixed { bytes: arena, lane }, Payload::Fixed(len)) => {
                if bytes.len().saturating_sub(*len) > free {
                    return Err(Error::Capacity);
                }
                let cell = cell_mut(arena, *lane, row)?;
                let output = cell
                    .get_mut(..bytes.len().max(*len))
                    .ok_or(Error::Capacity)?;
                let (body, tail) = output.split_at_mut(bytes.len());
                body.copy_from_slice(bytes);
                tail.zeroize();
                *len = bytes.len();
            }
            #[cfg(feature = "alloc")]
            (Self::Shared, Payload::Shared(buffer)) if bytes.len() <= buffer.capacity() => {
                let overlap = buffer.len().min(bytes.len());
                let (old, retired) = buffer.split_at_mut(overlap);
                let (new, additional) = bytes.split_at(overlap);
                // Overwrite the live prefix and erase only the bytes leaving it.
                old.copy_from_slice(new);
                retired.zeroize();
                buffer.truncate(overlap);
                buffer.extend_from_slice(additional);
            }
            #[cfg(feature = "alloc")]
            (Self::Shared, current @ Payload::Shared(_)) => {
                *current = Payload::Shared(copy_body(bytes, free)?);
            }
            #[cfg(feature = "alloc")]
            _ => return Err(Error::Conflict),
        }
        Ok(())
    }

    pub(super) fn release(&mut self, row: usize, payload: &Payload) -> Result<(), Error> {
        match (self, payload) {
            (Self::Fixed { bytes, lane }, Payload::Fixed(len)) => {
                cell_mut(bytes, *lane, row)?
                    .get_mut(..*len)
                    .ok_or(Error::Conflict)?
                    .zeroize();
            }
            #[cfg(feature = "alloc")]
            (Self::Shared, Payload::Shared(_)) => {}
            #[cfg(feature = "alloc")]
            _ => return Err(Error::Conflict),
        }
        Ok(())
    }
}

impl Drop for Payloads<'_> {
    fn drop(&mut self) {
        match self {
            Self::Fixed { bytes, .. } => bytes.zeroize(),
            #[cfg(feature = "alloc")]
            Self::Shared => {}
        }
    }
}

fn cell(bytes: &[u8], lane: usize, row: usize) -> Result<&[u8], Error> {
    bytes.chunks_exact(lane).nth(row).ok_or(Error::Conflict)
}

fn cell_mut(bytes: &mut [u8], lane: usize, row: usize) -> Result<&mut [u8], Error> {
    bytes.chunks_exact_mut(lane).nth(row).ok_or(Error::Conflict)
}
