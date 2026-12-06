//! Common archive decoder for borrowed spans and sequential original readback.

use crate::{
    BodyLayout, ContactKey, Error, OriginalLayout, OriginalSigner, Slot, SourceObservation,
    SourceRole, state::IncomingFrame, wire,
};
use core::ops::Range;
use gnunet_types::Error as Fault;

pub(super) trait ArchiveBytes: IncomingFrame {
    /// Memory already allocated by the decoder for this payload.
    fn allocated(&self) -> usize;
}

impl ArchiveBytes for &[u8] {
    fn allocated(&self) -> usize {
        0
    }
}

#[cfg(feature = "alloc")]
impl ArchiveBytes for crate::OwnedBytes {
    fn allocated(&self) -> usize {
        self.capacity()
    }
}

pub(super) trait Input {
    type Bytes: ArchiveBytes;

    fn array<const N: usize>(&mut self, range: Range<usize>) -> Result<[u8; N], Error>;
    fn bytes(&mut self, range: Range<usize>, budget: usize) -> Result<Self::Bytes, Error>;
}

pub(super) struct Slice<'archive>(&'archive [u8]);

impl<'archive> Input for Slice<'archive> {
    type Bytes = &'archive [u8];

    fn array<const N: usize>(&mut self, range: Range<usize>) -> Result<[u8; N], Error> {
        self.bytes(range, 0)?
            .try_into()
            .map_err(|_| Fault::Malformed.into())
    }

    fn bytes(&mut self, range: Range<usize>, _budget: usize) -> Result<Self::Bytes, Error> {
        self.0.get(range).ok_or_else(|| Fault::Truncated.into())
    }
}

#[cfg(feature = "alloc")]
pub(super) struct Sequential<'a, R>(&'a mut R);

#[cfg(feature = "alloc")]
impl<R: crate::ArchiveRead> Input for Sequential<'_, R> {
    type Bytes = crate::OwnedBytes;

    fn array<const N: usize>(&mut self, _range: Range<usize>) -> Result<[u8; N], Error> {
        let mut value = [0; N];
        self.0.read_exact(&mut value)?;
        Ok(value)
    }

    fn bytes(&mut self, range: Range<usize>, budget: usize) -> Result<Self::Bytes, Error> {
        let len = range.len();
        if len > budget {
            return Err(Fault::Capacity.into());
        }
        let mut data = zeroize::Zeroizing::new(alloc::vec::Vec::new());
        data.try_reserve_exact(len).map_err(|_| Fault::Capacity)?;
        if data.capacity() > budget {
            return Err(Fault::Capacity.into());
        }
        data.resize(len, 0);
        self.0.read_exact(&mut data)?;
        Ok(crate::OwnedBytes::new(data))
    }
}

pub(super) type Decoder<'archive> = InputDecoder<Slice<'archive>>;

pub(super) struct InputDecoder<I> {
    input: I,
    at: usize,
    len: usize,
}

impl<'archive> Decoder<'archive> {
    pub fn new(bytes: &'archive [u8]) -> Self {
        Self::at(bytes, 0)
    }

    pub(super) fn at(bytes: &'archive [u8], at: usize) -> Self {
        Self {
            input: Slice(bytes),
            at,
            len: bytes.len(),
        }
    }

    pub fn raw(&mut self, n: usize) -> Result<&'archive [u8], Error> {
        let range = self.take(n)?;
        self.input.bytes(range, 0)
    }
}

#[cfg(feature = "alloc")]
impl<'a, R: crate::ArchiveRead> InputDecoder<Sequential<'a, R>> {
    pub fn sequential(input: &'a mut R, len: usize) -> Self {
        Self {
            input: Sequential(input),
            at: 0,
            len,
        }
    }
}

impl<I: Input> InputDecoder<I> {
    pub(super) const fn position(&self) -> usize {
        self.at
    }

    pub fn check_len(&self, len: usize) -> Result<usize, Error> {
        let end = self.at.checked_add(len).ok_or(Fault::Overflow)?;
        if end > self.len {
            return Err(Fault::Truncated.into());
        }
        Ok(end)
    }

    fn take(&mut self, n: usize) -> Result<Range<usize>, Error> {
        let end = self.check_len(n)?;
        let range = self.at..end;
        self.at = end;
        Ok(range)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let range = self.take(N)?;
        self.input.array(range)
    }
    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.array::<1>()?[0])
    }
    pub fn bool(&mut self) -> Result<bool, Error> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Fault::Malformed.into()),
        }
    }
    pub fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    pub fn size(&mut self, max: usize) -> Result<usize, Error> {
        let n = usize::try_from(self.u64()?).map_err(|_| Fault::Overflow)?;
        if n > max {
            return Err(Fault::Capacity.into());
        }
        Ok(n)
    }
    pub fn slot(&mut self, max: usize) -> Result<Slot, Error> {
        let index = self.size(max.checked_sub(1).ok_or(Fault::Capacity)?)?;
        let generation = self.u64()?;
        if generation == 0 {
            return Err(Fault::Malformed.into());
        }
        Ok(Slot { index, generation })
    }
    pub fn contact(&mut self) -> Result<ContactKey, Error> {
        ContactKey::from_slot(self.slot(usize::MAX)?)
    }
    pub fn opt_array<const N: usize>(&mut self) -> Result<Option<[u8; N]>, Error> {
        if self.bool()? {
            Ok(Some(self.array()?))
        } else {
            Ok(None)
        }
    }
    pub fn opt_u64(&mut self) -> Result<Option<u64>, Error> {
        if self.bool()? {
            Ok(Some(self.u64()?))
        } else {
            Ok(None)
        }
    }
    pub fn opt_bytes(&mut self, max: usize, budget: usize) -> Result<Option<I::Bytes>, Error> {
        Ok(self.opt_range(max, budget)?.map(|(_, bytes)| bytes))
    }
    pub fn opt_range(
        &mut self,
        max: usize,
        budget: usize,
    ) -> Result<Option<(usize, I::Bytes)>, Error> {
        if !self.bool()? {
            return Ok(None);
        }
        let length = self.size(max)?;
        let range = self.take(length)?;
        let at = range.start;
        Ok(Some((at, self.input.bytes(range, budget)?)))
    }
    pub fn profile(&mut self) -> Result<wire::profile::Profile, Error> {
        use wire::profile::{Endian, Profile};

        let endian = match self.u8()? {
            0 => Endian::Little,
            1 => Endian::Big,
            _ => return Err(Fault::Malformed.into()),
        };
        let file_name_bytes = self.size(Profile::MAX_FILE_NAME_BYTES)?;
        let p = Profile {
            endian,
            file_name_bytes,
        };
        p.validate()?;
        Ok(p)
    }
    pub fn layout(&mut self) -> Result<OriginalLayout, Error> {
        let body = match self.u8()? {
            0 => BodyLayout::Portable,
            1 => BodyLayout::Explicit(self.profile()?),
            _ => return Err(Fault::Malformed.into()),
        };
        let padding = self.profile()?;
        let signer = match self.u8()? {
            0 => None,
            1 => Some(OriginalSigner::Member(self.array()?)),
            2 => Some(OriginalSigner::Peer(self.array()?)),
            _ => return Err(Fault::Malformed.into()),
        };
        let p = OriginalLayout {
            body,
            padding,
            signer,
        };
        p.validate()?;
        Ok(p)
    }
    pub fn role(&mut self) -> Result<SourceRole, Error> {
        match self.u8()? {
            0 => Ok(SourceRole::Client),
            1 => Ok(SourceRole::Peer(self.array()?)),
            2 => Ok(SourceRole::ServiceSigner(self.array()?)),
            _ => Err(Fault::Malformed.into()),
        }
    }
    pub fn source(&mut self) -> Result<SourceObservation, Error> {
        Ok(SourceObservation {
            room: self.slot(usize::MAX)?,
            source: self.slot(usize::MAX)?,
            role: self.role()?,
        })
    }
    pub fn end(self) -> Result<(), Error> {
        if self.at == self.len {
            Ok(())
        } else {
            Err(Fault::Malformed.into())
        }
    }
}
