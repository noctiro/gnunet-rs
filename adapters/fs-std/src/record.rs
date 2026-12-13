//! Fallible big-endian fields for private FS task records. The owning codec
//! selects the record limit, field limits, tags and version.

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Format,
    Limit,
}

pub(crate) fn copy(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let mut output = Vec::new();
    output
        .try_reserve_exact(bytes.len())
        .map_err(|_| Error::Limit)?;
    output.extend_from_slice(bytes);
    Ok(output)
}

pub(crate) struct Writer<const LIMIT: usize>(Vec<u8>);

impl<const LIMIT: usize> Writer<LIMIT> {
    pub(crate) fn new() -> Self {
        Self(Vec::new())
    }

    #[cfg(feature = "network")]
    pub(crate) fn with_capacity(length: usize) -> Result<Self, Error> {
        if length > LIMIT {
            return Err(Error::Limit);
        }
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(length).map_err(|_| Error::Limit)?;
        Ok(Self(bytes))
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        self.0
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn remaining(&self) -> usize {
        LIMIT - self.len()
    }

    pub(crate) fn raw(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if bytes.len() > self.remaining() {
            return Err(Error::Limit);
        }
        self.0.try_reserve(bytes.len()).map_err(|_| Error::Limit)?;
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    fn blob_header(&self, length: usize) -> Result<([u8; 4], usize), Error> {
        let prefix = u32::try_from(length)
            .map_err(|_| Error::Limit)?
            .to_be_bytes();
        let total = prefix.len().checked_add(length).ok_or(Error::Limit)?;
        if total > self.remaining() {
            return Err(Error::Limit);
        }
        Ok((prefix, total))
    }

    pub(crate) fn blob(&mut self, bytes: &[u8], cap: usize) -> Result<(), Error> {
        if bytes.len() > cap {
            return Err(Error::Limit);
        }
        let (prefix, total) = self.blob_header(bytes.len())?;
        self.0.try_reserve(total).map_err(|_| Error::Limit)?;
        self.0.extend_from_slice(&prefix);
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    pub(crate) fn blob_space(&mut self, length: usize) -> Result<&mut [u8], Error> {
        let (prefix, total) = self.blob_header(length)?;
        self.0.try_reserve_exact(total).map_err(|_| Error::Limit)?;
        self.0.extend_from_slice(&prefix);
        let start = self.0.len();
        self.0.resize(start + length, 0);
        Ok(&mut self.0[start..])
    }

    #[cfg(feature = "network")]
    pub(crate) fn optional_blob(&mut self, bytes: Option<&[u8]>, cap: usize) -> Result<(), Error> {
        self.u8(u8::from(bytes.is_some()))?;
        if let Some(bytes) = bytes {
            self.blob(bytes, cap)?;
        }
        Ok(())
    }

    #[cfg(feature = "network")]
    pub(crate) fn nested<Failure: From<Error>>(
        &mut self,
        cap: usize,
        write: impl FnOnce(&mut Self) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        let prefix = self.0.len();
        self.u32(0)?;
        let start = self.0.len();
        write(self)?;
        let length = self.0.len() - start;
        if length > cap {
            return Err(Error::Limit.into());
        }
        let value = u32::try_from(length).map_err(|_| Error::Limit)?;
        self.0[prefix..start].copy_from_slice(&value.to_be_bytes());
        Ok(())
    }

    pub(crate) fn u8(&mut self, value: u8) -> Result<(), Error> {
        self.raw(&[value])
    }
    pub(crate) fn u16(&mut self, value: u16) -> Result<(), Error> {
        self.raw(&value.to_be_bytes())
    }
    pub(crate) fn u32(&mut self, value: u32) -> Result<(), Error> {
        self.raw(&value.to_be_bytes())
    }
    pub(crate) fn u64(&mut self, value: u64) -> Result<(), Error> {
        self.raw(&value.to_be_bytes())
    }
    pub(crate) fn u128(&mut self, value: u128) -> Result<(), Error> {
        self.raw(&value.to_be_bytes())
    }
    pub(crate) fn usize(&mut self, value: usize) -> Result<(), Error> {
        self.u64(u64::try_from(value).map_err(|_| Error::Limit)?)
    }
}

pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    #[cfg(feature = "network")]
    pub(crate) fn remaining(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn finish(self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Format)
        }
    }

    pub(crate) fn raw(&mut self, length: usize) -> Result<&'a [u8], Error> {
        self.0.split_off(..length).ok_or(Error::Format)
    }
    pub(crate) fn array_ref<const SIZE: usize>(&mut self) -> Result<&'a [u8; SIZE], Error> {
        let (array, rest) = self.0.split_first_chunk().ok_or(Error::Format)?;
        self.0 = rest;
        Ok(array)
    }
    pub(crate) fn array<const SIZE: usize>(&mut self) -> Result<[u8; SIZE], Error> {
        self.array_ref().copied()
    }
    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        self.0.split_off_first().copied().ok_or(Error::Format)
    }
    pub(crate) fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    pub(crate) fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    pub(crate) fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    pub(crate) fn u128(&mut self) -> Result<u128, Error> {
        Ok(u128::from_be_bytes(self.array()?))
    }
    pub(crate) fn usize(&mut self) -> Result<usize, Error> {
        usize::try_from(self.u64()?).map_err(|_| Error::Limit)
    }
    pub(crate) fn boolean(&mut self) -> Result<bool, Error> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Format),
        }
    }
    pub(crate) fn blob(&mut self, cap: usize) -> Result<&'a [u8], Error> {
        let length = usize::try_from(self.u32()?).map_err(|_| Error::Limit)?;
        if length > cap {
            return Err(Error::Limit);
        }
        self.raw(length)
    }
    #[cfg(feature = "network")]
    pub(crate) fn optional_blob(&mut self, cap: usize) -> Result<Option<&'a [u8]>, Error> {
        self.boolean()?.then(|| self.blob(cap)).transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_blob_must_fit_before_its_length_is_written() -> Result<(), Error> {
        let mut writer = Writer::<8>::new();
        writer.u16(0x0123)?;
        assert_eq!(writer.blob(b"abc", 3), Err(Error::Limit));
        assert_eq!(writer.blob(b"ab", 1), Err(Error::Limit));
        assert_eq!(writer.blob_space(usize::MAX), Err(Error::Limit));
        writer.blob_space(2)?.copy_from_slice(b"ab");
        assert_eq!(writer.finish(), [1, 35, 0, 0, 0, 2, b'a', b'b']);
        Ok(())
    }

    #[test]
    fn reader_borrows_exact_fields_and_distinguishes_limits_from_truncation() -> Result<(), Error> {
        let bytes = [0, 0, 0, 2, 0xab, 0xcd, 2];
        let mut reader = Reader::new(&bytes);
        assert!(std::ptr::eq(reader.blob(2)?, &bytes[4..6]));
        assert_eq!(reader.u16(), Err(Error::Format));
        assert_eq!(reader.boolean(), Err(Error::Format));
        assert_eq!(Reader::new(&bytes[..5]).blob(1), Err(Error::Limit));
        assert_eq!(Reader::new(&bytes[..5]).blob(2), Err(Error::Format));
        Ok(())
    }
}
