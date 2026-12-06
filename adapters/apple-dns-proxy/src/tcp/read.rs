//! Copy one bounded application delivery at its observed size.
use super::super::sdk;
use objc2_foundation::{NSData, NSError};
use std::io;
use zeroize::Zeroizing;

/// One owned stream chunk or the original read direction's end.
pub enum TcpRead {
    /// Original bytes, automatically wiped when discarded.
    Data(Zeroizing<Vec<u8>>),
    /// Empty native read; no later stream bytes can be read.
    End,
}
impl std::fmt::Debug for TcpRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Data(bytes) => f
                .debug_struct("TcpReadData")
                .field("bytes", &bytes.len())
                .finish(),
            Self::End => f.write_str("TcpReadEnd"),
        }
    }
}

pub(super) struct Limit(usize);

impl Limit {
    pub fn new(maximum: usize) -> io::Result<Self> {
        if !(1..=super::MAX_TCP_CHUNK_BYTES).contains(&maximum) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TCP read bound",
            ));
        }
        Ok(Self(maximum))
    }

    pub fn complete(&self, data: *mut NSData, error: *mut NSError) -> io::Result<TcpRead> {
        sdk::error_result(error)?;
        // SAFETY: The original SDK read callback lends this optional NSData until return.
        let Some(data) = (unsafe { data.as_ref() }) else {
            return Ok(TcpRead::End);
        };
        let len = data.length();
        if len == 0 {
            return Ok(TcpRead::End);
        }
        if len > self.0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "native TCP delivery exceeds its read bound",
            ));
        }
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(len)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        if bytes.capacity() > self.0 {
            return Err(io::Error::other("TCP read allocation exceeds bound"));
        }
        sdk::copy_data(data, &mut bytes);
        Ok(TcpRead::Data(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::{Limit, TcpRead};
    use objc2::rc::Retained;
    use objc2_foundation::NSData;
    use std::{io, ptr};

    #[test]
    fn one_native_delivery_can_hold_a_maximum_dns_tcp_frame() -> io::Result<()> {
        const FRAME: usize = u16::MAX as usize + 2;
        let mut expected = vec![0x45; FRAME];
        expected[..2].copy_from_slice(&u16::MAX.to_be_bytes());
        let data = NSData::with_bytes(&expected);
        let raw = Retained::as_ptr(&data).cast_mut();
        let cap = Limit::new(super::super::MAX_TCP_CHUNK_BYTES)?;
        let TcpRead::Data(bytes) = cap.complete(raw, ptr::null_mut())? else {
            return Err(io::Error::other("expected the full native delivery"));
        };
        assert_eq!(&*bytes, &expected);
        assert!(bytes.capacity() < cap.0);
        assert!(matches!(
            Limit::new(FRAME - 1)?.complete(raw, ptr::null_mut()),
            Err(error) if error.kind() == io::ErrorKind::InvalidData
        ));
        Ok(())
    }
}
