use crate::{Request, Response, SensitiveBytes, envelope, wire};
use core::fmt;
use gnunet_types::Error;
use zeroize::{Zeroize, Zeroizing};

/// Caller-sized scratch for sensitive Messenger data. Clear erases the live
/// prefix, unused bytes stay zero, and drop erases the whole array.
pub struct SensitiveBuffer<const N: usize> {
    bytes: Zeroizing<[u8; N]>,
    len: usize,
}

impl<const N: usize> fmt::Debug for SensitiveBuffer<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SensitiveBuffer([REDACTED])")
            .field("length", &self.len)
            .field("capacity", &N)
            .finish()
    }
}

impl<const N: usize> Default for SensitiveBuffer<N> {
    fn default() -> Self {
        Self::new()
    }
}

struct PendingWrite<'a> {
    bytes: &'a mut [u8],
    committed: bool,
}

impl Drop for PendingWrite<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.bytes.zeroize();
        }
    }
}

// The writer must initialize the full slice on success. Erase partial output
// on error or unwind; only the admitted range is writable.
pub(crate) fn write_exact<E: From<Error>>(
    bytes: &mut [u8],
    write: impl FnOnce(&mut [u8]) -> Result<usize, E>,
) -> Result<(), E> {
    let len = bytes.len();
    let mut pending = PendingWrite {
        bytes,
        committed: false,
    };
    if write(pending.bytes)? != len {
        return Err(Error::Conflict.into());
    }
    pending.committed = true;
    Ok(())
}

impl<const N: usize> SensitiveBuffer<N> {
    /// Create empty storage without allocating on the heap.
    pub fn new() -> Self {
        Self {
            bytes: Zeroizing::new([0; N]),
            len: 0,
        }
    }

    /// Current retained encoded byte count.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether this owner retains no message bytes.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Borrow the sensitive bytes explicitly for protocol or storage use.
    pub fn expose(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Borrow the redacted opaque wire view without a copy.
    pub fn view(&self) -> SensitiveBytes<'_> {
        SensitiveBytes::new(self.expose())
    }

    /// Erase the retained bytes. Unused capacity is already zero.
    pub fn clear(&mut self) {
        if !self.is_empty() {
            self.bytes[..self.len].zeroize();
            self.len = 0;
        }
    }

    /// Replace the contents after admission. A capacity error preserves the old
    /// contents; a failed or short write leaves the buffer empty and erased.
    pub(crate) fn replace_exact<E: From<Error>>(
        &mut self,
        len: usize,
        write: impl FnOnce(&mut [u8]) -> Result<usize, E>,
    ) -> Result<(), E> {
        if len > N {
            return Err(Error::Capacity.into());
        }
        self.clear();
        write_exact(&mut self.bytes[..len], write)?;
        self.len = len;
        Ok(())
    }

    /// Copy bytes into this owner. The caller remains responsible for the
    /// original storage. Capacity failure preserves the previous contents.
    pub fn copy_from(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.replace_exact(bytes.len(), |output| {
            output.copy_from_slice(bytes);
            Ok(output.len())
        })
    }

    /// Encode an official outer request into zeroizing ownership. This does not
    /// assert validity/authentication of its opaque inner message body.
    pub fn encode_request(&mut self, request: Request<'_>) -> Result<(), Error> {
        self.replace_exact(request.encoded_len()?, |output| request.encode(output))
    }
    /// Encode an actual outer notification into zeroizing ownership, without a
    /// synthetic receipt or claim that a native/service event has occurred.
    pub fn encode_response(
        &mut self,
        response: Response<'_>,
        profile: wire::profile::Profile,
    ) -> Result<(), Error> {
        profile.validate()?;
        self.replace_exact(response.encoded_len()?, |output| {
            response.encode(profile, output)
        })
    }
    /// Structurally decode one retained original client IPC request.
    pub fn request(&self) -> Result<Request<'_>, Error> {
        Request::decode(self.expose())
    }
    /// Structurally decode one retained original service notification.
    pub fn response(&self, profile: wire::profile::Profile) -> Result<Response<'_>, Error> {
        Response::decode(self.expose(), profile)
    }

    /// Encode every typed signed body and explicit original-producer padding
    /// directly into zeroizing ownership. Signature validity remains separate.
    pub fn encode_message(
        &mut self,
        header: envelope::Header<'_>,
        body: wire::body::Body<'_>,
        profile: wire::profile::Profile,
        padding: wire::padding::Encode<'_>,
    ) -> Result<(), Error> {
        if header.kind != body.kind() {
            return Err(Error::InvalidInput);
        }
        let len = wire::message::encoded_len(body, profile, padding)?;
        self.replace_exact(len, |output| {
            wire::message::encode(header, body, profile, padding, output)
        })
    }
    /// Borrow all typed signed-message fields, with explicit padding context.
    /// This checks structure, not hash/signature/room authorization.
    pub fn message(
        &self,
        profile: wire::profile::Profile,
        padding: wire::padding::Decode,
    ) -> Result<wire::message::Message<'_>, Error> {
        wire::message::Message::decode(self.expose(), profile, padding)
    }
    /// Encode a typed short message into erased storage using a caller-provided
    /// carried digest. No cryptographic operation or decryption is performed.
    pub fn encode_short(
        &mut self,
        hash: &[u8; 64],
        body: wire::body::Body<'_>,
        profile: wire::profile::Profile,
        padding: wire::padding::Encode<'_>,
    ) -> Result<(), Error> {
        let len = wire::message::short_encoded_len(body, profile, padding)?;
        self.replace_exact(len, |output| {
            wire::message::encode_short(hash, body, profile, padding, output)
        })
    }
    /// Borrow a typed short message; its carried hash is still unverified.
    pub fn short(
        &self,
        profile: wire::profile::Profile,
        padding: wire::padding::Decode,
    ) -> Result<wire::message::Short<'_>, Error> {
        wire::message::Short::decode(self.expose(), profile, padding)
    }
    /// Encode each packed record payload directly into erased storage. Private
    /// record ciphertext remains opaque; no NAMESTORE/storage receipt is implied.
    pub fn encode_record(
        &mut self,
        record: wire::records::Record<'_>,
        profile: wire::profile::Profile,
    ) -> Result<(), Error> {
        profile.validate()?;
        record.validate()?;
        self.replace_exact(record.encoded_len(), |output| {
            record.encode(profile, output)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shorter_replacement_erases_the_old_suffix() {
        let mut buffer = SensitiveBuffer::<32>::new();
        assert_eq!(buffer.copy_from(b"old retained data"), Ok(()));
        assert_eq!(buffer.copy_from(b"new"), Ok(()));
        assert_eq!(buffer.expose(), b"new");
        assert!(buffer.bytes[3..].iter().all(|&byte| byte == 0));
        buffer.clear();
        assert!(buffer.bytes.iter().all(|&byte| byte == 0));
    }

    #[test]
    fn admission_preserves_previous_bytes_and_failed_writes_erase() {
        let mut buffer = SensitiveBuffer::<32>::new();
        assert_eq!(buffer.copy_from(b"previous"), Ok(()));
        assert_eq!(buffer.copy_from(&[1; 33]), Err(Error::Capacity));
        assert_eq!(buffer.expose(), b"previous");

        for (result, expected) in [
            (Err(Error::Authentication), Error::Authentication),
            (Ok(3), Error::Conflict),
        ] {
            assert_eq!(buffer.copy_from(b"longer than the next write"), Ok(()));
            assert_eq!(
                buffer.replace_exact(4, |output| {
                    output.fill(0x5a);
                    result
                }),
                Err(expected),
            );
            assert!(buffer.is_empty());
            assert!(buffer.bytes.iter().all(|&byte| byte == 0));
        }
    }

    #[cfg(panic = "unwind")]
    #[test]
    #[expect(
        clippy::panic,
        reason = "Inject a writer panic to verify erasure on unwind"
    )]
    fn unwinding_writer_erases_partial_output() {
        extern crate std;

        use std::panic::{AssertUnwindSafe, catch_unwind, panic_any};

        let mut buffer = SensitiveBuffer::<32>::new();
        assert_eq!(buffer.copy_from(b"previous"), Ok(()));
        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                buffer.replace_exact(4, |output| -> Result<usize, Error> {
                    output.fill(0x5a);
                    panic_any("writer unwound");
                })
            }))
            .is_err()
        );
        assert!(buffer.is_empty());
        assert!(buffer.bytes.iter().all(|&byte| byte == 0));
    }
}
