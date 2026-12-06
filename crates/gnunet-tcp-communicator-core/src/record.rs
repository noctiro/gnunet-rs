//! Persistent ordered AES-CTR and source32-byte truncated ratcheting HMAC.
//! This component does not grant a key/record any session or peerstore authority.
use crate::{
    storage::RecordBacking,
    wire::{self, Shape},
};
use gnunet_session_crypto::{
    Prk,
    session::{TcpStream, tcp_material},
};
use gnunet_types::{Error, Rejected};
use gnunet_wire::official::{FrameParts, HEADER_LEN};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// Exclusively owned one-direction stream with source-independent MAC ratchet.
/// No clone, debug dump, rewind, automatic entropy or hidden message sequence.
pub struct Direction {
    cipher: TcpStream,
    failed: bool,
}
impl Direction {
    /// Derive the exact official TCP labels from an already-established PRK.
    /// The caller must obtain it with the source-selected KEM, never substitute
    /// ordinary X25519 for the initial Elligator shared secret.
    pub fn new(prk: &Prk) -> Result<Self, Error> {
        let cipher = tcp_material(prk)?.into_stream();
        Ok(Self {
            cipher,
            failed: false,
        })
    }
    fn crypt(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        self.apply_cipher(|cipher| cipher.crypt(bytes))
    }
    fn crypt_into(&mut self, input: &[u8], output: &mut [u8]) -> Result<(), Error> {
        self.apply_cipher(|cipher| cipher.crypt_into(input, output))
    }
    fn apply_cipher(
        &mut self,
        apply: impl FnOnce(&mut TcpStream) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.failed {
            return Err(Error::Closed);
        }
        if let Err(e) = apply(&mut self.cipher) {
            self.failed = true;
            return Err(e);
        }
        Ok(())
    }
    fn authenticate(&mut self, parts: &[&[u8]]) -> [u8; 32] {
        self.cipher.hmac_ratchet(parts)
    }
    /// Encrypt/decrypt the exact initial confirmation or signed ACK continuation.
    /// These source items are not passed through calculate_hmac, so this changes
    /// only CTR position. Framing/identity/challenge checks belong to the owner.
    pub fn handshake_fragment(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        self.crypt(bytes)
    }
    /// Encode and encrypt one complete official transport message inside a BOX.
    /// Capacity/framing refusal precedes any ratchet/cipher/output mutation.
    pub fn seal_box(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        if self.failed {
            return Err(Error::Closed);
        }
        let parts = FrameParts::new(payload, &[]).map_err(|_| Error::Malformed)?;
        let n = self.stage_box(parts, out)?;
        self.encrypt_prepared(&mut out[..n])?;
        Ok(n)
    }
    /// Source mq_send preparation: ratchet the MAC without encrypting yet.
    /// This commits the ordered BOX; the caller must drain or retire its stream.
    pub(crate) fn stage_box(
        &mut self,
        payload: FrameParts<'_>,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        if self.failed {
            return Err(Error::Closed);
        }
        let size = wire::BOX_PREFIX + payload.encoded_len();
        let record = out.get_mut(..size).ok_or(Error::Capacity)?;
        let (header, body) = record.split_at_mut(wire::BOX_PREFIX);
        payload.encode(body)?;
        header[..2].copy_from_slice(&(body.len() as u16).to_be_bytes());
        header[2..HEADER_LEN].copy_from_slice(&wire::BOX_TYPE.to_be_bytes());
        header[HEADER_LEN..].copy_from_slice(&self.authenticate(&[body]));
        Ok(size)
    }
    /// Encrypt the next MAC-prepared BOX in its existing storage.
    pub(crate) fn encrypt_prepared(&mut self, prepared: &mut [u8]) -> Result<(), Error> {
        self.crypt(prepared)
    }
    /// Encode the source FINISH, authenticating all36bytes with its MAC zeroed.
    /// Capacity failure leaves the stream, ratchet and caller output untouched.
    pub fn seal_finish(&mut self, out: &mut [u8]) -> Result<usize, Error> {
        let n = self.stage_finish(out)?;
        self.crypt(&mut out[..n])?;
        Ok(n)
    }
    pub(crate) fn stage_finish(&mut self, out: &mut [u8]) -> Result<usize, Error> {
        if self.failed {
            return Err(Error::Closed);
        }
        if out.len() < wire::BOX_PREFIX {
            return Err(Error::Capacity);
        }
        let mut fin = [0; wire::BOX_PREFIX];
        fin[..2].copy_from_slice(&(wire::BOX_PREFIX as u16).to_be_bytes());
        fin[2..HEADER_LEN].copy_from_slice(&wire::FINISH_TYPE.to_be_bytes());
        let tag = self.authenticate(&[&fin]);
        fin[HEADER_LEN..].copy_from_slice(&tag);
        out[..wire::BOX_PREFIX].copy_from_slice(&fin);
        Ok(wire::BOX_PREFIX)
    }
    /// Authenticate a caller-prepared signed rekey using the old cipher, then
    /// replace both contexts with the new KEM PRK at the exact record boundary.
    /// All fallible framing/capacity/new-material validation happens beforehand.
    pub fn seal_rekey(
        &mut self,
        plaintext: &[u8; wire::REKEY],
        new_prk: &Prk,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        if self.failed {
            return Err(Error::Closed);
        }
        if Shape::decode(plaintext)? != Shape::Rekey {
            return Err(Error::Malformed);
        }
        if out.len() < wire::REKEY {
            return Err(Error::Capacity);
        }
        let next = Self::new(new_prk)?;
        let tag = self.authenticate(&[
            &plaintext[..HEADER_LEN],
            &[0; wire::MAC_BYTES],
            &plaintext[wire::BOX_PREFIX..],
        ]);
        out[..wire::REKEY].copy_from_slice(plaintext);
        out[HEADER_LEN..wire::BOX_PREFIX].copy_from_slice(&tag);
        self.crypt(&mut out[..wire::REKEY])?;
        *self = next;
        Ok(wire::REKEY)
    }
}
/// One complete record. Non-ACK MACs are verified; ACK's signature is still
/// unverified here because its wire layout has no record MAC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Record<'a> {
    /// Verified source ratcheting MAC; inner transport framing needs owner check.
    Box(&'a [u8]),
    /// Signature/challenge unverified; use wire::verify_ack before admission.
    Ack(&'a [u8]),
    /// MAC verified; signed identity/replay and replacement PRK remain pending.
    Rekey(&'a [u8]),
    /// Authenticated source request to destroy the queue.
    Finish,
}

/// Exclusive backing admitted for any complete TCP record.
pub(crate) struct RecordStorage<'a>(RecordBacking<'a>);

impl<'a> RecordStorage<'a> {
    pub(crate) fn check(backing: RecordBacking<'a>) -> Result<Self, Rejected<RecordBacking<'a>>> {
        if backing.limit() < wire::MAX_RECORD {
            return Err(Rejected {
                reason: Error::Capacity,
                value: backing,
            });
        }
        Ok(Self(backing))
    }

    pub(crate) fn into_backing(self) -> RecordBacking<'a> {
        self.0
    }

    pub(crate) fn trim_erased(&mut self) {
        self.0.trim_erased();
    }
}

/// Caller-buffered record decoder that never decrypts past a record boundary.
/// This avoids advancing the old CTR context over ciphertext after a rekey.
/// It holds exclusive backing and erases plaintext on failure or drop.
pub struct Receiver<'a> {
    direction: Direction,
    buffer: RecordBacking<'a>,
    filled: usize,
    shape: Option<Shape>,
    verified: bool,
    terminal: bool,
}
impl<'a> Receiver<'a> {
    /// Reserve enough caller storage for a full 65,535-byte payload plus prefix.
    pub fn new(prk: &Prk, buffer: &'a mut [u8]) -> Result<Self, Error> {
        let buffer = RecordStorage::check(RecordBacking::Borrowed(buffer)).map_err(|r| r.reason)?;
        Ok(Self::with_storage(Direction::new(prk)?, buffer))
    }
    /// Continue the unique CTR/MAC owner after the initial 136-byte
    /// confirmation has consumed stream position. No cipher context is cloned.
    /// Capacity rejection returns the original consumed-position Direction.
    #[expect(
        clippy::result_large_err,
        reason = "The no-alloc rejection must return the unique live expanded cipher rather than drop, clone or reset its authority"
    )]
    pub fn with_direction(
        direction: Direction,
        buffer: &'a mut [u8],
    ) -> Result<Self, Rejected<Direction>> {
        match RecordStorage::check(RecordBacking::Borrowed(buffer)) {
            Ok(buffer) => Ok(Self::with_storage(direction, buffer)),
            Err(rejection) => Err(Rejected {
                value: direction,
                reason: rejection.reason,
            }),
        }
    }

    pub(crate) fn with_storage(direction: Direction, buffer: RecordStorage<'a>) -> Self {
        Self {
            direction,
            buffer: buffer.into_backing(),
            filled: 0,
            shape: None,
            verified: false,
            terminal: false,
        }
    }
    pub(crate) fn into_storage(mut self) -> RecordStorage<'a> {
        self.buffer[..self.filled].zeroize();
        self.filled = 0;
        RecordStorage(core::mem::take(&mut self.buffer))
    }
    pub(crate) fn trim_idle_storage(&mut self) {
        if self.filled == 0 {
            self.buffer.trim_erased();
        }
    }
    fn fail<T>(&mut self, error: Error) -> Result<T, Error> {
        self.buffer[..self.filled].zeroize();
        self.terminal = true;
        Err(error)
    }
    /// Consume only bytes for the next record, preserving unconsumed ciphertext
    /// in the caller. Pending/partial input retains exact stream position.
    pub fn push(&mut self, input: &[u8]) -> Result<usize, Error> {
        if self.terminal {
            return Err(Error::Closed);
        }
        if self
            .shape
            .is_some_and(|shape| self.filled == shape.length())
        {
            return Err(Error::WouldBlock);
        }
        let mut taken = 0;
        while taken < input.len() {
            let end = self.shape.map_or(HEADER_LEN, Shape::length);
            let n = core::cmp::min(end - self.filled, input.len() - taken);
            if let Err(error) = self.buffer.ensure_len(self.filled + n) {
                return self.fail(error);
            }
            let output = &mut self.buffer[self.filled..self.filled + n];
            self.filled += n;
            if let Err(e) = self.direction.crypt_into(&input[taken..taken + n], output) {
                return self.fail(e);
            }
            taken += n;
            if self.filled == HEADER_LEN && self.shape.is_none() {
                match Shape::decode(&self.buffer[..HEADER_LEN]) {
                    Ok(shape) => self.shape = Some(shape),
                    Err(e) => return self.fail(e),
                }
            }
            if self
                .shape
                .is_some_and(|shape| self.filled == shape.length())
            {
                break;
            }
        }
        Ok(taken)
    }
    /// Whether this same current record already passed its one MAC verification.
    /// This is diagnostic sequencing, not a new authentication capability.
    pub(crate) const fn is_verified(&self) -> bool {
        self.verified
    }
    /// Authenticate exactly once before exposing record bytes. Source MAC keys
    /// ratchet on each verification attempt, including a failed tag; failure
    /// closes this decoder and erases its plaintext. No packet is replayed.
    pub fn record(&mut self) -> Result<Record<'_>, Error> {
        if self.terminal {
            return Err(Error::Closed);
        }
        let shape = self.shape.ok_or(Error::WouldBlock)?;
        if self.filled != shape.length() {
            return Err(Error::WouldBlock);
        }
        if !self.verified {
            let tag = match shape {
                Shape::Box(_) => Some(
                    self.direction
                        .authenticate(&[&self.buffer[wire::BOX_PREFIX..self.filled]]),
                ),
                Shape::Rekey | Shape::Finish => Some(self.direction.authenticate(&[
                    &self.buffer[..HEADER_LEN],
                    &[0; wire::MAC_BYTES],
                    &self.buffer[wire::BOX_PREFIX..self.filled],
                ])),
                Shape::Ack => None,
            };
            if tag.is_some_and(|tag| {
                !bool::from(tag.ct_eq(&self.buffer[HEADER_LEN..wire::BOX_PREFIX]))
            }) {
                return self.fail(Error::Authentication);
            }
            self.verified = true;
        }
        Ok(self.record_view(shape))
    }
    /// Borrow an already authenticated record without repeating its ratchet.
    pub(crate) fn verified_record(&self) -> Result<Record<'_>, Error> {
        if self.terminal {
            return Err(Error::Closed);
        }
        if !self.verified {
            return Err(Error::NotReady);
        }
        self.shape
            .map(|shape| self.record_view(shape))
            .ok_or(Error::NotReady)
    }

    fn record_view(&self, shape: Shape) -> Record<'_> {
        match shape {
            Shape::Box(_) => Record::Box(&self.buffer[wire::BOX_PREFIX..self.filled]),
            Shape::Ack => Record::Ack(&self.buffer[..self.filled]),
            Shape::Rekey => Record::Rekey(&self.buffer[..self.filled]),
            Shape::Finish => Record::Finish,
        }
    }
    /// Length from the authenticated BOX cursor, even after consuming its bytes.
    pub(crate) fn verified_box_len(&self) -> Result<usize, Error> {
        if self.terminal {
            return Err(Error::Closed);
        }
        if !self.verified {
            return Err(Error::NotReady);
        }
        match self.shape {
            Some(Shape::Box(_)) => Ok(self.filled - wire::BOX_PREFIX),
            _ => Err(Error::Conflict),
        }
    }

    /// Lend authenticated BOX storage only to its consuming session lease.
    pub(crate) fn verified_box_mut(&mut self) -> Result<&mut [u8], Error> {
        let size = self.verified_box_len()?;
        Ok(&mut self.buffer[wire::BOX_PREFIX..wire::BOX_PREFIX + size])
    }

    /// Release one already verified BOX/ACK record. A rekey requires the actual
    /// checked new PRK; FINISH makes further stream operations permanently closed.
    pub fn release(&mut self) -> Result<(), Error> {
        if self.terminal {
            return Err(Error::Closed);
        }
        if !self.verified {
            return Err(Error::NotReady);
        }
        match self.shape {
            Some(Shape::Rekey) => return Err(Error::NotReady),
            Some(Shape::Finish) => self.terminal = true,
            _ => {}
        }
        self.buffer[..self.filled].zeroize();
        self.filled = 0;
        self.shape = None;
        self.verified = false;
        Ok(())
    }
    /// Commit a signature/replay-checked rekey and release exactly its old-key
    /// record. Source ciphertext following it has not been decrypted yet.
    pub fn rekey(&mut self, prk: &Prk) -> Result<(), Error> {
        if self.terminal {
            return Err(Error::Closed);
        }
        if !self.verified || self.shape != Some(Shape::Rekey) {
            return Err(Error::NotReady);
        }
        let next = Direction::new(prk)?;
        self.direction = next;
        self.buffer[..self.filled].zeroize();
        self.filled = 0;
        self.shape = None;
        self.verified = false;
        Ok(())
    }
}
impl Drop for Receiver<'_> {
    fn drop(&mut self) {
        self.buffer[..self.filled].zeroize();
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;

    #[test]
    fn idle_receive_releases_large_storage_only_after_original_box_settles() -> Result<(), Error> {
        let prk = Prk::from_bytes([42; 32]);
        let mut sender = Direction::new(&prk)?;
        let storage = RecordStorage::check(RecordBacking::growable()).map_err(|r| r.reason)?;
        let mut receiver = Receiver::with_storage(Direction::new(&prk)?, storage);
        let mut payload = alloc::vec![0xa5; wire::MAX_RECORD - wire::BOX_PREFIX];
        payload[..2].copy_from_slice(&u16::MAX.to_be_bytes());
        let mut ciphertext = alloc::vec![0; wire::MAX_RECORD];
        let size = sender.seal_box(&payload, &mut ciphertext)?;
        assert_eq!(receiver.push(&ciphertext[..size - 1])?, size - 1);
        let original = receiver.buffer.as_ptr();
        receiver.trim_idle_storage();
        assert_eq!(receiver.buffer.as_ptr(), original);
        assert_eq!(receiver.push(&ciphertext[size - 1..size])?, 1);
        assert_eq!(receiver.record()?, Record::Box(&payload));
        let original = receiver.buffer.as_ptr();
        receiver.trim_idle_storage();
        assert_eq!(receiver.buffer.as_ptr(), original);
        assert_eq!(receiver.verified_record()?, Record::Box(&payload));

        receiver.release()?;
        assert!(
            matches!(&receiver.buffer, RecordBacking::Owned(bytes) if bytes.capacity() == wire::MAX_RECORD)
        );
        receiver.trim_idle_storage();
        assert!(matches!(&receiver.buffer, RecordBacking::Owned(bytes) if bytes.capacity() == 0));

        let payload = [0, 4, 0x12, 0x34];
        let size = sender.seal_box(&payload, &mut ciphertext)?;
        assert_eq!(receiver.push(&ciphertext[..size])?, size);
        assert_eq!(receiver.record()?, Record::Box(&payload));
        receiver.release()?;
        let original = receiver.buffer.as_ptr();
        receiver.trim_idle_storage();
        assert!(!receiver.buffer.is_empty());
        assert_eq!(receiver.buffer.as_ptr(), original);
        Ok(())
    }
}
