//! Receive keys and anti-replay windows for one authenticated association.

use crate::{
    receive_buffer::ReceiveBuffer,
    wire::{self, RECORD_PREFIX},
};
use gnunet_session_crypto::{
    Prk,
    aead::Payload,
    session::{self, RecordKeys},
};
use gnunet_types::Error;
use gnunet_wire::official::HEADER_LEN;

const EPOCHS: usize = 10;

/// Rejection of the public epoch field before key derivation or authentication.
/// It says nothing about peer identity or transport health and changes no keys,
/// replay window, association or activity deadline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EpochRejection {
    /// The offered epoch is beyond the bounded speculative-derivation policy.
    TooNew,
    /// The offered epoch is outside the retained receive-key ring.
    TooOld,
}

impl EpochRejection {
    /// Preserve the original error classification for diagnostic/API consumers.
    #[must_use]
    pub const fn cause(self) -> Error {
        match self {
            Self::TooNew => Error::TooLarge,
            Self::TooOld => Error::Stale,
        }
    }
}

/// A receive failure classified at the actual record boundary. Only the public
/// epoch-policy checks produce `RejectedEpoch`; other failures keep their cause.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiveError {
    /// A single untrusted record must be discarded without retiring its owner.
    RejectedEpoch(EpochRejection),
    /// Original unmodified error from another receive step.
    Failed(Error),
}

impl ReceiveError {
    /// Return the original error without reclassifying a local failure.
    #[must_use]
    pub const fn cause(self) -> Error {
        match self {
            Self::RejectedEpoch(reason) => reason.cause(),
            Self::Failed(error) => error,
        }
    }
}

impl From<Error> for ReceiveError {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}

#[derive(Clone, Copy, Default)]
struct Window {
    maximum: u64,
    bits: u64,
}

impl Window {
    fn check(self, sequence: u64) -> Result<(), Error> {
        if sequence <= self.maximum {
            let behind = self.maximum - sequence;
            if behind >= 64 || self.bits & (1_u64 << behind) != 0 {
                return Err(Error::Replay);
            }
        }
        Ok(())
    }

    fn commit(&mut self, sequence: u64) {
        if sequence > self.maximum {
            let shift = sequence - self.maximum;
            self.bits = if shift >= 64 { 0 } else { self.bits << shift };
            self.maximum = sequence;
        }
        self.bits |= 1_u64 << (self.maximum - sequence);
    }
}

struct ActiveKeys {
    epoch: u64,
    keys: RecordKeys,
}

/// One receiving direction. Speculative keys are committed only after AEAD.
pub struct Receiver {
    // Retained epochs are contiguous through `maximum`. Their ring positions
    // identify them without storing an epoch number in each slot.
    secrets: [Option<Prk>; EPOCHS],
    replay: [Window; EPOCHS],
    maximum: u64,
    // Keep just the newest authenticated epoch prepared. Reordered records can
    // use older secrets without displacing the active traffic's keys.
    active: Option<ActiveKeys>,
}

impl Receiver {
    /// Install the authenticated traffic secret with the official initial epoch range.
    /// The initiator prefills nine future epochs. The responder starts at zero.
    pub fn new(key: Prk, initiator: bool, consumed_zero: bool) -> Result<Self, Error> {
        let mut secrets: [Option<Prk>; EPOCHS] = core::array::from_fn(|_| None);
        secrets[0] = Some(key);
        let mut maximum = 0;
        if initiator {
            for index in 1..EPOCHS {
                let previous = secrets[index - 1].as_ref().ok_or(Error::NotReady)?;
                secrets[index] = Some(session::next_application(previous)?);
            }
            maximum = EPOCHS as u64 - 1;
        }
        let mut replay = [Window::default(); EPOCHS];
        if consumed_zero {
            replay[0].commit(0);
        }
        Ok(Self {
            secrets,
            replay,
            maximum,
            active: None,
        })
    }

    /// Highest authenticated/source-prefetched epoch. It never regresses on reorder.
    #[must_use]
    pub const fn maximum_epoch(&self) -> u64 {
        self.maximum
    }

    /// Deprotect into caller storage and return authenticated `(sequence, bytes)`.
    /// A failure preserves keys/windows; authentication failure erases the affected range.
    pub fn open(&mut self, frame: &[u8], plaintext: &mut [u8]) -> Result<(u64, usize), Error> {
        self.open_classified(frame, plaintext)
            .map_err(ReceiveError::cause)
    }

    /// Deprotect with precise epoch-policy rejection provenance.
    /// Epoch refusal precedes speculative derivation and all mutation.
    pub fn open_classified(
        &mut self,
        frame: &[u8],
        plaintext: &mut [u8],
    ) -> Result<(u64, usize), ReceiveError> {
        self.open_buffer(ReceiveBuffer::Separate {
            wire: frame,
            scratch: plaintext,
        })
        .map(|(sequence, bytes)| (sequence, bytes.len()))
    }

    pub(crate) fn open_buffer<'plain>(
        &mut self,
        input: ReceiveBuffer<'_, 'plain>,
    ) -> Result<(u64, &'plain [u8]), ReceiveError> {
        let frame = input.wire();
        if wire::kind(frame)? != 83 || frame.len() < RECORD_PREFIX + HEADER_LEN {
            return Err(Error::InvalidInput.into());
        }
        let epoch = u64::from_be_bytes(wire::array(frame, 4)?);
        let tag = wire::array(frame, 20)?;
        let protected = wire::array(frame, 12)?;
        let end = frame.len();
        let body = input.ciphertext(RECORD_PREFIX..end)?;
        if epoch.saturating_sub(self.maximum) > 2 * EPOCHS as u64 {
            return Err(ReceiveError::RejectedEpoch(EpochRejection::TooNew));
        }
        if self.maximum.saturating_sub(epoch) >= EPOCHS as u64 {
            return Err(ReceiveError::RejectedEpoch(EpochRejection::TooOld));
        }
        let record = EncryptedRecord {
            tag,
            protected,
            body,
        };
        let opened = if epoch > self.maximum {
            self.open_future(epoch, record)
        } else {
            self.open_retained(epoch, record)
        };
        opened.map_err(ReceiveError::Failed)
    }

    fn open_retained<'plain>(
        &mut self,
        epoch: u64,
        record: EncryptedRecord<'_, 'plain>,
    ) -> Result<(u64, &'plain [u8]), Error> {
        let slot = index(epoch);
        let window = self.replay[slot];
        let (sequence, plaintext) = if let Some(active) = &self.active
            && active.epoch == epoch
        {
            let sequence = active.keys.sequence_number(&record.tag, &record.protected);
            window.check(sequence)?;
            (sequence, record.decrypt(&active.keys, sequence)?)
        } else {
            let secret = self.secrets[slot].as_ref().ok_or(Error::NotReady)?;
            let (keys, sequence, plaintext) = record.open(secret, window)?;
            if self
                .active
                .as_ref()
                .is_none_or(|active| active.epoch < epoch)
            {
                self.active = Some(ActiveKeys { epoch, keys });
            }
            (sequence, plaintext)
        };
        self.replay[slot].commit(sequence);
        Ok((sequence, plaintext))
    }

    #[cold]
    #[inline(never)]
    fn open_future<'plain>(
        &mut self,
        epoch: u64,
        record: EncryptedRecord<'_, 'plain>,
    ) -> Result<(u64, &'plain [u8]), Error> {
        let mut pending: [Option<Prk>; EPOCHS] = core::array::from_fn(|_| None);
        for number in self.maximum + 1..=epoch {
            let prior = index(number - 1);
            let secret = pending[prior]
                .as_ref()
                .or(self.secrets[prior].as_ref())
                .ok_or(Error::NotReady)?;
            pending[index(number)] = Some(session::next_application(secret)?);
        }
        let slot = index(epoch);
        let new = pending[slot].as_ref().ok_or(Error::NotReady)?;
        let (keys, sequence, plaintext) = record.open(new, Window::default())?;

        for (slot, secret) in pending.into_iter().enumerate() {
            if let Some(secret) = secret {
                self.secrets[slot] = Some(secret);
                self.replay[slot] = Window::default();
            }
        }
        self.replay[slot].commit(sequence);
        self.maximum = epoch;
        self.active = Some(ActiveKeys { epoch, keys });
        Ok((sequence, plaintext))
    }
}

fn index(epoch: u64) -> usize {
    (epoch % EPOCHS as u64) as usize
}

struct EncryptedRecord<'wire, 'plain> {
    tag: [u8; 16],
    protected: [u8; 8],
    body: Payload<'wire, 'plain>,
}

impl<'plain> EncryptedRecord<'_, 'plain> {
    fn open(self, secret: &Prk, replay: Window) -> Result<(RecordKeys, u64, &'plain [u8]), Error> {
        let (keys, sequence) =
            RecordKeys::derive_for_open(secret, &self.tag, &self.protected, |sequence| {
                replay.check(sequence)
            })?;
        let plaintext = self.decrypt(&keys, sequence)?;
        Ok((keys, sequence, plaintext))
    }

    fn decrypt(self, keys: &RecordKeys, sequence: u64) -> Result<&'plain [u8], Error> {
        let Self { tag, body, .. } = self;
        keys.open(sequence, body, &tag)
    }
}
