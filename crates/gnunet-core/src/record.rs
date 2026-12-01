//! CORE application-record protection and directional epoch ownership.
mod receive;

use crate::wire::{self, RECORD_PREFIX};
use gnunet_session_crypto::{
    Prk,
    aead::Payload,
    session::{self, RecordKeys},
};
use gnunet_types::Error;
use gnunet_wire::official::MessageSequence;
pub use receive::{EpochRejection, ReceiveError, Receiver};

const EPOCH_US: u64 = 12 * 60 * 60 * 1_000_000;

/// One sending direction. No Clone, secret export or implicit randomness.
pub struct Sender {
    key: Prk,
    prepared: Option<RecordKeys>,
    epoch: u64,
    sequence: u64,
    expires: u64,
}
impl Sender {
    /// Install a verified direction's key, with its already-consumed sequence count.
    #[must_use]
    pub const fn new(key: Prk, next_sequence: u64, now: u64) -> Self {
        Self {
            key,
            prepared: None,
            epoch: 0,
            sequence: next_sequence,
            expires: now.saturating_add(EPOCH_US),
        }
    }
    /// Current public epoch and next sequence; these disclose no key bytes.
    #[must_use]
    pub const fn position(&self) -> (u64, u64) {
        (self.epoch, self.sequence)
    }
    /// Advance due to an authenticated heartbeat's key-update request.
    pub fn update(&mut self, now: u64) -> Result<(), Error> {
        let epoch = self.epoch.checked_add(1).ok_or(Error::TooLarge)?;
        let key = session::next_application(&self.key)?;
        self.key = key;
        self.prepared = None;
        self.epoch = epoch;
        self.sequence = 0;
        self.expires = now.saturating_add(EPOCH_US);
        Ok(())
    }
    /// Protect complete messages. The returned frame must be retained by its host
    /// until transport admission; encoding establishes no send/processing ACK.
    pub fn seal(&mut self, now: u64, plaintext: &[u8], output: &mut [u8]) -> Result<usize, Error> {
        self.seal_messages(now, MessageSequence::decode(plaintext)?, output)
    }

    pub(crate) fn seal_messages(
        &mut self,
        now: u64,
        messages: MessageSequence<'_>,
        output: &mut [u8],
    ) -> Result<usize, Error> {
        let plaintext = messages.bytes();
        let size = plaintext
            .len()
            .checked_add(RECORD_PREFIX)
            .ok_or(Error::Overflow)?;
        if size > usize::from(u16::MAX) {
            return Err(Error::TooLarge);
        }
        if output.len() < size {
            return Err(Error::Capacity);
        }
        if self.sequence == u64::MAX || now > self.expires {
            self.update(now)?;
        }
        let keys = match &mut self.prepared {
            Some(keys) => keys,
            empty => empty.insert(RecordKeys::derive(&self.key)?),
        };
        let payload = Payload::separate(plaintext, &mut output[RECORD_PREFIX..size])?;
        let (tag, sequence) = keys.seal(self.sequence, payload)?;
        wire::header(output, size, 83)?;
        output[4..12].copy_from_slice(&self.epoch.to_be_bytes());
        output[12..20].copy_from_slice(&sequence);
        output[20..36].copy_from_slice(&tag);
        self.sequence += 1;
        Ok(size)
    }
}
