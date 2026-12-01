//! Size profiles and immutable ownership for CORE SEND bodies.

#[cfg(feature = "alloc")]
use super::SEND_PREFIX;
use super::{REMOTE_REQUEST_LIMIT, send_size};
use crate::official::MessageSequence;
#[cfg(feature = "alloc")]
use crate::official::{FrameInput, OwnedFrame};
use gnunet_types::Error;

/// Complete application messages within the CORE IPC SEND size limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SendMessages<'a>(MessageSequence<'a>);

impl<'a> SendMessages<'a> {
    /// Validate the complete sequence and IPC size before retaining any bytes.
    ///
    /// # Errors
    /// Rejects a body outside the IPC limit or with an invalid frame boundary.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Error> {
        send_size(bytes.len())?;
        MessageSequence::decode(bytes).map(Self)
    }

    /// Borrow the original complete message bytes.
    #[must_use]
    pub const fn bytes(self) -> &'a [u8] {
        self.0.bytes()
    }

    /// Lend the same validated messages to the record encoder.
    #[must_use]
    pub const fn sequence(self) -> MessageSequence<'a> {
        self.0
    }

    /// Apply the remote aggregate and strict individual-message limits.
    ///
    /// # Errors
    /// Returns `TooLarge` if the aggregate exceeds the remote limit or any
    /// individual message reaches that limit. Loopback uses the IPC limit.
    pub fn check_remote(self) -> Result<(), Error> {
        if self.bytes().len() > REMOTE_REQUEST_LIMIT || self.0.largest() >= REMOTE_REQUEST_LIMIT {
            Err(Error::TooLarge)
        } else {
            Ok(())
        }
    }
}

/// The original validated IPC SEND body, with access to transferable storage.
#[cfg(feature = "alloc")]
#[derive(Debug)]
pub struct SendInput<'a> {
    input: FrameInput<'a>,
    largest: usize,
}

#[cfg(feature = "alloc")]
impl<'a> SendInput<'a> {
    pub(super) fn decode(mut input: FrameInput<'a>) -> Result<Self, Error> {
        let bytes = input.bytes().get(SEND_PREFIX..).ok_or(Error::Truncated)?;
        let largest = SendMessages::decode(bytes)?.sequence().largest();
        input.skip_prefix(SEND_PREFIX)?;
        Ok(Self { input, largest })
    }

    /// Lend the validated messages while the original input owns their bytes.
    #[must_use]
    pub fn messages(&self) -> SendMessages<'_> {
        SendMessages(MessageSequence::from_validated(
            self.input.bytes(),
            self.largest,
        ))
    }

    /// Keep the original immutable body. Transfer exact receive storage when
    /// available; otherwise copy only the message sequence.
    ///
    /// # Errors
    /// A failed copy leaves the original input storage with its receive owner.
    pub fn retain(mut self) -> Result<OwnedSendMessages, Error> {
        let limit = self.input.bytes().len() + SEND_PREFIX;
        let (frame, ()) = self.input.try_retain(limit, |_| Ok(()))?;
        Ok(OwnedSendMessages {
            frame,
            largest: self.largest,
        })
    }
}

/// An immutable SEND body whose frame checks survive transfer into a send queue.
#[cfg(feature = "alloc")]
#[derive(Debug)]
pub struct OwnedSendMessages {
    frame: OwnedFrame,
    largest: usize,
}

#[cfg(feature = "alloc")]
impl OwnedSendMessages {
    /// Original message bytes, excluding the IPC prefix.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.frame.bytes()
    }

    /// Lend the validated sequence without walking its frame headers again.
    #[must_use]
    pub fn messages(&self) -> SendMessages<'_> {
        SendMessages(MessageSequence::from_validated(self.bytes(), self.largest))
    }
}
