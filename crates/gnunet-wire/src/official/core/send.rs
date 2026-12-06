//! Size profiles and immutable ownership for CORE SEND bodies.

#[cfg(feature = "alloc")]
use super::SEND_PREFIX;
use super::{REMOTE_REQUEST_LIMIT, send_size};
use crate::official::MessageSequence;
#[cfg(feature = "alloc")]
use crate::official::{FrameBuffer, FrameInput, MessageHeader, OwnedFrame};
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

    #[cfg(feature = "alloc")]
    fn single_header(self) -> Option<MessageHeader> {
        if self.0.largest() != self.bytes().len() {
            return None;
        }
        self.0.frames().next().map(|frame| frame.header())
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

    /// Offer the single validated message and its original storage to a
    /// recipient. The buffer remains with the receive owner until transferred.
    /// Returns the original input unchanged for a multi-message sequence.
    pub fn into_single_frame(self) -> Result<(MessageHeader, FrameInput<'a>), Self> {
        match self.messages().single_header() {
            Some(header) => Ok((header, self.input)),
            None => Err(self),
        }
    }

    /// Keep the original immutable body within the caller's backing budget.
    /// Move the receive allocation if it fits; otherwise copy the sequence.
    ///
    /// # Errors
    /// A budget refusal or failed copy leaves the input with its receive owner.
    pub fn retain(mut self, backing_limit: usize) -> Result<OwnedSendMessages, Error> {
        let limit = backing_limit.min(self.input.bytes().len() + SEND_PREFIX);
        let frame = self.input.try_retain(limit)?;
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

    /// Full backing capacity, including any retained IPC prefix.
    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        self.frame.retained_bytes()
    }

    /// Lend the validated sequence without walking its frame headers again.
    #[must_use]
    pub fn messages(&self) -> SendMessages<'_> {
        SendMessages(MessageSequence::from_validated(self.bytes(), self.largest))
    }

    /// Recover the original allocation and validated header of a single message.
    /// A multi-message sequence is returned unchanged.
    pub fn into_single_frame(self) -> Result<(MessageHeader, FrameBuffer), Self> {
        match self.messages().single_header() {
            Some(header) => Ok((header, self.frame.into_buffer())),
            None => Err(self),
        }
    }
}
