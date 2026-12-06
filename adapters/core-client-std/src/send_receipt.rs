//! Observations of the original CORE_SEND bytes and terminal source ownership.

use super::{ConnectionEpoch, Message, Peer, SendCompletion, SendId};

/// Private-minted original CORE_SEND physical state. It describes bytes in the
/// native service MQ, never remote receipt or delivery. Copying a receipt keeps
/// the same observation; consumers deduplicate by original send and byte total.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PayloadState<'a> {
    peer: Peer<'a>,
    send: SendId<'a>,
    written: usize,
    frame_bytes: usize,
}
impl<'a> PayloadState<'a> {
    pub(super) const fn record(
        peer: Peer<'a>,
        send: SendId<'a>,
        written: usize,
        frame_bytes: usize,
    ) -> Self {
        Self {
            peer,
            send,
            written,
            frame_bytes,
        }
    }

    /// Original physical service MQ generation.
    #[must_use]
    pub const fn epoch(self) -> ConnectionEpoch<'a> {
        self.peer.epoch()
    }
    /// Original announced peer generation, even after disconnect/reconnect.
    #[must_use]
    pub const fn peer(self) -> Peer<'a> {
        self.peer
    }
    /// Exact original admitted source/send operation.
    #[must_use]
    pub const fn send(self) -> SendId<'a> {
        self.send
    }
    /// Cumulative bytes actually written from the original CORE_SEND frame.
    /// This includes its IPC envelope; request/control bytes are excluded.
    #[must_use]
    pub const fn written(self) -> usize {
        self.written
    }
    /// Exact complete CORE_SEND frame size, including its IPC envelope.
    #[must_use]
    pub const fn frame_bytes(self) -> usize {
        self.frame_bytes
    }
    /// Whether any actual byte of this original CORE_SEND was exposed.
    #[must_use]
    pub const fn exposed(self) -> bool {
        self.written != 0
    }
    /// Whether all bytes of this original local CORE_SEND were written.
    #[must_use]
    pub const fn complete(self) -> bool {
        self.written == self.frame_bytes
    }
}
/// One actual positive original payload write, minted only after native poll_write
/// and the pure original operation both committed this same nonzero byte range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PayloadWrite<'a> {
    state: PayloadState<'a>,
    bytes: usize,
}
impl<'a> PayloadWrite<'a> {
    pub(super) const fn record(state: PayloadState<'a>, bytes: usize) -> Self {
        Self { state, bytes }
    }

    /// Original cumulative physical state after this exact write.
    #[must_use]
    pub const fn state(self) -> PayloadState<'a> {
        self.state
    }
    /// This exact original positive native byte range length.
    #[must_use]
    pub const fn bytes(self) -> usize {
        self.bytes
    }
    /// Original cumulative byte offset before this exact write.
    #[must_use]
    pub const fn previous(self) -> usize {
        self.state.written - self.bytes
    }
}
/// Terminal physical state and local result for one original send.
/// This receipt returns the original source and does not attest remote delivery.
pub struct SendFinished<'a> {
    payload: PayloadState<'a>,
    completion: SendCompletion<Message>,
}

impl<'a> SendFinished<'a> {
    pub(super) const fn record(
        payload: PayloadState<'a>,
        completion: SendCompletion<Message>,
    ) -> Self {
        Self {
            payload,
            completion,
        }
    }

    /// Physical byte state for the original operation, including partial output.
    #[must_use]
    pub const fn payload(&self) -> PayloadState<'a> {
        self.payload
    }

    /// Borrow the original source and its terminal local result.
    #[must_use]
    pub const fn completion(&self) -> &SendCompletion<Message> {
        &self.completion
    }

    /// Return the terminal byte state and move out the original source and result.
    #[must_use]
    pub fn into_parts(self) -> (PayloadState<'a>, SendCompletion<Message>) {
        (self.payload, self.completion)
    }
}
