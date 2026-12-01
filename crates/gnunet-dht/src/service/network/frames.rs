//! Original wire prefixes, payload ownership and purpose6 signing work.
use super::{Job, JobKind, Peer, PeerFrame};
use crate::service::{
    payloads::{Payload, Payloads},
    storage::retained::{Interest, Retained},
};
use alloc::vec::Vec;
use gnunet_crypto::EddsaPublicKey;
use gnunet_types::Error;
use gnunet_wire::official::{
    AbsoluteTime,
    dht::{Path, ResultMessage, RouteOptions},
};

mod prefix;
use prefix::{PathInput, Prefix};
mod put;
pub(super) use put::{PutBatch, PutFrame};

const SIGNATURE_SLOT: [u8; 64] = [0; 64];

pub(super) type Staged<'id> = Pending<'id, ()>;
pub(super) type WireFrames = Retained<Vec<u8>>;
pub(super) type WireFrame = Interest<Vec<u8>>;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum State {
    Queued,
    Signing,
    Retiring,
    Discarded,
}

impl State {
    pub(super) const fn issued(self) -> bool {
        matches!(self, Self::Signing | Self::Retiring)
    }

    pub(super) const fn retiring(self) -> bool {
        matches!(self, Self::Retiring | Self::Discarded)
    }
}

pub(super) struct Pending<'id, Tail = Payload> {
    pub job: Job<'id>,
    pub kind: JobKind,
    pub peer: Peer<'id>,
    pub frame: Packet<Tail>,
    pub until: u64,
    pub state: State,
    pub put: Option<super::PutId<'id>>,
    // Full original first-child Job identifies one observed P2P fanout.
    pub monitor: Option<Job<'id>>,
}

pub(super) struct Packet<Tail> {
    bytes: PacketBytes<Tail>,
    wire_len: usize,
    options: RouteOptions,
}

enum PacketBytes<Tail> {
    Complete(WireFrame),
    SharedPrefix { prefix: WireFrame, payload: Tail },
    Split { prefix: Prefix, payload: Tail },
}

impl<Tail> Packet<Tail> {
    pub(super) fn wire_len(&self) -> usize {
        self.wire_len
    }

    pub(super) fn needs_signature(&self) -> bool {
        matches!(&self.bytes, PacketBytes::Split { prefix, .. } if prefix.needs_signature())
    }

    pub(super) fn signing_material(
        &self,
        successor: &[u8; 32],
    ) -> Result<[u8; crate::path::SIGNED_LEN], Error> {
        match &self.bytes {
            PacketBytes::Split { prefix, .. } => prefix.signing_material(successor),
            PacketBytes::Complete(_) | PacketBytes::SharedPrefix { .. } => Err(Error::Conflict),
        }
    }

    pub(super) fn seal(
        &mut self,
        sender: EddsaPublicKey,
        successor: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<(), Error> {
        match &mut self.bytes {
            PacketBytes::Split { prefix, .. } => prefix.seal(sender, successor, signature),
            PacketBytes::Complete(_) | PacketBytes::SharedPrefix { .. } => Err(Error::Conflict),
        }
    }
}

impl Packet<Payload> {
    pub(super) fn view<'a>(
        &'a self,
        frames: &'a WireFrames,
        pool: &'a Payloads,
    ) -> Option<PeerFrame<'a>> {
        let (prefix, payload) = match &self.bytes {
            PacketBytes::Complete(frame) => (frames.get(frame)?.as_slice(), &[][..]),
            PacketBytes::SharedPrefix { prefix, payload } => {
                (frames.get(prefix)?.as_slice(), pool.bytes(payload))
            }
            PacketBytes::Split { prefix, payload } => (prefix.wire()?, pool.bytes(payload)),
        };
        Some(PeerFrame {
            prefix,
            payload,
            options: self.options,
        })
    }

    pub(super) fn release(self, frames: &mut WireFrames, pool: &mut Payloads) {
        match self.bytes {
            PacketBytes::Complete(frame) => frames.release(frame),
            PacketBytes::SharedPrefix { prefix, payload } => {
                frames.release(prefix);
                pool.release(payload);
            }
            PacketBytes::Split { payload, .. } => pool.release(payload),
        }
    }
}

impl<'id, Tail> Pending<'id, Tail> {
    fn new(job: Job<'id>, peer: Peer<'id>, kind: JobKind, frame: Packet<Tail>, until: u64) -> Self {
        Self {
            job,
            kind,
            peer,
            frame,
            until,
            state: State::Queued,
            put: None,
            monitor: None,
        }
    }

    pub(super) fn map_tail<T>(self, attach: impl FnOnce(Tail) -> T) -> Pending<'id, T> {
        let Self {
            job,
            kind,
            peer,
            frame,
            until,
            state,
            put,
            monitor,
        } = self;
        Pending {
            job,
            kind,
            peer,
            frame: Packet {
                bytes: match frame.bytes {
                    PacketBytes::Complete(frame) => PacketBytes::Complete(frame),
                    PacketBytes::SharedPrefix { prefix, payload } => PacketBytes::SharedPrefix {
                        prefix,
                        payload: attach(payload),
                    },
                    PacketBytes::Split { prefix, payload } => PacketBytes::Split {
                        prefix,
                        payload: attach(payload),
                    },
                },
                wire_len: frame.wire_len,
                options: frame.options,
            },
            until,
            state,
            put,
            monitor,
        }
    }
}

impl<'id> Staged<'id> {
    pub(super) fn attach(self, payload: Payload) -> Pending<'id> {
        self.map_tail(|()| payload)
    }
}

impl<'id> Pending<'id> {
    pub(super) fn get(
        job: Job<'id>,
        peer: Peer<'id>,
        frame: WireFrame,
        wire_len: usize,
        options: RouteOptions,
        until: u64,
    ) -> Self {
        Self::new(
            job,
            peer,
            JobKind::Get,
            Packet {
                bytes: PacketBytes::Complete(frame),
                wire_len,
                options,
            },
            until,
        )
    }
}

/// One validated RESULT layout with the slot for this node's signature, if recorded.
pub(super) struct ResultFrame<'a> {
    message: ResultMessage<'a>,
    wire_len: usize,
}

impl<'a> ResultFrame<'a> {
    pub(super) fn new(mut message: ResultMessage<'a>) -> Result<Self, Error> {
        message.sender_signature = message
            .options
            .contains(RouteOptions::RECORD_ROUTE)
            .then_some(&SIGNATURE_SLOT);
        Ok(Self {
            wire_len: message.encoded_len()?,
            message,
        })
    }

    pub(super) fn wire_len(&self) -> usize {
        self.wire_len
    }

    pub(super) fn stage<'id, Tail>(
        self,
        job: Job<'id>,
        peer: Peer<'id>,
        hash: &[u8; 64],
        until: u64,
        tail: Tail,
    ) -> Result<Pending<'id, Tail>, Error> {
        let message = self.message;
        let path = message.sender_signature.map(|_| {
            PathInput::new(
                hash,
                message.expiration,
                message.truncated_peer,
                message.put_path,
                message.get_path,
            )
        });
        let prefix = Prefix::encode(
            self.wire_len - message.payload.len(),
            path,
            |slot, bytes| {
                ResultMessage {
                    sender_signature: slot,
                    ..message
                }
                .encode_prefix(bytes)
            },
        )?;
        Ok(Pending::new(
            job,
            peer,
            JobKind::Result,
            Packet {
                bytes: PacketBytes::Split {
                    prefix,
                    payload: tail,
                },
                wire_len: self.wire_len,
                options: message.options,
            },
            until,
        ))
    }
}

pub(super) struct Block<'a> {
    // Opaque current RESULT field, preserved only while forwarding that result.
    // New replies synthesized from local/cache blocks use zero explicitly.
    pub reserved: u16,
    pub kind: u32,
    pub options: RouteOptions,
    pub expiration: u64,
    pub payload: &'a [u8],
    pub truncated: Option<&'a [u8; 32]>,
    pub put: Path<'a>,
    pub get: Path<'a>,
}
impl Block<'_> {
    pub fn result<'a>(&'a self, requested: &'a [u8; 64]) -> ResultMessage<'a> {
        ResultMessage {
            block_type: self.kind,
            reserved: self.reserved,
            options: self.options,
            expiration: AbsoluteTime::from_micros(self.expiration),
            key: requested,
            truncated_peer: self.truncated,
            put_path: self.put,
            get_path: self.get,
            sender_signature: None,
            payload: self.payload,
        }
    }
}
