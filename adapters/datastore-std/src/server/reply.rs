use super::request::ReceivedRequest;
use gnunet_datastore::{ReplyBuffer, ReplyKind};
use gnunet_service_runtime::framing::{Class, FixedFrameSpare, Framed, OwnedFrame, WriteProgress};
use gnunet_types::Error as ProtocolError;
use gnunet_wire::official::{FrameBuffer, HEADER_LEN, datastore::STATUS_LEN};
use std::{
    io,
    task::{Context, Poll},
};

#[derive(Default)]
pub(super) struct Replies {
    data: Option<FixedFrameSpare>,
}

impl Replies {
    pub(super) fn take_for(&mut self, request: &ReceivedRequest) -> Option<FrameBuffer> {
        if !matches!(request.as_ref().ok()?.reply(), ReplyKind::Query) {
            return None;
        }
        self.data.as_mut()?.take_recovered()
    }

    pub(super) fn enqueue(
        &mut self,
        framed: &mut Framed<u64>,
        serial: u64,
        reply: Reply,
    ) -> Result<(), ProtocolError> {
        match reply {
            Reply::Status(bytes, value) => {
                if let Some(payload) = value {
                    framed.recycle_payload(payload);
                }
                framed.enqueue_copy(&bytes, serial, Class::Ordinary)
            }
            Reply::End(bytes) => framed.enqueue_copy(&bytes, serial, Class::Ordinary),
            Reply::Owned(frame) => {
                FixedFrameSpare::select(&mut self.data, frame.len())?;
                framed
                    .enqueue_owned(frame, serial, Class::Ordinary)
                    .map_err(|error| error.reason)
            }
        }
    }

    pub(super) fn poll_write(
        &mut self,
        framed: &mut Framed<u64>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<WriteProgress<u64>>> {
        framed.poll_write_with_spares(cx, self.data.as_mut())
    }
}

pub(super) enum Reply {
    Status([u8; STATUS_LEN], Option<OwnedFrame>),
    End([u8; HEADER_LEN]),
    Owned(OwnedFrame),
}

pub(super) enum ReplyFrame<'a> {
    None,
    Status(&'a mut Option<FrameBuffer>),
    Query {
        header: [u8; HEADER_LEN],
        frame: Option<FrameBuffer>,
    },
}

impl ReplyBuffer for ReplyFrame<'_> {
    fn prepare(&mut self, length: usize) -> Result<&mut [u8], ProtocolError> {
        let frame: &mut Option<FrameBuffer> = match self {
            Self::None => {
                return if length == 0 {
                    Ok(&mut [])
                } else {
                    Err(ProtocolError::Conflict)
                };
            }
            Self::Status(frame) => frame,
            Self::Query { header, frame } => {
                if length <= HEADER_LEN {
                    let bytes = frame
                        .as_mut()
                        .map_or(header.as_mut_slice(), FrameBuffer::bytes_mut);
                    return bytes.get_mut(..length).ok_or(ProtocolError::Capacity);
                }
                frame
            }
        };
        if frame
            .as_ref()
            .is_none_or(|frame| frame.bytes().len() != length)
        {
            *frame = Some(FrameBuffer::zeroed(length, 0)?);
        }
        frame
            .as_mut()
            .map(FrameBuffer::bytes_mut)
            .ok_or(ProtocolError::Conflict)
    }
}

impl<'a> ReplyFrame<'a> {
    pub(super) fn new(
        kind: ReplyKind,
        status: &'a mut Option<FrameBuffer>,
        query: Option<FrameBuffer>,
    ) -> Self {
        match kind {
            ReplyKind::None => Self::None,
            ReplyKind::Status => Self::Status(status),
            ReplyKind::Query => Self::Query {
                header: [0; HEADER_LEN],
                frame: query,
            },
        }
    }

    pub(super) fn finish(
        self,
        length: usize,
        value: Option<OwnedFrame>,
    ) -> Result<Reply, ProtocolError> {
        let frame = match self {
            Self::None => return Err(ProtocolError::Conflict),
            Self::Status(frame) if length == STATUS_LEN => {
                let bytes = frame.as_ref().ok_or(ProtocolError::Conflict)?.bytes();
                return Ok(Reply::Status(reply_prefix(bytes)?, value));
            }
            Self::Status(frame) => frame.take(),
            Self::Query { header, frame } if length == HEADER_LEN => {
                // A failed DATA read may encode DATA_END in the owned frame's head.
                let bytes = frame.as_ref().map_or(header.as_slice(), FrameBuffer::bytes);
                return Ok(Reply::End(reply_prefix(bytes)?));
            }
            Self::Query { frame, .. } => frame,
        };
        let mut frame = frame.ok_or(ProtocolError::Conflict)?.freeze();
        if length != frame.len() {
            frame.retain_range(0..length, frame.retained_bytes())?;
        }
        Ok(Reply::Owned(frame))
    }
}

fn reply_prefix<const N: usize>(bytes: &[u8]) -> Result<[u8; N], ProtocolError> {
    bytes.first_chunk().copied().ok_or(ProtocolError::Conflict)
}

#[cfg(test)]
mod tests;
