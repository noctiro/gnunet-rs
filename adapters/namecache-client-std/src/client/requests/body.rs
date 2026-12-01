//! Request bytes retained before the physical send queue accepts them.

use crate::{AbsoluteTime, SignedFrame, client::Origin, ipc};
use gnunet_service_runtime::framing::{Class, OwnedFrame, PrefixedFrame, SendQueue, SharedFrame};
use gnunet_types::Error;
use gnunet_wire::official::FrameBuffer;

pub(in crate::client) enum Purpose<'a> {
    Lookup(&'a [u8; ipc::QUERY_LEN]),
    Cache,
    Delete,
}

pub(in crate::client) enum Draft<'a> {
    Lookup(&'a [u8; ipc::QUERY_LEN]),
    Cache(&'a [u8]),
    CacheShared(&'a SharedFrame),
    CacheSigned(&'a SignedFrame),
    Delete(&'a [u8; ipc::QUERY_LEN]),
}

impl<'a> Draft<'a> {
    pub(in crate::client) fn wire(&self, rid: u32) -> ipc::Request<'a> {
        let block = match self {
            Self::Lookup(query) => return ipc::Request::Lookup { rid, query },
            Self::Delete(query) => return ipc::Request::Delete { rid, query },
            Self::Cache(block) => block,
            Self::CacheShared(block) => block.bytes(),
            Self::CacheSigned(block) => block.bytes(),
        };
        ipc::Request::Cache {
            rid,
            expiration: AbsoluteTime::UNIX_EPOCH,
            block,
        }
    }

    pub(in crate::client) fn unsigned_cache(&self) -> Option<&'a [u8]> {
        match self {
            Self::Cache(block) => Some(block),
            Self::CacheShared(block) => Some(block.bytes()),
            Self::CacheSigned(_) | Self::Lookup(_) | Self::Delete(_) => None,
        }
    }

    fn shared(&self) -> Option<&'a SharedFrame> {
        match self {
            Self::CacheShared(block) => Some(block),
            Self::CacheSigned(block) => Some(block.frame()),
            Self::Cache(_) | Self::Lookup(_) | Self::Delete(_) => None,
        }
    }

    pub(in crate::client) fn fit_capacity(self, available: usize) -> Self {
        match self.shared() {
            Some(frame) if frame.retained_bytes() > available.saturating_sub(ipc::BLOCK_PREFIX) => {
                Self::Cache(frame.bytes())
            }
            _ => self,
        }
    }
}

enum CacheFrame {
    Whole(OwnedFrame),
    Split(PrefixedFrame),
}

impl CacheFrame {
    fn buffered(self) -> Body {
        let capacity = match &self {
            Self::Whole(frame) => frame.retained_bytes(),
            Self::Split(frame) => frame.retained_bytes(),
        };
        Body {
            content: Content::Cache(Some(self)),
            capacity,
        }
    }

    fn enqueue<'id>(
        self,
        queue: &mut SendQueue<'_, Origin<'id>>,
        origin: Origin<'id>,
    ) -> Result<(), (Error, Self)> {
        match self {
            Self::Whole(frame) => queue
                .enqueue_owned(frame, origin, Class::Ordinary)
                .map_err(|r| (r.reason, Self::Whole(r.value.0))),
            Self::Split(frame) => queue
                .enqueue_parts(frame, origin, Class::Ordinary)
                .map_err(|r| (r.reason, Self::Split(r.value.0))),
        }
    }
}

enum Content {
    Lookup([u8; ipc::QUERY_LEN]),
    // The physical queue owns the frame after admission; the row keeps its kind.
    Cache(Option<CacheFrame>),
    Delete([u8; ipc::QUERY_LEN]),
}

pub(super) struct Body {
    content: Content,
    capacity: usize,
}

impl Body {
    pub(super) fn new(draft: Draft<'_>, rid: u32, len: usize) -> Result<Self, Error> {
        let wire = draft.wire(rid);
        let content = match wire {
            ipc::Request::Lookup { query, .. } => Content::Lookup(*query),
            ipc::Request::Delete { query, .. } => Content::Delete(*query),
            ipc::Request::Cache { .. } => {
                let cache = if let Some(block) = draft.shared() {
                    let mut prefix = [0; ipc::BLOCK_PREFIX];
                    wire.encode_cache_prefix(&mut prefix)?;
                    CacheFrame::Split(PrefixedFrame::copy_prefix(&prefix, block.clone())?)
                } else {
                    let mut buffer = FrameBuffer::zeroed(len, 0)?;
                    wire.encode(buffer.bytes_mut())?;
                    CacheFrame::Whole(buffer.freeze())
                };
                return Ok(cache.buffered());
            }
        };
        Ok(Self {
            content,
            capacity: ipc::QUERY_MESSAGE_LEN,
        })
    }

    pub(super) const fn capacity(&self) -> usize {
        self.capacity
    }

    pub(super) const fn purpose(&self) -> Purpose<'_> {
        match &self.content {
            Content::Lookup(query) => Purpose::Lookup(query),
            Content::Cache(_) => Purpose::Cache,
            Content::Delete(_) => Purpose::Delete,
        }
    }

    pub(super) fn enqueue<'id>(
        &mut self,
        queue: &mut SendQueue<'_, Origin<'id>>,
        origin: Origin<'id>,
    ) -> Result<(), Error> {
        let rid = origin.rid;
        let wire = match &mut self.content {
            Content::Lookup(query) => ipc::Request::Lookup { rid, query },
            Content::Delete(query) => ipc::Request::Delete { rid, query },
            Content::Cache(stored) => {
                return match stored.take().ok_or(Error::Conflict)?.enqueue(queue, origin) {
                    Ok(()) => Ok(()),
                    Err((reason, frame)) => {
                        *stored = Some(frame);
                        Err(reason)
                    }
                };
            }
        };
        queue.enqueue_encoded(ipc::QUERY_MESSAGE_LEN, origin, Class::Ordinary, |bytes| {
            wire.encode(bytes)
        })
    }

    pub(super) fn discard_buffered(&mut self) {
        if let Content::Cache(frame) = &mut self.content {
            *frame = None;
        }
    }
}
