//! Lookup admission and preparation of replies that depend on storage changes.

use gnunet_namecache::{Cache, Change};
use gnunet_service_runtime::framing::{Class, SendQueue};
use gnunet_types::Error;
use gnunet_wire::official::{
    AbsoluteTime, FrameBuffer, FrameInput, FrameParts, FrameView, OwnedFrame,
    namecache::{BLOCK_PREFIX, QUERY_LEN, RESULT_LEN, Request, Response},
};

#[derive(Clone, Copy, Debug)]
pub(super) enum Observation {
    Lookup,
    Found,
    Cache,
    Delete,
}

pub(super) fn reserve<Origin: Copy>(
    queue: &mut SendQueue<'_, Origin>,
    size: usize,
    frame_limit: usize,
) -> Result<bool, Error> {
    if size > frame_limit {
        return Err(Error::TooLarge);
    }
    match queue.reserve(size, Class::Ordinary) {
        Ok(()) => Ok(true),
        Err(Error::WouldBlock) => Ok(false),
        Err(error) => Err(error),
    }
}

pub(super) enum Lookup<'a, 'query> {
    Answer(LookupReply<'a>),
    Expired(ExpiredLookup<'query>),
}

impl<'a, 'query> Lookup<'a, 'query> {
    pub(super) fn from_cache(
        cache: &'a mut Cache,
        rid: u32,
        query: &'query [u8; QUERY_LEN],
        now: AbsoluteTime,
    ) -> Self {
        let (expiration, body) = match cache.lookup_frame(query) {
            Some((expiration, _)) if expiration < now => {
                return Self::Expired(ExpiredLookup { rid, query });
            }
            Some(hit) => hit,
            None => (AbsoluteTime::UNIX_EPOCH, FrameView::borrowed(&[])),
        };
        Self::Answer(LookupReply {
            rid,
            expiration,
            body,
        })
    }
}

pub(super) struct LookupReply<'a> {
    rid: u32,
    expiration: AbsoluteTime,
    body: FrameView<'a>,
}

impl LookupReply<'_> {
    pub(super) fn enqueue<Origin: Copy>(
        mut self,
        queue: &mut SendQueue<'_, Origin>,
        origin: Origin,
        frame_limit: usize,
        mut observe: impl FnMut(Observation),
    ) -> Result<bool, Error> {
        let response = Response::Lookup {
            rid: self.rid,
            expiration: self.expiration,
            block: self.body.bytes(),
        };
        let size = response.encoded_len()?;
        if !reserve(queue, size, frame_limit)? {
            return Ok(false);
        }
        let found = size > BLOCK_PREFIX;
        if found {
            let mut prefix = [0; BLOCK_PREFIX];
            response.encode_lookup_prefix(&mut prefix)?;
            // Only the fixed CACHE header may remain hidden. The send queue
            // accounts for that backing and compacts when its spare budget is full.
            if let Some(body) = self.body.try_share_within(size)? {
                queue.enqueue_prefixed(&prefix, body, origin, Class::Ordinary)?;
            } else {
                let parts = FrameParts::new(&prefix, self.body.bytes())?;
                queue.enqueue_copy_parts(parts, origin, Class::Ordinary)?;
            }
        } else {
            queue.enqueue_encoded(size, origin, Class::Ordinary, |out| response.encode(out))?;
        }
        observe(Observation::Lookup);
        if found {
            observe(Observation::Found);
        }
        Ok(true)
    }
}

pub(super) enum ReceiptKind {
    Mutation { delete: bool, result: i32 },
    ExpiredLookup,
}

pub(super) struct Receipt {
    pub kind: ReceiptKind,
    pub frame: OwnedFrame,
}

pub(super) struct ExpiredLookup<'query> {
    rid: u32,
    query: &'query [u8; QUERY_LEN],
}

impl ExpiredLookup<'_> {
    /// After the caller reserves a queue slot, encode the miss before removing
    /// the block. The receipt can wait for disk without retaining its bytes.
    pub(super) fn retire(self, cache: &mut Cache) -> Result<(Receipt, Change), Error> {
        let mut frame = FrameBuffer::zeroed(BLOCK_PREFIX, 0)?;
        Response::Lookup {
            rid: self.rid,
            expiration: AbsoluteTime::UNIX_EPOCH,
            block: &[],
        }
        .encode(frame.bytes_mut())?;
        if !cache.delete(self.query) {
            return Err(Error::Stale);
        }
        Ok((
            Receipt {
                kind: ReceiptKind::ExpiredLookup,
                frame: frame.freeze(),
            },
            Change::Delete(*self.query),
        ))
    }
}

/// Allocate the fixed receipt before changing memory so it can wait for disk
/// without retaining the request. The caller reserves the queue slot.
pub(super) fn mutate(
    cache: &mut Cache,
    rid: u32,
    mutation: Mutation<'_>,
    observe: impl FnOnce(Observation),
) -> Result<(Receipt, Option<Change>), Error> {
    let mut frame = FrameBuffer::zeroed(RESULT_LEN, 0)?;
    let (response, change) = match mutation {
        Mutation::Cache(block) => {
            observe(Observation::Cache);
            cache.apply_cache_frame(rid, block)?
        }
        Mutation::Delete(query) => {
            observe(Observation::Delete);
            cache.apply(Request::Delete { rid, query })?
        }
    };
    let (delete, result) = match response {
        Response::Cache { result, .. } => (false, result),
        Response::Delete { result, .. } => (true, result),
        Response::Lookup { .. } => return Err(Error::InvalidInput),
    };
    response.encode(frame.bytes_mut())?;
    Ok((
        Receipt {
            kind: ReceiptKind::Mutation { delete, result },
            frame: frame.freeze(),
        },
        change,
    ))
}

pub(super) enum Mutation<'a> {
    Cache(FrameInput<'a>),
    Delete(&'a [u8; QUERY_LEN]),
}
