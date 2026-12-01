//! Read-only lookup admission and preparation of fixed mutation receipts.

use gnunet_namecache::{Cache, Change};
use gnunet_service_runtime::framing::{Class, SendQueue};
use gnunet_types::Error;
use gnunet_wire::official::{
    AbsoluteTime, FrameBuffer, FrameParts, FrameView, OwnedFrame,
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

pub(super) struct Lookup<'a> {
    rid: u32,
    expiration: AbsoluteTime,
    body: FrameView<'a>,
}

impl<'a> Lookup<'a> {
    pub(super) fn new(cache: &'a mut Cache, rid: u32, query: &[u8; QUERY_LEN]) -> Self {
        let (expiration, body) = cache
            .lookup_frame(query)
            .unwrap_or((AbsoluteTime::UNIX_EPOCH, FrameView::borrowed(&[])));
        Self {
            rid,
            expiration,
            body,
        }
    }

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
            // A slow client must not pin spare cache capacity beyond its wire charge.
            if let Some(body) = self.body.try_share_within(size - BLOCK_PREFIX)? {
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

pub(super) struct MutationReply {
    pub delete: bool,
    pub result: i32,
    pub frame: OwnedFrame,
}

/// The caller reserves the queue slot; allocate its fixed receipt before changing
/// memory. The receipt can then wait for disk without retaining the request.
pub(super) fn mutate(
    cache: &mut Cache,
    request: Request<'_>,
    observe: impl FnOnce(Observation),
) -> Result<(MutationReply, Option<Change>), Error> {
    let observation = match request {
        Request::Cache { .. } => Observation::Cache,
        Request::Delete { .. } => Observation::Delete,
        Request::Lookup { .. } => return Err(Error::InvalidInput),
    };
    let mut frame = FrameBuffer::zeroed(RESULT_LEN, 0)?;
    observe(observation);
    let (response, change) = cache.apply(request)?;
    let (delete, result) = match response {
        Response::Cache { result, .. } => (false, result),
        Response::Delete { result, .. } => (true, result),
        Response::Lookup { .. } => return Err(Error::InvalidInput),
    };
    response.encode(frame.bytes_mut())?;
    Ok((
        MutationReply {
            delete,
            result,
            frame: frame.freeze(),
        },
        change,
    ))
}
