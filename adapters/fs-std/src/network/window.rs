//! Network read-ahead for already authenticated sibling references.
use super::{Error, Lookup};
use gnunet_fs::content::{NodeRef, TAG_BYTES};
use gnunet_service_runtime::framing::{Framed, OwnedFrame, ReadStep};
use gnunet_types::Error as Fault;
use gnunet_wire::official::fs::{BlockType, CLIENT_PUT_PREFIX, Response};
use std::{
    future::poll_fn,
    io,
    task::{Context, Poll},
};

#[cfg(test)]
mod tests;

// A single native MQ retains about 2 MiB of reordered ciphertext even when
// the operator admits a larger number of outstanding requests globally.
const MAX_BUFFERED: usize = 64;

enum Phase {
    Unsent,
    Queued,
    Written,
    Ready(OwnedFrame),
    Delivered,
}

struct Query {
    last_use: usize,
    phase: Phase,
}

enum Source {
    Query(Query),
    Alias(usize),
}

struct Slot {
    request: NodeRef,
    source: Source,
}

#[derive(Default)]
pub(super) struct Window {
    slots: Vec<Slot>,
    front: usize,
}

impl Window {
    pub(super) fn has_pending(&self) -> bool {
        self.front < self.slots.len()
    }
    /// A partial active window can only continue with its exact next reference.
    /// A singleton falls through to the original zero-copy MQ path.
    pub(super) fn select(
        &mut self,
        lookup: &mut Lookup,
        request: NodeRef,
        leaves: impl Iterator<Item = NodeRef>,
    ) -> Result<bool, Error> {
        if self.has_pending() {
            if self.slots[self.front].request != request {
                return Err(Fault::Stale.into());
            }
            return Ok(true);
        }
        let rotate = lookup.queries == lookup.options.queries_per_connection;
        let remaining = if rotate || !lookup.connected {
            lookup.options.queries_per_connection
        } else {
            lookup.options.queries_per_connection - lookup.queries
        };
        let capacity = lookup
            .options
            .request_parallelism
            .get()
            .min(remaining)
            .min(MAX_BUFFERED as u32) as usize;
        if capacity < 2 {
            return Ok(false);
        }
        let mut leaves = leaves.take(capacity);
        let (Some(first), Some(second)) = (leaves.next(), leaves.next()) else {
            return Ok(false);
        };
        if first != request {
            return Err(Fault::Stale.into());
        }
        // Reserve all metadata before publishing any sibling queries.
        self.slots
            .try_reserve_exact(capacity)
            .map_err(|_| Fault::Capacity)?;
        for request in [first, second].into_iter().chain(leaves) {
            self.add(request);
        }
        if rotate {
            lookup.channel.detach();
            lookup.connected = false;
            lookup.queries = 0;
        }
        Ok(true)
    }

    fn add(&mut self, request: NodeRef) {
        let last_use = self.slots.len();
        let query_key = request.key().query;
        let existing = self.slots.iter_mut().enumerate().find_map(|(index, slot)| {
            if let Source::Query(query) = &mut slot.source
                && slot.request.key().query == query_key
            {
                query.last_use = last_use;
                return Some(index);
            }
            None
        });
        let source = existing.map_or(
            Source::Query(Query {
                last_use,
                phase: Phase::Unsent,
            }),
            Source::Alias,
        );
        self.slots.push(Slot { request, source });
    }

    pub(super) async fn fetch(&mut self, lookup: &mut Lookup) -> Result<(), Error> {
        poll_fn(|cx| self.poll_front(lookup, cx)).await
    }

    fn poll_front(&mut self, lookup: &mut Lookup, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        match lookup.time(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(result) => result?,
        }
        if self.front_frame().is_some() {
            return Poll::Ready(Ok(()));
        }
        match lookup.attach(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(result) => result?,
        }
        let framed = lookup.channel.framing().ok_or(Fault::NotReady)?;
        if framed.queued_frames() == 0
            && let Some((index, request, query)) =
                self.slots
                    .iter_mut()
                    .enumerate()
                    .find_map(|(index, slot)| match &mut slot.source {
                        Source::Query(query) if matches!(query.phase, Phase::Unsent) => {
                            Some((index, slot.request, query))
                        }
                        _ => None,
                    })
        {
            if lookup.queries >= lookup.options.queries_per_connection {
                return Poll::Ready(Err(Fault::Capacity.into()));
            }
            lookup.queue(index as u64, BlockType::DBLOCK, request.key().query)?;
            query.phase = Phase::Queued;
        }
        let framed = lookup.channel.framing_mut().ok_or(Fault::NotReady)?;
        let mut progress = false;
        if framed.queued_frames() != 0 {
            match framed.poll_write(cx) {
                Poll::Pending => {}
                Poll::Ready(Err(error)) => return self.reconnect(lookup, error, cx),
                Poll::Ready(Ok(step)) => {
                    let index = step.origin as usize;
                    let slot = self.slots.get_mut(index).ok_or(Fault::Stale)?;
                    let Source::Query(query) = &mut slot.source else {
                        return Poll::Ready(Err(Fault::Stale.into()));
                    };
                    if !matches!(query.phase, Phase::Queued) {
                        return Poll::Ready(Err(Fault::Stale.into()));
                    }
                    if step.complete {
                        query.phase = Phase::Written;
                    }
                    progress = true;
                }
            }
        }
        if framed.frame().is_some() {
            self.accept(framed)?;
            if self.front_frame().is_some() {
                return Poll::Ready(Ok(()));
            }
            progress = true;
        } else {
            match framed.poll_read(cx) {
                Poll::Pending => {}
                Poll::Ready(Ok(ReadStep::Progress { .. })) => progress = true,
                Poll::Ready(Ok(ReadStep::Eof)) => {
                    return self.reconnect(
                        lookup,
                        io::Error::new(io::ErrorKind::UnexpectedEof, "FS lookup MQ closed"),
                        cx,
                    );
                }
                Poll::Ready(Err(error)) => return self.reconnect(lookup, error, cx),
            }
        }
        if progress {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    fn accept(&mut self, framed: &mut Framed<u64>) -> Result<(), Error> {
        let wire = framed.frame().ok_or(Fault::NotReady)?;
        let wire_len = wire.len();
        let put = match Response::decode(wire)? {
            Response::Put(put) => put,
            Response::Unknown(_) => {
                framed.release_frame();
                return Ok(());
            }
            _ => return Err(Fault::Malformed.into()),
        };
        let key = gnunet_crypto::hash512(put.block);
        let candidate = self
            .slots
            .iter_mut()
            .find_map(|slot| match &mut slot.source {
                Source::Query(query)
                    if matches!(query.phase, Phase::Written) && slot.request.key().query == key =>
                {
                    Some((slot.request, query))
                }
                _ => None,
            });
        let Some((request, query)) = candidate else {
            framed.release_frame();
            return Ok(());
        };
        if put.block_type != BlockType::DBLOCK
            || put.block.len() != request.node().plaintext_bytes() + TAG_BYTES
        {
            return Err(Fault::Authentication.into());
        }
        let frame = framed.try_take_frame(wire_len)?.ok_or(Fault::Stale)?;
        query.phase = Phase::Ready(frame);
        Ok(())
    }

    fn reconnect(
        &mut self,
        lookup: &mut Lookup,
        error: io::Error,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Error>> {
        lookup.lost(error)?;
        for slot in &mut self.slots {
            if let Source::Query(query) = &mut slot.source
                && !matches!(query.phase, Phase::Ready(_) | Phase::Delivered)
            {
                query.phase = Phase::Unsent;
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn front_query(&self) -> Option<usize> {
        Some(match self.slots.get(self.front)?.source {
            Source::Query(_) => self.front,
            Source::Alias(source) => source,
        })
    }

    fn front_frame(&self) -> Option<&OwnedFrame> {
        match &self.slots[self.front_query()?].source {
            Source::Query(Query {
                phase: Phase::Ready(frame),
                ..
            }) => Some(frame),
            _ => None,
        }
    }

    pub(super) fn block(&self) -> Result<&[u8], Error> {
        let frame = self.front_frame().ok_or(Fault::NotReady)?;
        Ok(&frame.bytes()[CLIENT_PUT_PREFIX..])
    }

    pub(super) fn release(&mut self) -> Result<(), Error> {
        let index = self.front_query().ok_or(Fault::NotReady)?;
        let Source::Query(query) = &mut self.slots[index].source else {
            return Err(Fault::Stale.into());
        };
        if !matches!(query.phase, Phase::Ready(_)) {
            return Err(Fault::NotReady.into());
        }
        if query.last_use == self.front {
            query.phase = Phase::Delivered;
        }
        self.front += 1;
        if !self.has_pending() {
            self.slots.clear();
            self.front = 0;
        }
        Ok(())
    }
}
