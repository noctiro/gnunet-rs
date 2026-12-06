//! Network read-ahead for already authenticated sibling references.
use super::{Error, Lookup, lookup::Reply};
use gnunet_fs::content::{HashedCiphertext, HashedFrame, HashedFrameInput, NodeRef};
use gnunet_service_runtime::framing::{Framed, ReadStep};
use gnunet_types::Error as Fault;
use gnunet_wire::official::fs::CLIENT_PUT_PREFIX;
use std::{
    future::poll_fn,
    io,
    task::{Context, Poll},
};

#[cfg(test)]
mod tests;

// A single native MQ retains about 2 MiB of reordered ciphertext even when
// the operator admits a larger number of outstanding requests globally.
const MAX_BUFFERED: u32 = 64;

enum Phase {
    Unsent,
    Queued,
    Written,
    Ready(HashedFrame),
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
    // Within one connection, locations before this cursor never need a write.
    next_unsent: usize,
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
        let capacity = lookup.batch_capacity(MAX_BUFFERED);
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
        lookup.rotate_if_spent();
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

    fn queue_next(
        &mut self,
        send: impl FnOnce(u64, NodeRef) -> Result<(), Error>,
    ) -> Result<(), Error> {
        while let Some(slot) = self.slots.get_mut(self.next_unsent) {
            if let Source::Query(query) = &mut slot.source
                && matches!(query.phase, Phase::Unsent)
            {
                // A refused admission leaves this exact query at the cursor.
                send(self.next_unsent as u64, slot.request)?;
                query.phase = Phase::Queued;
                self.next_unsent += 1;
                break;
            }
            self.next_unsent += 1;
        }
        Ok(())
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
        if lookup.framing()?.queued_frames() == 0 {
            self.queue_next(|origin, request| lookup.queue(origin, request))?;
        }
        let framed = lookup.framing()?;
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
        let wire_len = framed.frame().ok_or(Fault::NotReady)?.len();
        framed
            .with_retainable_frame_input(wire_len, |input| -> Result<(), Error> {
                let Some(shape) = Reply::decode(input.bytes())?.map(|reply| reply.shape()) else {
                    return Ok(());
                };
                let hashed = HashedFrameInput::new(input, CLIENT_PUT_PREFIX)?;
                let block = hashed.ciphertext();
                let Some((request, query)) = self.slots.iter_mut().find_map(|slot| match &mut slot
                    .source
                {
                    Source::Query(query)
                        if matches!(query.phase, Phase::Written)
                            && &slot.request.key().query == block.query() =>
                    {
                        Some((slot.request, query))
                    }
                    _ => None,
                }) else {
                    return Ok(());
                };
                shape.check(request)?;
                query.phase = Phase::Ready(hashed.retain(wire_len)?);
                Ok(())
            })
            .ok_or(Fault::NotReady)??;
        framed.release_frame();
        Ok(())
    }

    fn rewind_queries(&mut self) {
        self.next_unsent = self.slots.len();
        for (index, slot) in self.slots.iter_mut().enumerate() {
            if let Source::Query(query) = &mut slot.source
                && !matches!(query.phase, Phase::Ready(_) | Phase::Delivered)
            {
                query.phase = Phase::Unsent;
                self.next_unsent = self.next_unsent.min(index);
            }
        }
    }

    fn reconnect(
        &mut self,
        lookup: &mut Lookup,
        error: io::Error,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Error>> {
        lookup.lost(error)?;
        self.rewind_queries();
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn front_query(&self) -> Option<usize> {
        Some(match self.slots.get(self.front)?.source {
            Source::Query(_) => self.front,
            Source::Alias(source) => source,
        })
    }

    fn front_frame(&self) -> Option<&HashedFrame> {
        match &self.slots[self.front_query()?].source {
            Source::Query(Query {
                phase: Phase::Ready(frame),
                ..
            }) => Some(frame),
            _ => None,
        }
    }

    pub(super) fn block(&self) -> Result<HashedCiphertext<'_>, Error> {
        let frame = self.front_frame().ok_or(Fault::NotReady)?;
        Ok(frame.ciphertext())
    }

    /// Finish this leaf and return the original frame only after its last use.
    pub(super) fn release(&mut self) -> Result<Option<HashedFrame>, Error> {
        let index = self.front_query().ok_or(Fault::NotReady)?;
        let Source::Query(query) = &mut self.slots[index].source else {
            return Err(Fault::Stale.into());
        };
        let retired = if query.last_use == self.front {
            match std::mem::replace(&mut query.phase, Phase::Delivered) {
                Phase::Ready(frame) => Some(frame),
                previous => {
                    query.phase = previous;
                    return Err(Fault::NotReady.into());
                }
            }
        } else {
            if !matches!(query.phase, Phase::Ready(_)) {
                return Err(Fault::NotReady.into());
            }
            None
        };
        self.front += 1;
        if !self.has_pending() {
            self.slots.clear();
            self.front = 0;
            self.next_unsent = 0;
        }
        Ok(retired)
    }
}
