//! Drive optional DATACACHE work without taking ownership of a peer or query.

use super::Server;
use crate::{Cause, Error, Event, Provider, budget::Anchor, cache::Completion};
use gnunet_dht::network::NetworkOwner;
use std::{
    num::NonZeroUsize,
    task::{Context, Poll},
};

// Path validation can verify several signatures per row. Yield to the other
// native sources between small slices, independent of the storage quota.
const ROWS_PER_TURN: NonZeroUsize = NonZeroUsize::new(4).unwrap();

impl Server<'_> {
    pub(super) fn poll_cache(
        &mut self,
        cx: &mut Context<'_>,
        anchor: Anchor,
    ) -> Poll<Result<Event, Error>> {
        if let Some(event) = self.step_cache_result(anchor)? {
            return Poll::Ready(Ok(event));
        }
        let Some(port) = self.cache.as_mut() else {
            return Poll::Pending;
        };
        if port.is_closing() {
            return self.poll_cache_close(cx).map(Ok);
        }
        match port.poll(cx) {
            Poll::Ready(Ok(Completion::Lookup { request, rows })) => {
                let Some(owner) = self.owner.as_mut() else {
                    return Poll::Pending;
                };
                if let Err(cause) = owner.stage_cache_lookup(request, rows, anchor.now) {
                    return Poll::Ready(Ok(self.error(Provider::Cache, Cause::Protocol(cause))));
                }
                let event = self
                    .step_cache_result(anchor)?
                    .unwrap_or(Event::Activity(Provider::Cache));
                Poll::Ready(Ok(event))
            }
            Poll::Ready(Ok(Completion::Idle)) => Poll::Ready(Ok(Event::Activity(Provider::Cache))),
            Poll::Ready(Ok(Completion::Failed(error))) => {
                Poll::Ready(Ok(self.error(Provider::Cache, Cause::Io(error))))
            }
            Poll::Ready(Err(cause)) => Poll::Ready(Ok(self.retire_cache(cause))),
            Poll::Pending => {
                if port.can_submit()
                    && let Some(identity) = self.routing_identity
                    && let Some(action) = self
                        .owner
                        .as_mut()
                        .and_then(NetworkOwner::take_cache_action)
                {
                    let event = match port.submit(action, anchor.now, identity) {
                        Ok(()) => Event::Activity(Provider::Cache),
                        Err(cause) => self.retire_cache(cause),
                    };
                    return Poll::Ready(Ok(event));
                }
                Poll::Pending
            }
        }
    }

    fn step_cache_result(&mut self, anchor: Anchor) -> Result<Option<Event>, Error> {
        let Some(owner) = self.owner.as_mut() else {
            return Ok(None);
        };
        let mut blocks = self.block_work.plugins(&self.blocks, self.limits.hello);
        let result = owner.step_cache_lookup(anchor.now, ROWS_PER_TURN, &mut blocks);
        if matches!(result, Ok(false)) {
            return Ok(None);
        }
        // A later row can fail after earlier replies have already been staged.
        self.sync_jobs(anchor)?;
        Ok(Some(match result {
            Ok(_) => Event::Activity(Provider::Cache),
            Err(cause) => self.error(Provider::Cache, Cause::Protocol(cause)),
        }))
    }

    fn retire_cache(&mut self, cause: gnunet_types::Error) -> Event {
        if let Some(port) = self.cache.as_mut() {
            port.begin_close();
        }
        if let Some(owner) = self.owner.as_mut() {
            owner.retire_external_cache();
        }
        self.error(Provider::Cache, Cause::Protocol(cause))
    }

    pub(super) fn poll_cache_close(&mut self, cx: &mut Context<'_>) -> Poll<Event> {
        let Some(port) = self.cache.as_mut() else {
            return Poll::Pending;
        };
        let result = std::task::ready!(port.poll_close(cx));
        self.cache = None;
        Poll::Ready(match result {
            Ok(()) => Event::Activity(Provider::Cache),
            Err(cause) => self.error(Provider::Cache, Cause::Io(cause)),
        })
    }
}
