//! Original resolver jobs and borrowed replies from either DNSSTUB backend.

use super::{Error, Gateway, GatewayProgress, GatewayReport, Upstream};
use crate::{
    core::{Engine, Request, Resolve},
    upstream::{Event, Flow},
};
use gnunet_dnsstub_host::{HostError, RequestId, UnverifiedDatagram};
use gnunet_types::Error as Fault;
use std::{
    future::Future,
    io,
    pin::pin,
    task::{Context, Poll, ready},
};

pub(super) struct Job<'id> {
    pub(super) logical: Resolve<'id>,
    pub(super) native: RequestId,
}

pub(super) struct ResolverJobs<'id> {
    slots: Vec<Option<Job<'id>>>,
}

enum Completion {
    Activity,
    SocketFailure,
    Reply {
        native: RequestId,
        applied: Result<(), Fault>,
    },
}

fn index(native: RequestId) -> usize {
    native.resource_id().index as usize
}

impl<'id> ResolverJobs<'id> {
    pub(super) fn new(slot_count: usize) -> Result<Self, Fault> {
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(slot_count)
            .map_err(|_| Fault::Capacity)?;
        slots.resize_with(slot_count, || None);
        Ok(Self { slots })
    }

    pub(super) fn queue(
        &mut self,
        stub: &mut Upstream,
        engine: &mut Engine<'id>,
        request: Request<'id>,
        report: &mut GatewayReport,
    ) -> Result<Option<GatewayProgress<'id>>, Error> {
        let native = match stub.resolve_vacant(engine.payload(request)?) {
            Ok(native) => native,
            Err(HostError::Core(Fault::WouldBlock)) => return Ok(None),
            Err(reason) => {
                engine.abort(request)?;
                report.resolver_refusals = report.resolver_refusals.saturating_add(1);
                return Ok(Some(GatewayProgress::ResolverRefused { request, reason }));
            }
        };
        let Some(slot) = self
            .slots
            .get_mut(index(native))
            .filter(|slot| slot.is_none())
        else {
            stub.resolve_cancel(native)?;
            return Err(Fault::Conflict.into());
        };
        let logical = match engine.resolving(request) {
            Ok(logical) => logical,
            Err(error) => {
                stub.resolve_cancel(native)?;
                return Err(error.into());
            }
        };
        *slot = Some(Job { logical, native });
        report.resolver_queries = report.resolver_queries.saturating_add(1);
        Ok(Some(GatewayProgress::ResolverQueued { request, native }))
    }

    pub(super) fn cancel(
        &mut self,
        stub: &mut Upstream,
        engine: &mut Engine<'id>,
        logical: Resolve<'id>,
    ) -> Result<(), Fault> {
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.as_ref().is_some_and(|job| job.logical == logical))
            .ok_or(Fault::StaleGeneration)?;
        let native = slot.as_ref().ok_or(Fault::StaleGeneration)?.native;
        stub.resolve_cancel(native)?;
        engine.resolve_stopped(logical)?;
        *slot = None;
        Ok(())
    }

    pub(super) fn drain(&mut self) -> impl Iterator<Item = Job<'id>> {
        self.slots.iter_mut().filter_map(Option::take)
    }

    fn apply_reply(
        &self,
        engine: &mut Engine<'id>,
        packet: UnverifiedDatagram<'_>,
    ) -> Result<(), Fault> {
        let job = self
            .slots
            .get(index(packet.request))
            .and_then(Option::as_ref)
            .filter(|job| job.native == packet.request)
            .ok_or(Fault::StaleGeneration)?;
        engine.resolved(job.logical, packet.bytes)
    }

    pub(super) fn poll(
        &mut self,
        stub: &mut Upstream,
        engine: &mut Engine<'id>,
        cx: &mut Context<'_>,
        report: &mut GatewayReport,
    ) -> Poll<Result<GatewayProgress<'id>, Error>> {
        let mut completion = None;
        {
            let future = stub.drive(None, |event| {
                completion = Some(match event {
                    Event::Datagram(packet) => Completion::Reply {
                        native: packet.request,
                        applied: self.apply_reply(engine, packet),
                    },
                    Event::SocketOpened { result: Err(_), .. } => Completion::SocketFailure,
                    _ => Completion::Activity,
                });
                Flow::Return
            });
            // Both backends return from this poll after delivering the event.
            // The receive buffer belongs to the backend and is used only above.
            ready!(pin!(future).poll(cx)).map_err(io::Error::other)?;
        }
        match completion.ok_or(Fault::Conflict)? {
            Completion::Activity => {}
            Completion::SocketFailure => {
                report.resolver_socket_failures = report.resolver_socket_failures.saturating_add(1);
            }
            Completion::Reply {
                native,
                applied: Ok(()),
            } => {
                stub.resolve_cancel(native)?;
                self.slots[index(native)] = None;
                report.resolver_answers = report.resolver_answers.saturating_add(1);
            }
            Completion::Reply {
                native,
                applied: Err(reason),
            } => {
                report.resolver_discarded = report.resolver_discarded.saturating_add(1);
                return Poll::Ready(Ok(GatewayProgress::ResolverDiscarded { native, reason }));
            }
        }
        Poll::Ready(Ok(GatewayProgress::Activity))
    }
}

impl<'id> Gateway<'id> {
    /// Retire native I/O before canonical clock coherence. This path only
    /// observes native bounds; it leaves replies for the ordinary resolver turn.
    pub(super) fn poll_stub_guard(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<GatewayProgress<'id>, Error>> {
        let mut failed_socket = false;
        let mut unexpected_datagram = false;
        let result = self.stub.poll_native_guard(cx, |event| {
            match event {
                Event::SocketOpened { result: Err(_), .. } => failed_socket = true,
                Event::Datagram(_) => unexpected_datagram = true,
                _ => {}
            }
            Flow::Return
        });
        if unexpected_datagram {
            return Poll::Ready(Err(Fault::Conflict.into()));
        }
        ready!(result).map_err(io::Error::other)?;
        if failed_socket {
            self.report.resolver_socket_failures =
                self.report.resolver_socket_failures.saturating_add(1);
        }
        Poll::Ready(Ok(GatewayProgress::Activity))
    }
}

#[cfg(test)]
mod tests;
