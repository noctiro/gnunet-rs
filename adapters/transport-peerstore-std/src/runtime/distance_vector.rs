//! Ports lent by the original TRANSPORT runtime to an independent DV source.

use super::{Clock, Error, Journal, ProtocolError, Runtime, Server, native_poll_result, pc};
use crate::signing::Validation;
use gnunet_service_runtime::clock::RuntimeClock;
use gnunet_transport::{PeerId, Times, dv_bridge::Source};
use gnunet_transport_dv_bridge_host::session::{bootstrap, settings::Timing};
use gnunet_transport_dv_bridge_host::{Actor, Bridge, Limits};
use gnunet_types::{AbsoluteTime, MonoInstant};
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::time::Instant;

/// The server remains owned by the runtime. The source can use its journal
/// only while borrowing the same native ports and the verified signer.
pub(crate) struct Active<'a, 'id> {
    pub(crate) server: &'a mut Server,
    pub(crate) clock: &'a mut Clock,
    pub(crate) journal: &'a mut Journal,
    pub(crate) signer: Validation<'a, 'id>,
}

impl<'id> Runtime<'id> {
    pub(crate) fn dv_bootstrap_policy(&self, timing: Timing) -> bootstrap::Policy {
        bootstrap::Policy {
            profile: self.limits.pils_profile,
            client: self.limits.pils,
            hello: self.publication_limits,
            source: timing.source,
            initial: timing.initial,
            input: timing.input,
        }
    }

    pub(crate) fn dv_candidate(
        &self,
        peer: PeerId,
        clock: &Arc<dyn RuntimeClock>,
        now: AbsoluteTime,
    ) -> Result<Option<pc::Identity<'id>>, Error> {
        if !Arc::ptr_eq(clock, &self.clock) {
            return Err(ProtocolError::InvalidInput.into());
        }
        let (Some(actor), Some(current)) = (&self.actor, self.pils.identity()) else {
            return Ok(None);
        };
        Ok((self.draining.is_none()
            && actor.epoch == current.epoch()
            && actor.authority.peer() == Some(peer.0)
            && *current.peer().as_bytes() == peer.0
            && now < current.expiration()
            && !actor.server.dv_source_active()
            && actor.server.dv_source_attach_ready())
        .then_some(current))
    }

    pub(crate) fn dv_attach<'source>(
        &mut self,
        expected: pc::Identity<'id>,
        source: &Actor<'source, '_, '_, '_, '_>,
        limits: Limits,
    ) -> Result<Bridge<'source>, Error> {
        let peer = PeerId(*source.identity().peer().as_bytes());
        let times = self.transport_clock.sample()?;
        let actual = self
            .dv_candidate(peer, &self.clock, times.absolute())?
            .ok_or(ProtocolError::Stale)?;
        if actual != expected {
            return Err(ProtocolError::Stale.into());
        }
        let epoch = self.transport_clock.native_bound(MonoInstant(0))?;
        let actor = self.actor.as_mut().ok_or(ProtocolError::Stale)?;
        Bridge::adopt_at(&mut actor.server, source, limits, epoch).map_err(Error::DistanceVector)
    }

    pub(crate) fn dv_times(&mut self) -> Result<Times, Error> {
        self.transport_clock.sample().map_err(Error::from)
    }

    pub(crate) fn dv_active<'a>(
        &'a mut self,
        source: &Source,
        identity: &'a pc::Identity<'id>,
    ) -> Result<Active<'a, 'id>, Error> {
        let actor = self.actor.as_mut().ok_or(ProtocolError::Stale)?;
        if self.draining.is_some()
            || actor.epoch != identity.epoch()
            || actor.authority.peer().as_ref() != Some(identity.peer().as_bytes())
            || self.pils.identity().is_none_or(|current| {
                current.epoch() != identity.epoch() || current.peer() != identity.peer()
            })
            || actor.server.engine().dv_current_source() != Some(source)
            || !actor.server.dv_source_accepting()
        {
            return Err(ProtocolError::Stale.into());
        }
        Ok(Active {
            server: &mut actor.server,
            clock: &mut self.transport_clock,
            journal: &mut self.journal,
            signer: self.signing.validation(
                identity,
                &self.pils,
                &mut self.report.validation_signatures,
            )?,
        })
    }

    /// Apply the original bridge's clock-free cleanup to its exact server.
    pub(crate) fn with_dv_retirement<T>(
        &mut self,
        source: &Source,
        operation: impl FnOnce(&mut Server) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let (result, feed) = self.dv_retirement_turn(source, |server, _| operation(server))?;
        let value = result?;
        feed?;
        Ok(value)
    }

    pub(crate) fn poll_dv_retirement(
        &mut self,
        cx: &mut Context<'_>,
        source: &Source,
        hard: Instant,
    ) -> Poll<Result<(), Error>> {
        let (result, feed) = self.dv_retirement_turn(source, |server, journal| {
            server
                .poll_retiring_dv_outputs(cx, source, hard, journal)
                .map_err(Error::from)
        })?;
        native_poll_result(result, feed, &self.journal)
    }

    pub(crate) fn poll_dv_detach<'source>(
        &mut self,
        cx: &mut Context<'_>,
        source: &Source,
        bridge: &mut Bridge<'source>,
        actor: &Actor<'source, '_, '_, '_, '_>,
        hard: Instant,
    ) -> Poll<Result<(), Error>> {
        let (result, feed) = self.dv_retirement_turn(source, |server, journal| {
            bridge
                .poll_close(cx, server, actor, hard, journal)
                .map_err(Error::DistanceVector)
        })?;
        native_poll_result(result, feed, &self.journal)
    }

    fn dv_retirement_turn<T>(
        &mut self,
        source: &Source,
        operate: impl FnOnce(&mut Server, &mut Journal) -> T,
    ) -> Result<(T, Result<(), Error>), Error> {
        let actor = self.actor.as_mut().ok_or(ProtocolError::Stale)?;
        if actor.server.engine().dv_current_source() != Some(source) {
            return Err(ProtocolError::Stale.into());
        }
        let before = actor.native_state();
        let result = operate(&mut actor.server, &mut self.journal);
        let accounting = actor.observe_native(before, &mut self.accept_state);
        Ok((result, accounting))
    }
}
