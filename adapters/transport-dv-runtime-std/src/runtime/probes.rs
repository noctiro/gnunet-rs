//! Original route-learning interest and physical outcomes of discovery probes.
use super::{receipts::Receipt, *};

pub(super) struct Track<'id> {
    pub(super) token: Token<'id>,
    pub(super) link: Token<'id>,
    pub(super) route: Option<dv::routes::ProbeId<'id>>,
    pub(super) budget: Budget,
    outcome: Option<WriteOutcome>,
}

impl<'id> Receipt<'id> for Track<'id> {
    fn token(&self) -> Token<'id> {
        self.token
    }
}

impl<'id> Track<'id> {
    fn status(&self) -> ProbeStatus {
        ProbeStatus {
            budget: self.budget,
            sent: self.outcome == Some(WriteOutcome::Written),
            retired: self.route.is_none(),
            outcome: self.outcome,
        }
    }

    fn retire(&mut self, routes: &mut dv::routes::Routes<'id, '_>) -> Result<bool, Protocol> {
        let Some(route) = self.route else {
            return Ok(false);
        };
        // Keep the original lease if the route table refuses retirement.
        routes.retire_probe(route)?;
        self.route = None;
        Ok(true)
    }

    fn finish(&mut self, outcome: WriteOutcome) {
        debug_assert!(self.outcome.is_none());
        self.outcome = Some(outcome);
    }

    fn can_release(&self) -> bool {
        self.route.is_none() && self.outcome.is_some()
    }
}

impl<'id, 'source, 'pils, 'slots, 'out, J, const N: usize>
    Runtime<'id, 'source, 'pils, 'slots, 'out, J, N>
{
    /// Probe observation survives output-row recycling; no fresh deadline is
    /// minted and sent never means receipt by a remote peer/application.
    pub fn probe_status(&self, id: Token<'id>) -> Result<ProbeStatus, Error> {
        Ok(self.probes[self.probes.position(id)?].status())
    }

    /// End only this original probe/learning lease and cancel its still pending
    /// output interest. Queued native frames still require real original settle.
    pub fn retire_probe(&mut self, id: Token<'id>) -> Result<(), Error> {
        let index = self.probes.position(id)?;
        self.retire_probe_at(index)
    }

    pub(super) fn retire_probe_at(&mut self, index: usize) -> Result<(), Error> {
        let token = self.probes[index].token;
        let mut errors = cancellation::Errors::default();
        errors.record(self.retire_probe_lease(index));
        if let Ok(output) = self.outputs.position(token)
            && self.outputs[output].state.outcome().is_none()
        {
            errors.record(self.cancel_output_index(output, WriteOutcome::Unsent));
        }
        errors.finish(&mut self.cleanup)
    }

    pub(super) fn retire_probe_lease(&mut self, index: usize) -> Result<(), Error> {
        if self.probes[index].retire(&mut self.routes)? {
            self.inputs_changed();
        }
        Ok(())
    }

    pub(super) fn retire_output_probe(&mut self, output: usize) -> Result<(), Error> {
        if self.outputs[output].is_probe() {
            let index = self.probes.position(self.outputs[output].token)?;
            self.retire_probe_lease(index)?;
        }
        Ok(())
    }

    pub(super) fn record_probe_outcome(&mut self, token: Token<'id>, outcome: WriteOutcome) {
        if let Ok(index) = self.probes.position(token) {
            self.probes[index].finish(outcome);
        }
    }

    pub(super) fn observe_probe_write(&mut self, token: Token<'id>) -> Result<(), Error> {
        let index = self.probes.position(token)?;
        let mut errors = cancellation::Errors::default();
        if Instant::now() >= self.probes[index].budget.hard {
            errors.record(self.retire_probe_lease(index));
        }
        if let Some(route) = self.probes[index].route {
            let observation = self
                .monotonic()
                .and_then(|at| self.routes.probe_written(route, at))
                .map_err(Error::from);
            if let Err(error) = observation {
                // Expired RTT interest is independent of the written packet.
                if !matches!(error, Error::Protocol(Protocol::Deadline)) {
                    errors.record(Err(error));
                }
                errors.record(self.retire_probe_lease(index));
            }
        }
        errors.finish(&mut self.cleanup)
    }

    /// Release a retired original probe metadata slot only AFTER its real
    /// physical output has terminated. Never steal a bridge completion receipt.
    pub fn release_probe(&mut self, id: Token<'id>) -> Result<(), Error> {
        let index = self.probes.position(id)?;
        if !self.probes[index].can_release() {
            return Err(Protocol::NotReady.into());
        }
        self.probes.swap_remove(index);
        self.inputs_changed();
        Ok(())
    }

    /// Actually sign a fresh purpose37 probe to one eligible direct queue. Stamp
    /// comes from caller's real reservation authority; raw u64 is NOT described
    /// as durable evidence. Fresh challenge comes only from explicit entropy.
    pub fn probe(
        &mut self,
        n: &Neighbour<'id>,
        stamp: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Token<'id>, Error> {
        self.probe_inner(n, stamp, entropy, None)
    }
    /// Use the SAME original scheduler/worker budget; check native hard before
    /// any clock sample, entropy, key operation or PILS request admission.
    pub fn probe_with_budget(
        &mut self,
        n: &Neighbour<'id>,
        stamp: u64,
        entropy: &mut impl Entropy,
        original: Budget,
    ) -> Result<Token<'id>, Error> {
        self.probe_inner(n, stamp, entropy, Some(original))
    }
    fn probe_inner(
        &mut self,
        n: &Neighbour<'id>,
        stamp: u64,
        entropy: &mut impl Entropy,
        original: Option<Budget>,
    ) -> Result<Token<'id>, Error> {
        if let Some(original) = original {
            original.check_native()?;
        }
        self.live()?;
        if self.probes.is_full() {
            return Err(Protocol::Capacity.into());
        }
        if !self.has_neighbour(n) {
            return Err(Protocol::Stale.into());
        }
        if self.output_room()? < dv::LEARN_PREFIX {
            return Err(Protocol::Capacity.into());
        }
        let logical = self.now()?;
        let mut bounds = self.bound(logical)?;
        if let Some(original) = original {
            bounds.until = bounds.until.min(original.until.as_micros());
            bounds.hard = bounds.hard.min(original.hard);
        }
        bounds.check(logical)?;
        let target = self.admission_identity(logical)?;
        let task = self.source.task(stamp, logical, bounds.until)?;
        self.outputs.reserve()?;
        self.probes.reserve()?;
        let mut challenge = [0; 32];
        entropy
            .fill(&mut challenge)
            .map_err(|_| Protocol::Entropy)?;
        let bytes = self.output_buffer(dv::LEARN_PREFIX)?;
        let token = self.instance.token()?;
        let probe = self
            .routes
            .begin_probe(challenge, stamp, self.monotonic()?)?;
        let operation = match self.client.sign(
            &dv::init_region(stamp, &challenge),
            KeyTarget::Exact(target),
        ) {
            Ok(op) => op,
            Err(e) => {
                if let Err(cleanup) = self.routes.retire_probe(probe) {
                    self.remember(cleanup.into());
                }
                return Err(e.into());
            }
        };
        self.probes.push(Track {
            token,
            link: n.token,
            route: Some(probe),
            budget: bounds.budget(),
            outcome: None,
        });
        self.outputs.push(OutputRow {
            token,
            neighbour: n.clone(),
            attribution: OutputAttribution::Probe,
            bounds,
            state: OutputState::Probe {
                task,
                operation,
                challenge,
            },
            bytes: self.packet_bytes.retain(bytes),
            exposed: false,
            queued: false,
        });
        Ok(token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retired_route_keeps_its_late_physical_receipt() -> Result<(), Protocol> {
        let route_ids = dv::routes::Instance::new();
        let mut slots = [dv::routes::RouteSlot::empty()];
        let mut probes = [dv::routes::ProbeSlot::empty()];
        let mut sources = [dv::routes::SourceSlot::empty()];
        let mut routes = dv::routes::Routes::new(
            &route_ids,
            PeerId([1; 32]),
            &mut slots,
            &mut probes,
            &mut sources,
            dv::routes::Limits::default(),
        )?;
        let instance = Instance::new();
        let route = routes.begin_probe([2; 32], 7, MonoInstant(1))?;
        let budget = Budget {
            until: gnunet_wire::official::AbsoluteTime::from_micros(123),
            hard: Instant::now(),
        };
        let mut track = Track {
            token: instance.token()?,
            link: instance.token()?,
            route: Some(route),
            budget,
            outcome: None,
        };

        if !track.retire(&mut routes)? || track.can_release() {
            return Err(Protocol::Conflict);
        }
        let replacement = routes.begin_probe([3; 32], 8, MonoInstant(2))?;
        if routes.probe_written(route, MonoInstant(3)) != Err(Protocol::StaleGeneration) {
            return Err(Protocol::Conflict);
        }

        track.finish(WriteOutcome::Written);
        let status = track.status();
        if !track.can_release()
            || !status.retired
            || !status.sent
            || status.outcome != Some(WriteOutcome::Written)
            || status.budget.until != budget.until
            || status.budget.hard != budget.hard
        {
            return Err(Protocol::Conflict);
        }
        routes.probe_written(replacement, MonoInstant(4))
    }
}
