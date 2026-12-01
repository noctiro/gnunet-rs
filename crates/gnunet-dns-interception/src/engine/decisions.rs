//! Client decisions and exact resolver completion for one original request.
use super::{
    Client, Decision, Delivery, Destination, Effect, Error, OutputPhase, Owner, Phase, Request,
    Resolve,
};
use crate::correlation::questions_match;
impl<'id, const C: usize, const R: usize> Owner<'id, '_, C, R> {
    pub(super) fn replace(&mut self, r: Request<'id>, bytes: &[u8]) -> Result<(), Error> {
        if bytes.len() > self.limits.payload_bytes {
            return Err(Error::TooLarge);
        }
        gnunet_dns::Header::decode(bytes)?;
        let free = self.free_bytes();
        let old = self.row(r)?.payload.charge();
        let payload = &mut self.rows[r.row]
            .owner
            .as_mut()
            .ok_or(Error::Conflict)?
            .payload;
        self.payloads.replace(r.row, payload, free, bytes)?;
        self.used = self.used - old + payload.charge();
        Ok(())
    }
    /// Settle the original written effect and return it to the host for cleanup.
    /// Unknown or expired IDs return `None`; a wrong client or premature reply
    /// is refused before applying the decision.
    pub fn reply(
        &mut self,
        client: Client<'id>,
        id: [u8; 8],
        decision: Decision<'_>,
    ) -> Result<Option<Effect<'id>>, Error> {
        self.app(client)?;
        let serial = u64::from_be_bytes(id);
        let index = (serial & self.request_slot_mask) as usize;
        let Some(r) = self
            .request_at(index)
            .filter(|request| request.serial == serial)
        else {
            return Ok(None);
        };
        let row = self.row(r)?;
        if row.expired {
            return Ok(None);
        }
        let Some((effect, OutputPhase::Written)) = row.delivery.effect(r, row.source) else {
            return Err(Error::PermissionDenied);
        };
        if effect.destination() != Destination::Client(client) {
            return Err(Error::PermissionDenied);
        }
        let phase = row.phase;
        if let Decision::Answer(bytes) = decision {
            if matches!(phase, Phase::RequestMonitor | Phase::ResponseMonitor) {
                return Err(Error::PermissionDenied);
            }
            self.replace(r, bytes)?;
        }
        let row = self.row_mut(r)?;
        row.eligible &= !(1u64 << client.row);
        row.delivery = Delivery::Idle;
        match decision {
            Decision::Drop => row.phase = Phase::Dropped,
            Decision::Forward => {}
            Decision::Answer(_) => {
                if phase == Phase::PreResolution {
                    let answered =
                        gnunet_dns::Header::decode(self.payload(r)?)?.flags.bits() & 0x8000 != 0;
                    if answered {
                        self.enter(r, Phase::PostResolution)?
                    } else {
                        self.enter(r, Phase::Resolver)?
                    }
                    return Ok(Some(effect));
                }
            }
        }
        self.refresh(r.row);
        Ok(Some(effect))
    }
    /// Original resolver operation is admitted only after actual native resolve()
    /// returned its real ID; native owner retains that exact mapping externally.
    pub fn resolving(&mut self, r: Request<'id>) -> Result<Resolve<'id>, Error> {
        let row = self.row(r)?;
        if row.phase != Phase::Resolver || row.resolver.is_some() || row.expired {
            return Err(Error::NotReady);
        }
        let job = Resolve {
            request: r,
            serial: self.scope.domain.allocate()?,
        };
        self.row_mut(r)?.resolver = Some(job);
        self.refresh(r.row);
        Ok(job)
    }
    /// Submit checked original actual resolver payload. No signature/DNSSEC or
    /// application-success assertion is made by matching DNS header/question data.
    pub fn resolved(&mut self, job: Resolve<'id>, bytes: &[u8]) -> Result<(), Error> {
        let row = self.row(job.request)?;
        if row.resolver != Some(job) || row.expired {
            return Err(Error::StaleGeneration);
        }
        if !questions_match(self.payload(job.request)?, bytes)? {
            return Err(Error::Authentication);
        }
        self.replace(job.request, bytes)?;
        self.row_mut(job.request)?.resolver = None;
        self.enter(job.request, Phase::PostResolution)
    }
    /// Exact native cancellation/eviction/failure has retired callback authority.
    /// It is not cached socket close or remote request revocation evidence.
    pub fn resolve_stopped(&mut self, job: Resolve<'id>) -> Result<(), Error> {
        if self.row(job.request)?.resolver != Some(job) {
            return Err(Error::StaleGeneration);
        }
        let row = self.row_mut(job.request)?;
        row.resolver = None;
        row.phase = Phase::Dropped;
        self.refresh(job.request.row);
        Ok(())
    }
}
