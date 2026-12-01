//! Native CORE admissions and their original NSE completion IDs.

use super::{Error, Peer, ProtocolError, core, reserve};
use gnunet_nse::owner::{Service, TransmissionId};
use gnunet_wire::official::nse::flood;

struct Submitted<'a> {
    operation: core::SendId<'a>,
    transmission: TransmissionId<'a>,
}

pub(super) struct Egress<'a, const P: usize> {
    slots: Vec<Option<Submitted<'a>>>,
    len: usize,
}

impl<'a, const P: usize> Egress<'a, P> {
    pub(super) fn new() -> Result<Self, ProtocolError> {
        let mut slots = reserve(P)?;
        slots.resize_with(P, || None);
        Ok(Self { slots, len: 0 })
    }

    pub(super) const fn len(&self) -> usize {
        self.len
    }

    pub(super) fn offer<const S: usize>(
        &mut self,
        service: &mut Service<'a, P, S>,
        core: &mut core::Client<'a, P, P>,
        peers: &[Peer<'a>],
    ) -> Result<bool, Error> {
        if !service.has_transmission() || core.request_source_capacity() < flood::MESSAGE_LEN {
            return Ok(false);
        }
        let accepted = service.admit_transmission(|destination, fields| {
            let peer = peers
                .iter()
                .find(|peer| peer.nse == destination)
                .ok_or(ProtocolError::Stale)?;
            if !core.request_available(peer.core, flood::MESSAGE_LEN, flood::MESSAGE_LEN)? {
                return Ok::<_, Error>(None);
            }
            let mut output = reserve(flood::MESSAGE_LEN)?;
            output.resize(flood::MESSAGE_LEN, 0);
            let size = fields.encode(&mut output)?;
            output.truncate(size);
            let message =
                core::Message::try_from_owned(output).map_err(|rejected| rejected.reason)?;
            core.send(peer.core, 0, u64::MAX, message)
                .map(Some)
                .map_err(|rejected| rejected.reason.into())
        })?;
        let Some((transmission, operation)) = accepted else {
            return Ok(false);
        };

        // CORE's slot count agrees with this table, and drive returns a slot's
        // original completion to us before the host can admit another send.
        let slot = &mut self.slots[operation.slot().index()];
        debug_assert!(
            slot.is_none(),
            "CORE send slot still has an original transmission"
        );
        *slot = Some(Submitted {
            operation,
            transmission,
        });
        self.len += 1;
        Ok(true)
    }

    /// Reclaim the original lease on every terminal CORE outcome.
    pub(super) fn finish<const S: usize>(
        &mut self,
        service: &mut Service<'a, P, S>,
        operation: core::SendId<'a>,
        outcome: core::SendOutcome,
    ) -> Result<bool, ProtocolError> {
        let Some(slot) = self.slots.get_mut(operation.slot().index()) else {
            return Ok(false);
        };
        let Some(entry) = slot.take_if(|entry| entry.operation == operation) else {
            return Ok(false);
        };
        self.len -= 1;
        let written = outcome == core::SendOutcome::Written;
        let retired = if written {
            service.transmitted(entry.transmission)
        } else {
            service.transmission_abandoned(entry.transmission)
        };
        match retired {
            Ok(()) => Ok(written),
            Err(ProtocolError::Stale) => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub(super) fn close(&mut self) {
        self.slots.fill_with(|| None);
        self.len = 0;
    }
}
