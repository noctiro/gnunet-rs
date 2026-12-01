//! Selection, admission and retirement of original CORE flood output.

use super::{EffectId, Fields, PeerId, Phase, Service, Slot};
use gnunet_types::Error;

/// Completion authority for one original CORE flood and destination generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransmissionId<'i> {
    effect: EffectId<'i>,
    peer: PeerId<'i>,
    epoch: EffectId<'i>,
}

impl<'i> TransmissionId<'i> {
    pub(super) const fn new(effect: EffectId<'i>, peer: PeerId<'i>, epoch: EffectId<'i>) -> Self {
        Self {
            effect,
            peer,
            epoch,
        }
    }

    /// Original destination. A reconnect has a different token.
    #[must_use]
    pub const fn peer(self) -> PeerId<'i> {
        self.peer
    }
}

/// Immutable CORE flood leased to an owner that prepares its write separately.
#[derive(Debug)]
pub struct Transmission<'i> {
    id: TransmissionId<'i>,
    frame: Fields,
}

impl<'i> Transmission<'i> {
    pub(super) const fn new(id: TransmissionId<'i>, frame: Fields) -> Self {
        Self { id, frame }
    }

    /// Retain completion authority without retaining another copy of the flood.
    #[must_use]
    pub const fn id(&self) -> TransmissionId<'i> {
        self.id
    }

    /// Original destination. A reconnect has a different token.
    #[must_use]
    pub const fn peer(&self) -> PeerId<'i> {
        self.id.peer()
    }

    /// Encode the retained original frame, preserving a forwarded signature.
    pub fn encode(&self, output: &mut [u8]) -> Result<usize, Error> {
        self.frame.encode(output)
    }

    /// Original public snapshot; this is not an application delivery receipt.
    #[must_use]
    pub const fn fields(&self) -> Fields {
        self.frame
    }
}

impl<'i, const P: usize, const S: usize> Service<'i, P, S> {
    /// Whether an original flood is ready to be offered to CORE.
    #[must_use]
    pub fn has_transmission(&self) -> bool {
        self.peers.has_send()
    }

    /// Offer ready floods in rotating order, committing the first accepted write.
    /// Return `Ok(None)` from `admit` to skip a blocked peer. A refusal leaves its
    /// flood ready, and a receipt commits one local admission and returns its ID.
    ///
    /// # Errors
    /// A closed service or a callback error stops selection. The callback may
    /// return an error only before admitting the original frame.
    pub fn admit_transmission<T, E: From<Error>>(
        &mut self,
        admit: impl FnMut(PeerId<'i>, &Fields) -> Result<Option<T>, E>,
    ) -> Result<Option<(TransmissionId<'i>, T)>, E> {
        self.live()?;
        let Some(accepted) = self.peers.admit_next(self.send_cursor, admit)? else {
            return Ok(None);
        };
        self.send_cursor = accepted.id.peer().slot.after();
        self.count_admission(accepted.hops);
        Ok(Some((accepted.id, accepted.receipt)))
    }

    /// Fairly lease an immutable frame to an owner that prepares its write separately.
    pub fn next_transmission(&mut self) -> Result<Option<Transmission<'i>>, Error> {
        self.live()?;
        let Some(slot) = self.peers.send_from(self.send_cursor) else {
            return Ok(None);
        };
        let request = self.peers.edit(slot, |peer| {
            let output = peer
                .output
                .as_mut()
                .filter(|output| output.phase == Phase::ToSend)
                .ok_or(Error::Stale)?;
            output.phase = Phase::Sending { admitted: false };
            let id = TransmissionId::new(output.id, peer.id, output.epoch);
            Ok(Transmission::new(id, output.frame))
        })??;
        self.send_cursor = slot.after();
        Ok(Some(request))
    }

    /// Record the first local admission of a separately leased flood.
    /// Duplicate, foreign and stale IDs make no counter change.
    pub fn transmission_admitted(&mut self, id: TransmissionId<'i>) -> bool {
        let Ok(slot) = self.transmission_slot(id) else {
            return false;
        };
        let result = self.peers.edit(slot, |peer| {
            let output = peer
                .output
                .as_mut()
                .filter(|output| output.id == id.effect)?;
            let Phase::Sending { admitted } = &mut output.phase else {
                return None;
            };
            if *admitted {
                return None;
            }
            *admitted = true;
            Some(output.frame.hops)
        });
        if let Ok(Some(hops)) = result {
            self.count_admission(hops);
            true
        } else {
            false
        }
    }

    fn count_admission(&mut self, hops: u32) {
        self.metrics.increment(4);
        if hops == 0 {
            self.metrics.increment(3);
        }
    }

    /// Report a full original CORE socket write and release its lease.
    /// This does not imply remote delivery or processing.
    pub fn transmitted(&mut self, id: TransmissionId<'i>) -> Result<(), Error> {
        self.finish_transmission(id)
    }

    /// Release the original lease after a native refusal or physical retirement.
    /// A later schedule uses the actual current history.
    pub fn transmission_abandoned(&mut self, id: TransmissionId<'i>) -> Result<(), Error> {
        self.finish_transmission(id)
    }

    fn transmission_slot(&self, id: TransmissionId<'i>) -> Result<Slot, Error> {
        let slot = self.peer_index(id.peer())?;
        if self
            .identity
            .is_none_or(|identity| identity.epoch != id.epoch)
        {
            return Err(Error::Stale);
        }
        Ok(slot)
    }

    fn finish_transmission(&mut self, id: TransmissionId<'i>) -> Result<(), Error> {
        let slot = self.transmission_slot(id)?;
        self.peers.edit(slot, |peer| {
            if !peer.output.as_ref().is_some_and(|output| {
                output.id == id.effect && matches!(output.phase, Phase::Sending { .. })
            }) {
                return Err(Error::Stale);
            }
            peer.release_output();
            Ok(())
        })?
    }
}
