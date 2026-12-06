//! Application and reporting effects from the original CORE session.

use crate::{
    CryptoEvent, HostError, Peer, PeerLoss, PeerLossOrigin, Report, application::Applications, inc,
};
use gnunet_types::Error;
use gnunet_wire::official::{
    MessageSequence,
    core::{Direction, PeerId},
};

pub(super) struct PeerEvents<'host> {
    pub(super) applications: &'host mut Applications,
    pub(super) report: &'host mut Report,
}

impl Peer<'_> {
    /// Key expiry and retirement of its queued ciphertext require no TX capacity.
    pub(super) fn expire(&mut self, id: PeerId, now: u64, report: &mut Report) -> bool {
        if self.session.association_expiry().is_none_or(|at| now < at) {
            return false;
        }
        let loss = self.loss(id, PeerLossOrigin::AssociationExpired, now);
        let Some(confirmed) = self.session.expire_association(now) else {
            return false;
        };
        self.controls.clear();
        if confirmed {
            report.loss(loss);
        }
        true
    }
}

impl Report {
    pub(super) fn loss(&mut self, loss: PeerLoss) {
        match loss.origin {
            PeerLossOrigin::TransportDisconnected => inc(&mut self.transport_disconnections),
            PeerLossOrigin::AssociationExpired => inc(&mut self.association_expirations),
        }
        self.first_peer_loss.get_or_insert(loss);
    }
}

impl PeerEvents<'_> {
    pub(super) fn crypto_event(
        &mut self,
        id: PeerId,
        peer: &mut Peer<'_>,
        event: CryptoEvent<MessageSequence<'_>>,
        output: &[u8],
    ) -> Result<(), HostError> {
        let outgoing = match event {
            CryptoEvent::Send(n) | CryptoEvent::Established(n) => n,
            _ => 0,
        };
        if outgoing != 0 {
            let encoded = output.get(..outgoing).ok_or(Error::Conflict)?;
            peer.controls.push(id, encoded)?;
        }
        match event {
            CryptoEvent::Established(_) => inc(&mut self.report.authenticated),
            CryptoEvent::Payload(messages) => {
                self.applications.traffic(Direction::Inbound, id, messages);
                inc(&mut self.report.payloads);
            }
            CryptoEvent::Lost => peer.controls.clear(),
            _ => {}
        }
        Ok(())
    }
}
