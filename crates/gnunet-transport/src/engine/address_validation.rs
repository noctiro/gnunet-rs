//! Check the original direct challenge before committing reachability and its outputs.

use super::{
    Engine, Error, NetworkStep, Output, PacketOrigin, PeerId, RelativeTime, Times, Validation, p2p,
};
use alloc::vec::Vec;

impl Engine {
    pub(super) fn accept_address_validation(
        &mut self,
        origin: PacketOrigin<'_>,
        peer: PeerId,
        input: &[u8],
        times: Times,
    ) -> Result<NetworkStep, Error> {
        let now = times.monotonic().0;
        let p = self.peers.position(peer).ok_or(Error::Replay)?;
        // A response may return through an authenticated DV BOX. Its
        // signature, challenge and origin still select the original
        // pending direct queue below; the carrier grants no route.
        let response = Validation::decode(input)?;
        response.verify(peer.0)?;
        let q = self
            .routes
            .peer_indices(peer)
            .find(|&index| {
                let q = &self.routes[index];
                q.challenge_pending
                    && q.nonce == response.nonce
                    && q.challenge_first <= response.origin
                    && response.origin <= q.challenge_last
            })
            .ok_or(Error::Replay)?;
        // Official cache permission and local reachability validation
        // have different duration caps, as well as different clocks.
        let cache_lifetime = response.validity.min(p2p::MAX_VALIDITY);
        let lifetime = cache_lifetime.min(p2p::VALIDATION_INTERVAL);
        if lifetime == 0 {
            return Err(Error::Authentication);
        }
        let until = match times.monotonic_after(RelativeTime::from_micros(lifetime)) {
            Ok(value) => value.0,
            Err(error) => return Ok(NetworkStep::LocalFailure(error)),
        };
        let cache_until = match times.absolute_after(RelativeTime::from_micros(cache_lifetime)) {
            Ok(value) => value,
            Err(error) => return Ok(NetworkStep::LocalFailure(error)),
        };
        if !self.output.room_within(1, self.limits.messages) {
            return Err(Error::Capacity);
        }
        // The validation result occupies an ordinary slot. Its CORE
        // notifications and the carrier's credit also have to fit before
        // consuming the original challenge or changing reachability.
        let credit = origin.credit();
        let notifications = self
            .prepare_peer_connect(Some(p), peer, 1 + usize::from(credit.is_some()))
            .map_err(|error| {
                if error == Error::WouldBlock {
                    Error::Capacity
                } else {
                    error
                }
            })?;
        let ack = credit
            .map(|(owner, token)| Self::incoming_ack(owner.clone(), peer, token))
            .transpose()?;
        let route = &self.routes[q].address;
        let mut address = Vec::new();
        address
            .try_reserve_exact(route.len().checked_add(1).ok_or(Error::Overflow)?)
            .map_err(|_| Error::Capacity)?;
        address.extend_from_slice(route);
        address.push(0);
        self.routes.set_valid_until(q, until);
        self.routes[q].monitor_last_validation = times.absolute().as_micros();
        self.routes[q].monitor_valid_until = cache_until.as_micros() - cache_lifetime + lifetime;
        self.routes[q].monitor_rtt = Some(now.saturating_sub(response.origin));
        self.routes[q].schedule_challenge(times, until.saturating_sub(lifetime / 8));
        self.routes[q].challenge_pending = false;
        self.peers[p].rtt = now.saturating_sub(response.origin);
        self.validations = self.validations.saturating_add(1);
        self.peers[p].last_inbound = now;
        self.peers[p].liveness_expired = false;
        self.set_peer_connected(p, true);
        self.peers[p].flow_dirty = true;
        self.output.push_back(Output::Validated {
            peer,
            address,
            until: cache_until,
        });
        self.output.extend(notifications);
        self.output.extend(ack);
        Ok(NetworkStep::OwnsCredit)
    }
}
