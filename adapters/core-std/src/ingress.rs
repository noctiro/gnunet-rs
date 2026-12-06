//! TRANSPORT input admission, peer ownership and explicit failure scope.
use crate::{
    Host, HostError, Peer, PeerClass, PeerEvents, PeerLossOrigin, PeerSession, Peers, Random,
    WordOrder, inc,
    io::{TransportLink, TransportOutput},
};
use gnunet_client::transport::{self as tr, Request, Response};
use gnunet_core::{record::ReceiveError, session::Identity};
use gnunet_eddsa::EddsaPublicKey;
use gnunet_service_runtime::framing::{Class, SendQueue};
use gnunet_types::Error;
use gnunet_wire::official::core::PeerId;
use std::{collections::BTreeMap, fmt};

/// Both outcomes consume the input; admission refusal creates no peer state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Outcome {
    Consumed,
    PeerRefused,
}

/// Only source failures retire the physical MQ and all its peer generations.
#[derive(Debug)]
pub(super) enum Failure {
    Source(Error),
    Host(HostError),
}
impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Source(error)
    }
}
impl From<HostError> for Failure {
    fn from(error: HostError) -> Self {
        Self::Host(error)
    }
}
impl fmt::Display for Failure {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source(error) => write!(output, "CORE TRANSPORT input: {error}"),
            Self::Host(error) => error.fmt(output),
        }
    }
}
impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(match self {
            Self::Source(error) => error,
            Self::Host(error) => error,
        })
    }
}

struct Ingress<'host, 'key> {
    identity: &'key Identity,
    info: &'key [u8],
    class: PeerClass,
    order: WordOrder,
    peers: &'host mut Peers<'key>,
    retired_credits: &'host mut BTreeMap<PeerId, u32>,
    retired_credit_limit: usize,
    events: PeerEvents<'host>,
    output: &'host mut [u8],
}

impl<'key> Host<'key> {
    fn split_ingress(&mut self) -> (Ingress<'_, 'key>, &mut Option<TransportLink>) {
        (
            Ingress {
                identity: self.identity,
                info: self.info,
                class: self.class,
                order: self.order,
                peers: &mut self.peers,
                retired_credits: &mut self.retired_credits,
                retired_credit_limit: self.limits.max_pending_frames,
                events: PeerEvents {
                    applications: &mut self.applications,
                    report: &mut self.report,
                },
                output: &mut self.output,
            },
            &mut self.transport,
        )
    }

    pub(super) fn retained_transport_frame(
        &mut self,
        now: u64,
    ) -> Option<Result<Outcome, Failure>> {
        let (mut ingress, transport) = self.split_ingress();
        transport
            .as_mut()?
            .consume_frame(|frame, send| ingress.transport_frame(frame, now, Some(send)))
    }

    #[cfg(test)]
    pub(super) fn transport_frame(&mut self, bytes: &[u8], now: u64) -> Result<Outcome, Failure> {
        let (mut ingress, transport) = self.split_ingress();
        let mut owned = zeroize::Zeroizing::new(bytes.to_vec());
        ingress.transport_frame(
            &mut owned,
            now,
            transport.as_mut().map(TransportLink::output),
        )
    }
}

impl Ingress<'_, '_> {
    fn transport_frame(
        &mut self,
        bytes: &mut [u8],
        now: u64,
        send: Option<TransportOutput<'_>>,
    ) -> Result<Outcome, Failure> {
        match Response::decode(bytes)? {
            Response::Connected(tr::PeerId(id)) => {
                let id = PeerId(id);
                if id.0 == *self.identity.public_key().as_bytes() || self.peers.contains_key(&id) {
                    return Err(Error::Malformed.into());
                }
                if !self.peers.has_room() {
                    inc(&mut self.events.report.peer_refusals);
                    return Ok(Outcome::PeerRefused);
                }
                let session = match PeerSession::with_class(
                    self.identity,
                    EddsaPublicKey::from_bytes(id.0),
                    self.order,
                    self.info,
                    self.class.0 as u16,
                ) {
                    Ok(session) => session,
                    Err(Error::Authentication) => {
                        inc(&mut self.events.report.peer_refusals);
                        return Ok(Outcome::PeerRefused);
                    }
                    Err(error) => return Err(HostError::from(error).into()),
                };
                self.peers
                    .insert(id, Peer::new(session), self.events.applications)
                    .map_err(HostError::from)?;
            }
            Response::Disconnected(tr::PeerId(id)) => {
                self.disconnect_peer(PeerId(id), now, send.map(|output| output.queue))?
            }
            Response::SendCredit(tr::PeerId(id)) => self.returned_send_credit(PeerId(id))?,
            Response::Received {
                peer: tr::PeerId(id),
                ..
            } => self.received(PeerId(id), &mut bytes[tr::RECEIVE_PREFIX_LEN..], now, send)?,
        }
        Ok(Outcome::Consumed)
    }

    fn disconnect_peer(
        &mut self,
        id: PeerId,
        now: u64,
        send: Option<SendQueue<'_, ()>>,
    ) -> Result<(), Failure> {
        if let Some(peer) = self.peers.get(&id)
            && peer.session.established()
        {
            self.events
                .report
                .loss(peer.loss(id, PeerLossOrigin::TransportDisconnected, now));
        }
        let Some(peer) = self.peers.remove(&id, self.events.applications) else {
            return Ok(());
        };
        let cancelled = send.map_or(0, |mut queue| {
            queue.remove_unwritten(
                |(), bytes| matches!(Request::decode(bytes), Ok(Request::Send { peer, .. }) if peer.0 == id.0),
                |(), _| {},
            )
        });
        let owed = tr::SEND_WINDOW
            .checked_sub(peer.credits)
            .and_then(|n| n.checked_sub(u32::try_from(cancelled).ok()?))
            .ok_or(Error::Malformed)?;
        if owed > 0 {
            if !self.retired_credits.contains_key(&id)
                && self.retired_credits.len() >= self.retired_credit_limit
            {
                return Err(Error::Capacity.into());
            }
            let debt = self.retired_credits.entry(id).or_default();
            *debt = debt.checked_add(owed).ok_or(Error::Capacity)?;
        }
        Ok(())
    }

    fn returned_send_credit(&mut self, id: PeerId) -> Result<(), Failure> {
        if let Some(debt) = self.retired_credits.get_mut(&id) {
            *debt -= 1;
            if *debt == 0 {
                self.retired_credits.remove(&id);
            }
            inc(&mut self.events.report.late_send_credits);
            return Ok(());
        }
        let Some(mut peer) = self.peers.edit(&id, self.events.applications) else {
            inc(&mut self.events.report.late_send_credits);
            return Ok(());
        };
        if peer.credits >= tr::SEND_WINDOW {
            return Err(Error::Malformed.into());
        }
        peer.credits += 1;
        Ok(())
    }

    fn received(
        &mut self,
        id: PeerId,
        message: &mut [u8],
        now: u64,
        send: Option<TransportOutput<'_>>,
    ) -> Result<(), Failure> {
        if id.0 == *self.identity.public_key().as_bytes() {
            return Err(Error::Malformed.into());
        }
        // Every consumed RECV owes one real credit, including a peer declined
        // locally. Preflight its complete storage before changing crypto state.
        // Exhausted mandatory control storage still retires the source instead
        // of blocking RECV ahead of its own later SEND_OK credits.
        let Some(TransportOutput { mut queue, credits }) =
            send.filter(|output| output.queue.capacity(tr::FIXED_LEN, Class::Reserved))
        else {
            return Err(Error::Capacity.into());
        };
        queue.reserve(tr::FIXED_LEN, Class::Reserved)?;
        let mut credit = credits.prepare().map_err(HostError::from)?;
        Request::ReceiveContinue {
            peer: tr::PeerId(id.0),
            increase: 1,
        }
        .encode(credit.bytes_mut())?;

        if let Some(mut edit) = self.peers.edit(&id, self.events.applications) {
            edit.expire(id, now, self.events.report);
            if edit.can_generate() {
                let (peer, applications) = edit.parts();
                PeerEvents {
                    applications,
                    report: self.events.report,
                }
                .receive(id, peer, now, message, self.output)?;
            } else {
                inc(&mut self.events.report.congested_records);
            }
        } else {
            // The MQ can keep delivering a locally refused peer. No unbounded
            // rejection registry or session is needed to discard and credit it.
            inc(&mut self.events.report.unadmitted_records);
        }
        queue
            .enqueue_owned(credit.freeze(), (), Class::Reserved)
            .map_err(|rejected| rejected.reason)?;
        inc(&mut self.events.report.receive_credits);
        Ok(())
    }
}

impl PeerEvents<'_> {
    fn receive(
        &mut self,
        id: PeerId,
        peer: &mut Peer<'_>,
        now: u64,
        message: &mut [u8],
        output: &mut [u8],
    ) -> Result<(), HostError> {
        let reason = match peer
            .session
            .receive_in_place(now, message, &mut Random, output)
        {
            Ok(event) => return self.crypto_event(id, peer, event, output),
            Err(ReceiveError::RejectedEpoch(_)) => &mut self.report.rejected_epoch,
            Err(ReceiveError::Failed(error)) => match error {
                Error::Authentication => &mut self.report.rejected_authentication,
                Error::Replay => &mut self.report.rejected_replay,
                Error::Truncated => &mut self.report.rejected_truncated,
                Error::Malformed => &mut self.report.rejected_malformed,
                Error::InvalidInput => &mut self.report.rejected_invalid_input,
                Error::Unsupported => &mut self.report.rejected_unsupported,
                _ => return Err(error.into()),
            },
        };
        inc(reason);
        inc(&mut self.report.rejected_records);
        Ok(())
    }
}
