//! Signed history requests stay with their original CADET source.

use super::{Delivery, Destination, Error, PeerAnswer, Server, Tunnel};
use crate::core::{
    self, Core, Hash, HistoryWorkspace, ServiceHistoryItem, archive::CommittedRoomHistory,
};
use gnunet_crypto::Entropy;
use gnunet_types::Error as Fault;
use std::collections::VecDeque;
use tokio::time::Instant;

pub(super) struct Reply<'c> {
    next: PeerAnswer<'c>,
    rest: VecDeque<PeerAnswer<'c>>,
    pub(super) until: Instant,
}

impl<'c> Reply<'c> {
    pub(super) fn pins(&self, hash: &Hash, id: Option<core::RetainedId<'c>>) -> bool {
        std::iter::once(&self.next)
            .chain(&self.rest)
            .any(|answer| answer.pins(hash, id))
    }
}

pub(super) enum Decision {
    Wait,
    Consume,
    Forward,
}

pub(super) fn select<'c>(
    core: &Core<'c>,
    tunnel: &mut Tunnel<'c>,
    hash: &Hash,
    until: Instant,
    archive: Option<CommittedRoomHistory<'_, '_>>,
    workspace: &mut HistoryWorkspace<'_>,
) -> Result<Decision, Error> {
    if tunnel.history_reply.is_some() {
        return Ok(Decision::Wait);
    }
    let Some(authority) = core.service_request_authority(tunnel.source, hash)? else {
        return Ok(Decision::Consume);
    };
    let mut reply: Option<Reply<'c>> = None;
    let mut pending = false;
    let resolved = core.visit_service_request_history(authority, archive, workspace, |item| {
        let answer = match item {
            ServiceHistoryItem::Resident { answer, .. } => PeerAnswer::Resident(answer),
            ServiceHistoryItem::Detached(answer) => PeerAnswer::Archived(answer),
            ServiceHistoryItem::Pending(_) => {
                pending = true;
                return Ok(());
            }
            ServiceHistoryItem::Committed { .. } => return Err(Fault::Conflict.into()),
        };
        match &mut reply {
            Some(reply) => {
                reply.rest.try_reserve(1).map_err(|_| Fault::Capacity)?;
                reply.rest.push_back(answer);
            }
            None => {
                reply = Some(Reply {
                    next: answer,
                    rest: VecDeque::new(),
                    until,
                });
            }
        }
        Ok(())
    });
    match resolved {
        Ok(false) if pending => Ok(Decision::Forward),
        Ok(_) => {
            tunnel.history_reply = reply;
            Ok(Decision::Consume)
        }
        Err(core::Error::Protocol(Fault::NotReady)) => Ok(Decision::Wait),
        Err(core::Error::Permission) => Ok(Decision::Consume),
        Err(error) => Err(error.into()),
    }
}

impl<'c, E: Entropy, const O: usize> Server<'c, '_, '_, E, O> {
    pub(super) fn advance_peer_reply(&mut self) -> Result<bool, Error> {
        for offset in 0..self.tunnels.len() {
            let row = (self.peer_delivery_cursor + offset) % self.tunnels.len();
            let Some(tunnel) = self.tunnels[row]
                .as_mut()
                .filter(|tunnel| !tunnel.closing && !tunnel.remote_closed)
            else {
                continue;
            };
            let Some(reply) = &mut tunnel.history_reply else {
                continue;
            };
            self.fanout.clear();
            self.fanout.push(Destination::Peer {
                row,
                channel: tunnel.channel,
            })?;
            if !self.fanout.publish(
                Delivery::PeerRequest {
                    room: tunnel.room,
                    answer: reply.next,
                },
                &mut self.tasks,
                &mut self.next_sequence,
                reply.until,
            )? {
                return Ok(false);
            }
            if let Some(next) = reply.rest.pop_front() {
                reply.next = next;
            } else {
                tunnel.history_reply = None;
            }
            return Ok(true);
        }
        Ok(false)
    }
}
