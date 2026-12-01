//! Resumable app and peer bootstrap from retained room originals.

use super::*;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy)]
pub(super) enum ReplayTarget {
    Application,
    Peer,
}

impl ReplayTarget {
    pub(super) const fn includes(self, kind: Kind) -> bool {
        match self {
            Self::Application => ServiceBootstrap::includes(kind),
            Self::Peer => ServiceBootstrap::includes_peer(kind),
        }
    }
}

pub(super) fn start<'c>(
    core: &Core<'c>,
    room: Room<'c>,
) -> Result<Option<ServiceBootstrap<'c>>, Error> {
    let cursor = core.service_bootstrap(room)?;
    Ok((!cursor.is_empty()).then_some(cursor))
}

impl<'c> Tunnel<'c> {
    pub(super) fn observe_handshake(
        &mut self,
        core: &Core<'c>,
        observe: fn(&mut PeerHandshake),
    ) -> Result<(), Error> {
        let was_ready = self.handshake.is_ready();
        observe(&mut self.handshake);
        if !was_ready && self.handshake.is_ready() && !self.closing && !self.remote_closed {
            self.bootstrap = start(core, self.room)?;
        }
        Ok(())
    }
}

impl<'c, 'slots, 'p, E: Entropy, const O: usize> Server<'c, 'slots, 'p, E, O> {
    pub(super) fn bootstrap(&mut self) -> Result<bool, Error> {
        if self.tasks.is_full() {
            return Ok(false);
        }
        if self.app_bootstrap()? {
            return Ok(true);
        }
        for i in 0..self.tunnels.len() {
            let Some(tunnel) = self.tunnels[i].as_ref() else {
                continue;
            };
            let Some(cursor) = tunnel.bootstrap else {
                continue;
            };
            if tunnel.closing || tunnel.remote_closed {
                continue;
            }
            let next = self.advance_bootstrap(
                tunnel.room,
                cursor,
                Destination::Peer {
                    row: i,
                    channel: tunnel.channel,
                },
                ReplayTarget::Peer,
            )?;
            self.tunnels[i].as_mut().ok_or(Fault::Stale)?.bootstrap = next;
            return Ok(true);
        }
        Ok(false)
    }

    fn app_bootstrap(&mut self) -> Result<bool, Error> {
        for a in 0..self.apps.len() {
            let Some(app) = self.apps[a].as_ref() else {
                continue;
            };
            for (l, lease) in app.rooms.iter().enumerate() {
                let Some(cursor) = lease.bootstrap else {
                    continue;
                };
                if !lease.phase.is_active() || self.core.service_member(lease.source)?.is_none() {
                    continue;
                }
                let next = self.advance_bootstrap(
                    lease.room,
                    cursor,
                    Destination::App {
                        row: a,
                        source: lease.source,
                    },
                    ReplayTarget::Application,
                )?;
                self.apps[a].as_mut().ok_or(Fault::Stale)?.rooms[l].bootstrap = next;
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn advance_bootstrap(
        &mut self,
        room: Room<'c>,
        cursor: ServiceBootstrap<'c>,
        destination: Destination<'c>,
        target: ReplayTarget,
    ) -> Result<Option<ServiceBootstrap<'c>>, Error> {
        use crate::core::ServiceBootstrapOriginal::{Detached, Resident};
        let key = self.core.room_key(room)?;
        let archive = self.history.as_ref().and_then(|history| history.room(key));
        let (next, original) =
            self.core
                .step_service_bootstrap(cursor, archive, |kind, original| {
                    target.includes(kind)
                        && match original {
                            // A pending original belongs to live delivery once we pass it.
                            Resident(id) => !self.live_messages.contains(id),
                            Detached(_) => true,
                        }
                })?;
        if let Some(original) = original {
            let delivery = match original {
                Resident(original) => Delivery::Notification {
                    original,
                    recent: false,
                },
                Detached(original) => {
                    Delivery::HistoryReplay(ArchivedOriginal::new(room, original))
                }
            };
            let until = self.until()?;
            self.fanout.clear();
            self.fanout.push(destination)?;
            if !self
                .fanout
                .publish(delivery, &mut self.tasks, &mut self.next_sequence, until)?
            {
                return Err(Fault::WouldBlock.into());
            }
        }
        Ok(next)
    }
}
