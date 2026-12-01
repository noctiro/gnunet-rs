//! Admission and retirement of original per-peer PEERSTORE rounds.

use super::{
    Bounds, Client, Error, Event, HELLO_KEY, HELLO_SUBSYSTEM, Instant, PackedSlot, ProtocolError,
    Provider, Round, URL_KEY, URL_SUBSYSTEM, minimum, present,
};
use gnunet_peerstore_client_host::Filter;

impl<'id> Provider<'id> {
    pub(super) fn lifecycle(
        &mut self,
        i: PackedSlot,
        now: Instant,
        utc: u64,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        let mut changed = false;
        let peer = self.peers[i].peer;
        self.peers[i].retry_work = None;
        if self.peers[i].idle_at.is_some_and(|at| at <= now) {
            self.peers[i].retire();
            changed = true;
        }
        if self.peers[i].is_desired() && self.peers[i].client.is_none() {
            self.peers[i].client = Some(self.monitors.acquire()?);
        }
        // Original terminal observations are drained by the same bounded
        // round-robin source poll as native IO, before any slot can be reused.
        for monitor in [false, true] {
            let round = if monitor {
                self.peers[i].monitor
            } else {
                self.peers[i].query
            };
            if let Some(mut r) = round {
                let client = if monitor {
                    self.peers[i].client()?
                } else {
                    &self.query
                };
                if r.terminal && !present(client, r.operation) {
                    if monitor {
                        self.peers[i].monitor = None;
                    } else {
                        self.peers.set_query(i, None);
                    }
                    changed = true;
                    continue;
                }
                if !self.peers[i].is_desired() {
                    r.retiring = true;
                }
                if r.retiring && !r.cancel_sent {
                    let client = if monitor {
                        self.peers[i].client_mut()?
                    } else {
                        &mut self.query
                    };
                    if client.live(r.operation) {
                        match client.cancel(r.operation) {
                            Ok(_) => {
                                r.cancel_sent = true;
                                r.retire_hard = Some(
                                    Instant::now()
                                        .checked_add(self.limits.retirement)
                                        .ok_or(ProtocolError::Overflow)?
                                        .min(
                                            r.bounds
                                                .hard
                                                .checked_add(self.limits.retirement)
                                                .ok_or(ProtocolError::Overflow)?,
                                        ),
                                );
                                if !monitor {
                                    self.ready.schedule(0);
                                }
                                changed = true;
                            }
                            Err(Error::Protocol(
                                ProtocolError::NotReady
                                | ProtocolError::WouldBlock
                                | ProtocolError::Capacity,
                            )) => self.defer(i, now)?,
                            Err(error) => return Err(error),
                        }
                    }
                }
                if monitor {
                    self.peers[i].monitor = Some(r);
                } else {
                    self.peers[i].query = Some(r);
                }
            }
        }
        if !self.peers[i].is_desired() {
            self.peers[i].held = None;
            self.peers[i].next_monitor = None;
            self.peers[i].next_query = None;
            if self.query_held.as_ref().is_some_and(|(row, _)| *row == i) {
                self.query_held = None;
                self.ready.schedule(0);
            }
            if self.peers[i].monitor.is_none()
                && self.peers[i].query.is_none()
                && self.peers[i].client.as_ref().is_none_or(Client::is_idle)
            {
                if let Some(client) = &mut self.peers[i].client {
                    self.monitors.recycle(client)?;
                }
                self.ready.remove(i.after());
                self.peers.remove(i);
                self.cache.remove_peer(peer);
                self.peers.cache_room(&self.ready);
                observe(Event::Retired { peer });
                return Ok(true);
            }
            return Ok(changed);
        }
        if self.peers[i].monitor.is_none()
            && self.peers[i].client()?.is_idle()
            && self.peers[i].retry_monitor.is_none_or(|at| at <= now)
        {
            self.peers[i].retry_monitor = None;
            let bounds = Bounds::after(utc, self.limits.monitor_lifetime)?;
            let filter = Filter {
                peer: Some(peer.0),
                subsystem: Some(HELLO_SUBSYSTEM),
                key: Some(HELLO_KEY),
            };
            match self.peers[i]
                .client_mut()?
                .monitor(filter, true, bounds.expires)
            {
                Ok(operation) => {
                    self.peers[i].monitor = Some(Round {
                        operation,
                        bounds,
                        initial: Some(
                            now.checked_add(self.limits.initialization)
                                .ok_or(ProtocolError::Overflow)?
                                .min(bounds.hard),
                        ),
                        terminal: false,
                        retiring: false,
                        cancel_sent: false,
                        retire_hard: None,
                    });
                    self.peers[i].synced = None;
                    self.peers[i].monitor_incomplete = false;
                    changed = true;
                }
                Err(Error::Protocol(ProtocolError::WouldBlock | ProtocolError::Capacity)) => {
                    self.defer(i, now)?
                }
                Err(error) => return Err(error),
            }
        }
        if self.peers[i].query.is_none() && self.peers[i].retry_query.is_none_or(|at| at <= now) {
            self.peers[i].retry_query = None;
            let bounds = Bounds::after(utc, self.limits.query_lifetime)?;
            let filter = Filter {
                peer: Some(peer.0),
                subsystem: Some(URL_SUBSYSTEM),
                key: Some(URL_KEY),
            };
            match self.query.iterate(filter, bounds.expires) {
                Ok(operation) => {
                    self.peers.set_query(
                        i,
                        Some(Round {
                            operation,
                            bounds,
                            initial: Some(
                                now.checked_add(self.limits.initialization)
                                    .ok_or(ProtocolError::Overflow)?
                                    .min(bounds.hard),
                            ),
                            terminal: false,
                            retiring: false,
                            cancel_sent: false,
                            retire_hard: None,
                        }),
                    );
                    self.peers[i].query_complete = false;
                    self.peers[i].query_incomplete = false;
                    self.ready.schedule(0);
                    changed = true;
                }
                Err(Error::Protocol(ProtocolError::WouldBlock | ProtocolError::Capacity)) => {
                    self.defer(i, now)?
                }
                Err(error) => return Err(error),
            }
        }
        for monitor in [false, true] {
            let pending = if monitor {
                self.peers[i].next_monitor
            } else {
                self.peers[i].next_query
            };
            if let Some((operation, epoch)) = pending {
                let client = if monitor {
                    self.peers[i].client_mut()?
                } else {
                    &mut self.query
                };
                if client.epoch() != Some(epoch) || !client.live(operation) {
                    if monitor {
                        self.peers[i].next_monitor = None;
                    } else {
                        self.peers[i].next_query = None;
                    }
                } else {
                    match client.next(operation, 1) {
                        Ok(()) | Err(Error::Protocol(ProtocolError::Deadline)) => {
                            if monitor {
                                self.peers[i].next_monitor = None;
                            } else {
                                self.peers[i].next_query = None;
                                self.ready.schedule(0);
                            }
                            changed = true;
                        }
                        Err(Error::Protocol(
                            ProtocolError::NotReady
                            | ProtocolError::WouldBlock
                            | ProtocolError::Capacity,
                        )) => self.defer(i, now)?,
                        Err(error) => return Err(error),
                    }
                }
            }
        }
        Ok(changed)
    }

    pub(super) fn defer(&mut self, slot: PackedSlot, now: Instant) -> Result<(), ProtocolError> {
        self.peers[slot].retry_work = minimum(
            self.peers[slot].retry_work,
            Some(
                now.checked_add(self.limits.retry)
                    .ok_or(ProtocolError::Overflow)?,
            ),
        );
        Ok(())
    }
}
