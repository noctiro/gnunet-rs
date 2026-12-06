//! Admission and retirement of original per-peer PEERSTORE rounds.

use super::{
    Bounds, Client, Duration, Error, Event, Instant, Operation, PackedSlot, ProtocolError,
    Provider, Round, minimum, present,
};
use gnunet_peerstore_client_host::Filter;
use gnunet_wire::official::peerstore::{
    HELLO_KEY, HELLO_SUBSYSTEM, TRANSPORT_URL_KEY, TRANSPORT_URL_SUBSYSTEM,
};

struct RoundStart {
    bounds: Bounds,
    initial: Instant,
}

impl RoundStart {
    fn new(
        utc: u64,
        now: Instant,
        lifetime: Duration,
        initialization: Duration,
    ) -> Result<Self, ProtocolError> {
        let bounds = Bounds::after(utc, lifetime)?;
        let initial = now
            .checked_add(initialization)
            .ok_or(ProtocolError::Overflow)?
            .min(bounds.hard);
        Ok(Self { bounds, initial })
    }

    fn bind<'id>(self, operation: Operation<'id>) -> Round<'id> {
        Round {
            operation,
            bounds: self.bounds,
            initial: Some(self.initial),
            terminal: false,
            retiring: false,
            cancel_sent: false,
            retire_hard: None,
        }
    }
}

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
            let row = &mut self.peers[i];
            let (round, client) = if monitor {
                (row.monitor.as_mut(), row.client.as_mut())
            } else {
                (row.query.as_mut(), Some(&mut self.query))
            };
            let Some(round) = round else {
                continue;
            };
            let client = client.ok_or(ProtocolError::Stale)?;
            if round.terminal && !present(client, round.operation) {
                if monitor {
                    row.monitor = None;
                } else {
                    self.peers.set_query(i, None)?;
                }
                changed = true;
                continue;
            }
            if round.retiring && !round.cancel_sent && client.live(round.operation) {
                let retire_hard = round.retirement_bound(self.limits.retirement)?;
                match client.cancel(round.operation) {
                    Ok(_) => {
                        round.cancel_sent = true;
                        round.retire_hard = Some(retire_hard);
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
                self.peers.remove(i)?;
                self.ready.remove(i.after());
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
            let start = RoundStart::new(
                utc,
                now,
                self.limits.monitor_lifetime,
                self.limits.initialization,
            )?;
            let filter = Filter {
                peer: Some(peer.0),
                subsystem: Some(HELLO_SUBSYSTEM),
                key: Some(HELLO_KEY),
            };
            match self.peers[i]
                .client_mut()?
                .monitor(filter, true, start.bounds.expires)
            {
                Ok(operation) => {
                    self.peers[i].monitor = Some(start.bind(operation));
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
            let start = RoundStart::new(
                utc,
                now,
                self.limits.query_lifetime,
                self.limits.initialization,
            )?;
            let filter = Filter {
                peer: Some(peer.0),
                subsystem: Some(TRANSPORT_URL_SUBSYSTEM),
                key: Some(TRANSPORT_URL_KEY),
            };
            match self.query.iterate(filter, start.bounds.expires) {
                Ok(operation) => {
                    self.peers.set_query(i, Some(start.bind(operation)))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{Clock, EndpointSource, Instance, Limits, PeerId};
    use gnunet_peerstore_client_host::clock::{RuntimeClock, SystemClock};
    use std::{path::PathBuf, sync::Arc};

    #[test]
    fn initialization_bound_failure_does_not_admit_either_source()
    -> Result<(), Box<dyn std::error::Error>> {
        let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
        let now = clock.sample()?.now.as_micros();
        let endpoint =
            EndpointSource::unix_with_clock(PathBuf::from("unused-local-endpoint"), clock.clone());
        let mut query = Instance::new();
        let mut monitors = [Instance::new()];
        let mut provider = Provider::new(
            &mut query,
            &mut monitors,
            endpoint,
            Clock::new(clock)?,
            Default::default(),
            Limits {
                peers: 1,
                ..Limits::default()
            },
        )?;
        let slot = provider.desire(PeerId([1; 32]))?;
        // Exercise each admission independently to avoid the monitor refusal
        // short-circuiting the query branch.
        let monitor_first = Instant::now();
        let query_first = monitor_first
            .checked_add(Duration::from_secs(1))
            .ok_or(ProtocolError::Overflow)?;
        provider.limits.initialization = Duration::MAX;
        provider.peers[slot].retry_query = Some(query_first);
        assert!(matches!(
            provider.lifecycle(slot, monitor_first, now, &mut |_| {}),
            Err(Error::Protocol(ProtocolError::Overflow))
        ));
        assert_eq!(provider.peers[slot].client()?.pending(), 0);
        assert!(provider.peers[slot].monitor.is_none());

        provider.peers[slot].retry_monitor = Some(query_first);
        provider.peers[slot].retry_query = None;
        assert!(matches!(
            provider.lifecycle(slot, monitor_first, now, &mut |_| {}),
            Err(Error::Protocol(ProtocolError::Overflow))
        ));
        assert_eq!(provider.query.pending(), 0);
        assert!(provider.peers[slot].query.is_none());
        Ok(())
    }

    #[test]
    fn retirement_bound_failure_leaves_original_operations_live()
    -> Result<(), Box<dyn std::error::Error>> {
        let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
        let now = clock.sample()?.now.as_micros();
        let endpoint =
            EndpointSource::unix_with_clock(PathBuf::from("unused-local-endpoint"), clock.clone());
        let mut query = Instance::new();
        let mut monitors = [Instance::new()];
        let mut provider = Provider::new(
            &mut query,
            &mut monitors,
            endpoint,
            Clock::new(clock)?,
            Default::default(),
            Limits {
                peers: 1,
                ..Limits::default()
            },
        )?;
        let slot = provider.desire(PeerId([1; 32]))?;
        let instant = Instant::now();
        assert!(provider.lifecycle(slot, instant, now, &mut |_| {})?);
        let query = provider.peers[slot].query.ok_or(ProtocolError::Stale)?;
        let monitor = provider.peers[slot].monitor.ok_or(ProtocolError::Stale)?;

        provider.retire(PeerId([1; 32]))?;
        provider.limits.retirement = Duration::MAX;
        assert!(matches!(
            provider.lifecycle(slot, instant, now, &mut |_| {}),
            Err(Error::Protocol(ProtocolError::Overflow))
        ));
        assert!(provider.query.live(query.operation));
        assert!(provider.peers[slot].client()?.live(monitor.operation));

        provider.limits.retirement = Limits::default().retirement;
        assert!(provider.lifecycle(slot, instant, now, &mut |_| {})?);
        assert!(!provider.query.live(query.operation));
        assert!(!provider.peers[slot].client()?.live(monitor.operation));
        Ok(())
    }
}
