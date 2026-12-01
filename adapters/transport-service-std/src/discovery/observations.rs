//! Route exact PEERSTORE observations and ingest records before granting credit.

use super::{
    Error, Event, Held, Instant, Kind, Outcome, PackedSlot, Progress, ProtocolError, Provider,
    Round, Source, minimum, record::IngestError,
};
use std::time::Duration;

pub(super) struct IngestProgress {
    pub(super) advanced: bool,
    pub(super) cache_blocked: bool,
}

impl IngestProgress {
    const ADVANCED: Self = Self {
        advanced: true,
        cache_blocked: false,
    };
}

impl<'id> Provider<'id> {
    pub(super) fn process(
        &mut self,
        index: Option<PackedSlot>,
        progress: Progress<'id>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        let source = index.map_or(Source::Queries, |slot| {
            Source::Monitor(self.peers[slot].peer)
        });
        let guard = if let Some(i) = index {
            &mut self.peers[i].guard
        } else {
            &mut self.query_guard
        };
        guard.progress(&progress, self.limits.partial_frame, self.limits.retry)?;
        if let Progress::Record(observation) = progress {
            let operation = observation.operation();
            let epoch = observation.epoch();
            let bytes = observation.bytes().len();
            let phase = observation.phase();
            let row = if let Some(i) = index {
                self.peers[i]
                    .monitor
                    .filter(|r| r.operation == operation)
                    .map(|_| i)
            } else {
                self.peers.query_slot(operation)
            };
            if let Some(i) = row {
                if let Some(round) = if index.is_some() {
                    &mut self.peers[i].monitor
                } else {
                    &mut self.peers[i].query
                } {
                    round.initial = None;
                }
                if self.peers[i].is_desired() {
                    observe(Event::Record {
                        source,
                        operation,
                        epoch,
                        phase,
                        bytes,
                    });
                    let held = Held::new(observation);
                    if index.is_some() {
                        if self.peers[i].held.is_some() {
                            return Err(ProtocolError::Capacity.into());
                        }
                        self.peers[i].held = Some(held);
                    } else {
                        if self.query_held.is_some() {
                            return Err(ProtocolError::Capacity.into());
                        }
                        self.query_held = Some((i, held));
                    }
                }
                if index.is_none() {
                    self.query_changed(i);
                }
            }
            return Ok(());
        }
        match &progress {
            Progress::Sync { epoch, operation } => {
                let i = index.ok_or(ProtocolError::Malformed)?;
                if self.peers[i].is_desired()
                    && self.peers[i]
                        .monitor
                        .is_some_and(|r| r.operation == *operation && !r.retiring)
                    && self.peers[i].client()?.epoch() == Some(*epoch)
                {
                    self.peers[i].synced = Some(*epoch);
                    if let Some(round) = &mut self.peers[i].monitor {
                        round.initial = None;
                    }
                }
            }
            Progress::Completed {
                operation,
                kind,
                outcome,
                ..
            } => {
                if *kind == Kind::Iteration {
                    if let Some(i) = self.peers.query_slot(*operation) {
                        if self
                            .query_held
                            .as_ref()
                            .is_some_and(|(_, held)| held.observation.operation() == *operation)
                        {
                            self.query_held = None;
                        }
                        if let Some(r) = &mut self.peers[i].query {
                            terminal(r, self.limits.retirement)?;
                        }
                        self.peers[i].next_query = None;
                        self.peers[i].query_complete = matches!(outcome, Outcome::IterationEnd(1));
                        self.peers[i].retry_query = Some(
                            Instant::now()
                                .checked_add(if self.peers[i].query_complete {
                                    self.limits.query_refresh
                                } else {
                                    self.limits.retry
                                })
                                .ok_or(ProtocolError::Overflow)?,
                        );
                        self.query_changed(i);
                    }
                } else if *kind == Kind::Monitor
                    && let Some(i) = index.filter(|i| {
                        self.peers[*i]
                            .monitor
                            .is_some_and(|r| r.operation == *operation)
                    })
                {
                    self.peers[i].held = None;
                    if let Some(r) = &mut self.peers[i].monitor {
                        terminal(r, self.limits.retirement)?;
                    }
                    self.peers[i].synced = None;
                    self.peers[i].next_monitor = None;
                    self.peers[i].retry_monitor = Some(
                        Instant::now()
                            .checked_add(self.limits.retry)
                            .ok_or(ProtocolError::Overflow)?,
                    );
                }
            }
            Progress::Lost { .. } => {
                if let Some(i) = index {
                    self.peers[i].held = None;
                    self.peers[i].synced = None;
                    self.peers[i].next_monitor = None;
                    if let Some(round) = &mut self.peers[i].monitor
                        && !round.retiring
                    {
                        let initial = Some(
                            Instant::now()
                                .checked_add(self.limits.initialization)
                                .ok_or(ProtocolError::Overflow)?
                                .min(round.bounds.hard),
                        );
                        round.initial = minimum(round.initial, initial);
                    }
                } else {
                    self.query_held = None;
                    let mut i = 0;
                    while let Some(slot) = self.peers.query_at(i) {
                        let p = &mut self.peers[slot];
                        p.query_complete = false;
                        p.next_query = None;
                        self.query_changed(slot);
                        i += 1;
                    }
                }
            }
            // A whole write may clear the last retained debt after completion.
            Progress::Written { operation, .. } if index.is_none() => {
                if let Some(slot) = self.peers.query_slot(*operation) {
                    self.query_changed(slot);
                }
            }
            _ => {}
        }
        observe(Event::Native { source, progress });
        Ok(())
    }

    fn query_changed(&mut self, slot: PackedSlot) {
        self.peers.refresh(slot, &self.query);
        self.ready.schedule(slot.after());
    }

    pub(super) fn consume(
        &mut self,
        i: PackedSlot,
        monitor: bool,
        mut held: Held<'id>,
        utc: u64,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<IngestProgress, Error> {
        let peer = self.peers[i].peer;
        let source = if monitor {
            Source::Monitor(peer)
        } else {
            Source::Queries
        };
        let operation = held.observation.operation();
        let epoch = held.observation.epoch();
        let prior_cursor = held.cursor();
        if !self.peers[i].is_desired() {
            return Ok(IngestProgress::ADVANCED);
        }
        let result = if monitor {
            let result = held.ingest_hello(peer, self.limits, utc, &mut self.cache);
            self.peers[i].monitor_incomplete |= held.incomplete();
            result
        } else {
            held.ingest_url(peer, self.limits.address_bytes, utc, &mut self.cache)
                .map(|()| true)
        };
        match result {
            Ok(true) => {
                if monitor {
                    self.peers[i].next_monitor = Some((operation, epoch));
                } else {
                    self.peers[i].next_query = Some((operation, epoch));
                }
                Ok(IngestProgress::ADVANCED)
            }
            Ok(false) => {
                held.blocked_reported = false;
                if monitor {
                    self.peers[i].held = Some(held);
                } else {
                    self.query_held = Some((i, held));
                }
                Ok(IngestProgress::ADVANCED)
            }
            Err(reason @ (IngestError::CacheFull | IngestError::Allocation)) => {
                let advanced = held.cursor() != prior_cursor;
                if !held.blocked_reported {
                    observe(Event::Blocked { source, operation });
                    held.blocked_reported = true;
                }
                if monitor {
                    self.peers[i].held = Some(held);
                } else {
                    self.query_held = Some((i, held));
                }
                if reason == IngestError::Allocation {
                    // No cache entry need exist to wake a failed reservation.
                    self.defer(i, Instant::now())?;
                }
                Ok(IngestProgress {
                    advanced,
                    cache_blocked: reason == IngestError::CacheFull,
                })
            }
            Err(IngestError::Rejected(reason)) => {
                if matches!(reason, ProtocolError::TooLarge | ProtocolError::Overflow) {
                    if monitor {
                        self.peers[i].monitor_incomplete = true;
                    } else {
                        self.peers[i].query_incomplete = true;
                    }
                }
                observe(Event::Rejected {
                    source,
                    operation,
                    reason,
                });
                if monitor {
                    self.peers[i].next_monitor = Some((operation, epoch));
                } else {
                    self.peers[i].next_query = Some((operation, epoch));
                }
                Ok(IngestProgress::ADVANCED)
            }
        }
    }
}

fn terminal(round: &mut Round<'_>, grace: Duration) -> Result<(), ProtocolError> {
    round.terminal = true;
    round.retiring = true;
    round.cancel_sent = true;
    round.initial = None;
    round.retire_hard = Some(
        Instant::now()
            .checked_add(grace)
            .ok_or(ProtocolError::Overflow)?
            .min(
                round
                    .bounds
                    .hard
                    .checked_add(grace)
                    .ok_or(ProtocolError::Overflow)?,
            ),
    );
    Ok(())
}
