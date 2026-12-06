//! Borrow only actual carrier queues and their original completion debt. A pure
//! owner's frame can enter the selected native FIFO without an interim copy.
use super::*;
use gnunet_wire::official::{FrameParts, core::SEND_PREFIX, dht::CoreEnvelope};
use network::PeerFrame;
use std::time::Duration;

pub(super) enum Request<'frame, 'id> {
    Routed {
        job: Job<'id>,
        kind: JobKind,
        frame: PeerFrame<'frame>,
        targets: Targets,
    },
    Hello {
        frame: FrameParts<'frame>,
        lifetime: Duration,
    },
    #[cfg(test)]
    Direct {
        frame: FrameParts<'frame>,
        targets: Targets,
    },
}

pub(super) enum Admission {
    Blocked,
    Expired,
    Accepted,
}

pub(super) struct Outgoing<'borrow, 'id> {
    core: &'borrow mut Option<CoreSource<'id>>,
    ip: &'borrow mut Option<crate::ip::Client<'id>>,
    sends: &'borrow mut Vec<Send<'id>>,
    clock: &'borrow dyn RuntimeClock,
    report: &'borrow mut Report,
    limit: usize,
}
impl<'borrow, 'id> Outgoing<'borrow, 'id> {
    pub(super) fn new(
        core: &'borrow mut Option<CoreSource<'id>>,
        ip: &'borrow mut Option<crate::ip::Client<'id>>,
        sends: &'borrow mut Vec<Send<'id>>,
        clock: &'borrow dyn RuntimeClock,
        report: &'borrow mut Report,
        limit: usize,
    ) -> Self {
        Self {
            core,
            ip,
            sends,
            clock,
            report,
            limit,
        }
    }

    fn slot_available(sends: &[Send<'id>], limit: usize) -> bool {
        sends.len() < limit
    }

    fn request_extent(
        &self,
        native: NativePeer<'id>,
        frame_len: usize,
    ) -> Result<Option<usize>, Error> {
        match native {
            NativePeer::Core(peer) => {
                let len = CoreEnvelope::encoded_len_for(frame_len)?;
                let available = self
                    .core
                    .as_ref()
                    .ok_or(Fault::Closed)?
                    .client
                    .request_available(peer, len, len)?;
                Ok(available.then_some(len))
            }
            NativePeer::Ip(peer) => {
                let available = self
                    .ip
                    .as_ref()
                    .ok_or(Fault::Closed)?
                    .request_available(peer, frame_len)?;
                Ok(available.then_some(frame_len))
            }
        }
    }

    /// Successful admission owns the only native payload allocation and its
    /// completion debt. Native clients independently validate the actual frame
    /// and its retained bytes.
    pub(super) fn send(
        &mut self,
        native: NativePeer<'id>,
        request: Request<'_, 'id>,
    ) -> Result<Admission, Error> {
        if !Self::slot_available(self.sends, self.limit) {
            return Ok(Admission::Blocked);
        }
        let frame_len = match request {
            Request::Routed { frame, .. } => frame.encoded_len(),
            Request::Hello { frame, .. } => frame.encoded_len(),
            #[cfg(test)]
            Request::Direct { frame, .. } => frame.encoded_len(),
        };
        let Some(native_len) = self.request_extent(native, frame_len)? else {
            return Ok(Admission::Blocked);
        };
        let (frame, targets, job) = match request {
            Request::Routed {
                job,
                kind,
                frame,
                targets,
            } => {
                if targets.elapsed(self.clock)? {
                    return Ok(Admission::Expired);
                }
                (frame.wire()?, targets, Some((job, kind)))
            }
            Request::Hello { frame, lifetime } => {
                (frame, Targets::after(self.clock, lifetime)?, None)
            }
            #[cfg(test)]
            Request::Direct { frame, targets } => (frame, targets, None),
        };
        targets.check(self.clock)?;
        let (native, frame_bytes) = match native {
            NativePeer::Core(peer) => {
                let frame_bytes = native_len.checked_add(SEND_PREFIX).ok_or(Fault::Overflow)?;
                let mut bytes = discovery::buffer(native_len)?;
                CoreEnvelope::encode_parts(frame, &mut bytes)?;
                let message = core::Message::try_from_owned(bytes).map_err(|error| error.reason)?;
                if Instant::now() >= targets.hard {
                    return Err(Fault::Deadline.into());
                }
                let priority = if matches!(job, Some((_, JobKind::Result))) {
                    2
                } else {
                    1
                };
                let id = self
                    .core
                    .as_mut()
                    .ok_or(Fault::Closed)?
                    .client
                    .send(peer, priority, targets.until, message)
                    .map_err(|error| error.reason)?;
                self.report.core_admitted = self.report.core_admitted.saturating_add(1);
                (
                    NativeSend::Core {
                        peer,
                        id,
                        phase: CoreSendPhase::Active,
                    },
                    frame_bytes,
                )
            }
            NativePeer::Ip(peer) => {
                let frame_bytes = native_len
                    .checked_add(crate::ip::DATAGRAM_PREFIX_LEN)
                    .ok_or(Fault::Overflow)?;
                let id =
                    self.ip
                        .as_mut()
                        .ok_or(Fault::Closed)?
                        .send_parts(peer, frame, targets.hard)?;
                self.report.ip_admitted = self.report.ip_admitted.saturating_add(1);
                (
                    NativeSend::Ip {
                        peer,
                        id,
                        cancelled: false,
                    },
                    frame_bytes,
                )
            }
        };
        self.sends.push(Send {
            native,
            job: job.map(|(job, _)| job),
            bound: targets,
            written: 0,
            frame_bytes,
        });
        Ok(Admission::Accepted)
    }
}

#[derive(Clone, Copy)]
enum CoreSendPhase {
    Active,
    Retiring(Instant),
    Written,
}

enum NativeSend<'id> {
    Core {
        peer: core::Peer<'id>,
        id: core::SendId<'id>,
        phase: CoreSendPhase,
    },
    Ip {
        peer: crate::ip::Peer<'id>,
        id: crate::ip::SendId<'id>,
        cancelled: bool,
    },
}

pub(super) struct Send<'id> {
    native: NativeSend<'id>,
    pub(super) job: Option<Job<'id>>,
    pub(super) bound: Targets,
    written: usize,
    pub(super) frame_bytes: usize,
}

impl<'id> Send<'id> {
    pub(super) fn peer(&self) -> NativePeer<'id> {
        match self.native {
            NativeSend::Core { peer, .. } => NativePeer::Core(peer),
            NativeSend::Ip { peer, .. } => NativePeer::Ip(peer),
        }
    }

    pub(super) fn matches_core(&self, peer: core::Peer<'id>, send: core::SendId<'id>) -> bool {
        matches!(self.native, NativeSend::Core { peer: original, id, .. } if peer == original && send == id)
    }

    pub(super) fn matches_ip(
        &self,
        peer: crate::ip::Peer<'id>,
        send: crate::ip::SendId<'id>,
    ) -> bool {
        matches!(self.native, NativeSend::Ip { peer: original, id, .. } if peer == original && send == id)
    }

    pub(super) fn written(&self) -> usize {
        self.written
    }
}

#[derive(Clone, Copy)]
enum DeadlineAction {
    Cancel,
    RetireCore,
}

impl<'id> Server<'id> {
    pub(super) fn send_slot_available(&self) -> bool {
        Outgoing::slot_available(&self.sends, self.limits.native_sends)
    }

    pub(super) fn observe_send_progress(&mut self, actual: core::PayloadState<'id>) {
        if let Some(send) = self
            .sends
            .iter_mut()
            .find(|s| s.matches_core(actual.peer(), actual.send()))
        {
            send.written = actual.written();
            if actual.complete()
                && let NativeSend::Core { phase, .. } = &mut send.native
            {
                *phase = CoreSendPhase::Written;
            }
        }
    }

    pub(super) fn poll_send_deadlines(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Result<Option<Event>, Error> {
        let core_active = self
            .core
            .as_ref()
            .is_some_and(|source| !source.phase.retiring());
        let now = Instant::now();
        let mut earliest = None;
        for (index, send) in self.sends.iter().enumerate() {
            let (at, action) = match send.native {
                NativeSend::Core {
                    phase: CoreSendPhase::Active,
                    ..
                }
                | NativeSend::Ip {
                    cancelled: false, ..
                } => (send.bound.hard, DeadlineAction::Cancel),
                NativeSend::Core {
                    phase: CoreSendPhase::Retiring(at),
                    ..
                } if core_active => (at, DeadlineAction::RetireCore),
                _ => continue,
            };
            if now >= at {
                return self.expire_send(index, action).map(Some);
            }
            if earliest.is_none_or(|(other, _, _)| at < other) {
                earliest = Some((at, index, action));
            }
        }
        if self
            .send_alarm
            .poll(cx, earliest.map(|(at, _, _)| at))
            .is_some()
            && let Some((_, index, action)) = earliest
        {
            return self.expire_send(index, action).map(Some);
        }
        Ok(None)
    }

    fn expire_send(&mut self, index: usize, action: DeadlineAction) -> Result<Event, Error> {
        let provider = self.sends[index].peer().provider();
        match action {
            DeadlineAction::Cancel => match &mut self.sends[index].native {
                NativeSend::Core { id, phase, .. } => {
                    let hard = Instant::now()
                        .checked_add(self.limits.retirement)
                        .ok_or(Fault::Overflow)?;
                    *phase = CoreSendPhase::Retiring(hard);
                    if let Some(completion) = self
                        .core
                        .as_mut()
                        .ok_or(Fault::Closed)?
                        .client
                        .cancel(*id)?
                    {
                        let send = self.sends.remove(index);
                        self.events.push_back(Event::Send(SendFact {
                            job: send.job.map_or(0, Job::diagnostic),
                            peer: send.peer().identity().0,
                            provider,
                            outcome: crate::SendOutcome::Core(completion.outcome),
                            written: 0,
                            frame_bytes: send.frame_bytes,
                        }));
                        drop(completion.source);
                    }
                }
                NativeSend::Ip { id, cancelled, .. } => {
                    *cancelled = true;
                    self.ip.as_mut().ok_or(Fault::Closed)?.cancel(*id)?;
                }
            },
            DeadlineAction::RetireCore => {
                let source = self.core.as_mut().ok_or(Fault::Stale)?;
                let event = source.client.reconnect()?;
                source.retire();
                self.disconnect_core_peers()?;
                self.core_estimate = None;
                self.update_estimate()?;
                self.close_core_event(event);
            }
        }
        Ok(self.error(provider, Cause::Protocol(Fault::Deadline)))
    }
}
