//! Canonical route alarms and control output retained across frame pressure.

use super::{Book, FrameType, Retirement, Role, RouteIndex, RouteSlot, RouteState};
use gnunet_types::{Error, MonoInstant};

#[derive(Clone, Copy)]
pub(super) struct Alarm {
    pub(super) at: MonoInstant,
    kind: AlarmKind,
}

#[derive(Clone, Copy)]
enum AlarmKind {
    OpeningExpiry,
    RelayIdle,
    Retry,
}

pub(super) enum OutputBackoff {
    None,
    Until(MonoInstant),
    FrameRelease,
}

impl OutputBackoff {
    fn wake_at(&self, now: MonoInstant) -> Option<MonoInstant> {
        match self {
            Self::None => Some(now),
            Self::Until(at) => Some(now.max(*at)),
            Self::FrameRelease => None,
        }
    }
}

impl<const P: usize> RouteSlot<P> {
    pub(super) fn alarm(&self, relay_idle_micros: u64) -> Option<Alarm> {
        let record = self.record.as_ref()?;
        let opening = record.opening_deadline.map(|at| Alarm {
            at,
            kind: AlarmKind::OpeningExpiry,
        });
        match record.state {
            RouteState::Signing => opening,
            RouteState::OriginOpening(retry) => {
                if !self.frames.has_pending()
                    && let Some(at) = retry.deadline()
                    && opening.is_none_or(|expiry| at < expiry.at)
                {
                    return Some(Alarm {
                        at,
                        kind: AlarmKind::Retry,
                    });
                }
                opening
            }
            RouteState::RelayOpening | RouteState::Ready if record.role == Role::Relay => {
                let at = record.last_use.0.checked_add(relay_idle_micros)?;
                Some(Alarm {
                    at: MonoInstant(at),
                    kind: AlarmKind::RelayIdle,
                })
            }
            _ => None,
        }
    }

    pub(super) fn output_bytes(&self) -> Option<usize> {
        let record = self.record.as_ref()?;
        match record.state {
            RouteState::Retiring(notices) => notices.first().map(|(_, notice)| notice.wire_len()),
            RouteState::OriginOpening(retry) if retry.needs_frame() => {
                Some(record.path.create_len())
            }
            _ => None,
        }
    }
}

impl<'id, const P: usize> Book<'id, '_, '_, P> {
    /// Earliest canonical wake for route maintenance, including control output
    /// that fits now. If output lacks a fitting frame slot, drive it again on
    /// frame release; the next independent expiry or retry remains visible.
    #[must_use]
    pub fn next_maintenance(&self) -> Option<MonoInstant> {
        self.routes
            .next_alarm()
            .map(|(_, alarm)| alarm.at)
            .into_iter()
            .chain(self.output_wake().map(|(_, at)| at))
            .min()
    }

    fn output_wake(&self) -> Option<(usize, MonoInstant)> {
        let (slot, bytes) = self.routes.next_output()?;
        let at = self.output_backoff.wake_at(self.last_now)?;
        self.frames.can_stage(bytes).then_some((slot, at))
    }

    /// Process due route alarms and queue any control output that fits. The
    /// result counts expired routes. Unsent control intents remain owned by
    /// their routes until a frame fits or the original output is canceled.
    pub fn tick(&mut self, now: MonoInstant) -> Result<usize, Error> {
        self.time(now)?;
        let mut expired = 0;
        while let Some((slot, alarm)) = self.routes.next_alarm().filter(|(_, a)| a.at <= now) {
            let record = self.routes[slot]
                .record
                .as_ref()
                .ok_or(Error::StaleGeneration)?;
            let reason = match alarm.kind {
                AlarmKind::OpeningExpiry => Some(Retirement::LocalClose),
                AlarmKind::RelayIdle => Some(Retirement::RelayIdle),
                AlarmKind::Retry if Self::opening_expired(record, now) => {
                    Some(Retirement::LocalClose)
                }
                AlarmKind::Retry => None,
            };
            if let Some(reason) = reason {
                self.retire_route(Self::route_ref(slot, record), reason)?;
                expired += 1;
            } else {
                let RouteState::OriginOpening(retry) = &mut self.routes[slot]
                    .record
                    .as_mut()
                    .ok_or(Error::StaleGeneration)?
                    .state
                else {
                    return Err(Error::StaleGeneration);
                };
                retry.request_frame();
                self.routes.refresh_work(slot);
            }
        }
        while let Some((slot, _)) = self.output_wake().filter(|(_, at)| *at <= now) {
            match self.stage_due_output(slot) {
                Ok(()) => self.output_backoff = OutputBackoff::None,
                Err(Error::Capacity) => {
                    // A fitting lazy slot may still fail its allocation.
                    self.output_backoff = now
                        .0
                        .checked_add(self.limits.retry_micros)
                        .map_or(OutputBackoff::FrameRelease, |at| {
                            OutputBackoff::Until(MonoInstant(at))
                        });
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(expired)
    }

    fn stage_due_output(&mut self, slot: usize) -> Result<(), Error> {
        let record = self.routes[slot]
            .record
            .as_ref()
            .ok_or(Error::StaleGeneration)?;
        let route = Self::route_ref(slot, record);
        match record.state {
            RouteState::Retiring(notices) => {
                let (hop, notice) = notices.first().ok_or(Error::StaleGeneration)?;
                if let Some(target) = hop.neighbor(record)
                    && self.neighbor_ref(target).is_ok()
                {
                    let message = notice.message(self.local, record)?;
                    self.enqueue(target, Some(route), FrameType::Notice, message)?;
                }
                self.routes.notice_done(RouteIndex::new(slot), hop)
            }
            RouteState::OriginOpening(retry) if retry.needs_frame() => {
                let record = *record;
                self.enqueue(
                    record.next_neighbor().ok_or(Error::NotReady)?,
                    Some(route),
                    FrameType::Create,
                    Self::create_message(&record),
                )?;
                if let Some(record) = self.routes[slot].record.as_mut()
                    && let RouteState::OriginOpening(retry) = &mut record.state
                {
                    retry.frame_queued();
                }
                self.routes.refresh_work(slot);
                Ok(())
            }
            _ => Err(Error::StaleGeneration),
        }
    }
}
