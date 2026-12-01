//! Resolve one peer observation against its original forwarding jobs.

use super::{Job, Limits, RouteOptions, Terminal};
use crate::service::{
    Monitor, Output,
    output::{Credit, Observation, Observed},
};
use alloc::vec::Vec;
use core::num::NonZeroUsize;
use gnunet_resources::{reclaim_sparse, try_reserve_bounded, validate_array_capacity};
use gnunet_types::Error;

/// Original observations and their outstanding recipient charges.
pub(super) struct Fanouts<'id> {
    groups: Vec<MonitorFanout<'id>>,
    max_groups: usize,
    limit: Credit,
    used: Credit,
}

impl<'id> Fanouts<'id> {
    pub(super) fn new(limits: Limits) -> Result<Self, Error> {
        let max_groups = limits.monitor_fanouts.min(limits.monitor_frames);
        validate_array_capacity::<MonitorFanout<'id>>(max_groups)?;
        Ok(Self {
            groups: Vec::new(),
            max_groups,
            limit: Credit {
                frames: limits.monitor_frames,
                bytes: limits.monitor_bytes,
            },
            used: Credit {
                frames: 0,
                bytes: 0,
            },
        })
    }

    pub(super) fn prepare_for(
        &mut self,
        monitors: &[Monitor<'id>],
        recipients: Option<(Job<'id>, NonZeroUsize)>,
        observation: Observation<'_>,
        options: u32,
    ) -> Result<Option<MonitorFanout<'id>>, Error> {
        let credit = Credit {
            frames: if self.groups.len() < self.max_groups {
                self.limit.frames - self.used.frames
            } else {
                0
            },
            bytes: self.limit.bytes - self.used.bytes,
        };
        let Some(observation) = observation.prepare(monitors, credit)? else {
            return Ok(None);
        };
        credit.check(observation.recipients.len(), observation.bytes.capacity())?;
        try_reserve_bounded(&mut self.groups, self.max_groups, 1)?;
        Ok(Some(MonitorFanout::new(observation, recipients, options)))
    }

    pub(super) fn commit(&mut self, fanout: Option<MonitorFanout<'id>>) {
        if let Some(fanout) = fanout {
            debug_assert!(
                self.groups.len() < self.groups.capacity(),
                "fanout rows must be reserved"
            );
            self.used.frames += fanout.frames();
            self.used.bytes += fanout.charge();
            self.groups.push(fanout);
        }
    }

    pub(super) fn take_ready(&mut self) -> Option<Output<'id>> {
        let index = self.groups.iter().position(MonitorFanout::is_ready)?;
        let group = self.groups.remove(index);
        self.used.frames -= group.frames();
        self.used.bytes -= group.charge();
        reclaim_sparse(&mut self.groups);
        Some(group.observation.into())
    }

    pub(super) fn retain_recipients(&mut self, monitors: &[Monitor<'id>]) {
        self.groups.retain_mut(|fanout| {
            let recipients = &mut fanout.observation.recipients;
            recipients.retain_matching(monitors);
            !recipients.is_empty()
        });
        self.used.frames = self.groups.iter().map(MonitorFanout::frames).sum();
        self.used.bytes = self.groups.iter().map(MonitorFanout::charge).sum();
        reclaim_sparse(&mut self.groups);
    }

    pub(super) fn settle(&mut self, original: Option<Job<'id>>, terminal: Terminal) {
        if let Some(original) = original
            && let Some(fanout) = self.groups.iter_mut().find(|f| f.awaiting(original))
        {
            fanout.terminal(terminal);
        }
    }

    pub(super) fn len(&self) -> usize {
        self.groups.len()
    }

    pub(super) fn usage(&self) -> Credit {
        self.used
    }

    pub(super) fn clear(&mut self) {
        self.groups = Vec::new();
        self.used = Credit {
            frames: 0,
            bytes: 0,
        };
    }
}

enum Disposition<'id> {
    Awaiting {
        original: Job<'id>,
        remaining: usize,
        options: u32,
    },
    Ready,
}

pub(super) struct MonitorFanout<'id> {
    disposition: Disposition<'id>,
    observation: Observed<'id>,
}

impl<'id> MonitorFanout<'id> {
    fn new(
        mut observation: Observed<'id>,
        recipients: Option<(Job<'id>, NonZeroUsize)>,
        options: u32,
    ) -> Self {
        let disposition = if let Some((original, count)) = recipients {
            Disposition::Awaiting {
                original,
                remaining: count.get(),
                options,
            }
        } else {
            Self::set_last_hop(&mut observation, options);
            Disposition::Ready
        };
        Self {
            disposition,
            observation,
        }
    }

    fn set_last_hop(observation: &mut Observed<'_>, options: u32) {
        // Both validated peer GET and PUT notices place their flags after the header.
        let options = options | u32::from(RouteOptions::LAST_HOP.bits());
        observation.bytes[4..8].copy_from_slice(&options.to_be_bytes());
    }

    fn is_ready(&self) -> bool {
        matches!(self.disposition, Disposition::Ready)
    }

    pub(super) fn original(&self) -> Option<Job<'id>> {
        match self.disposition {
            Disposition::Awaiting { original, .. } => Some(original),
            Disposition::Ready => None,
        }
    }

    fn awaiting(&self, job: Job<'id>) -> bool {
        matches!(self.disposition, Disposition::Awaiting { original, .. } if original == job)
    }

    fn terminal(&mut self, terminal: Terminal) {
        let Disposition::Awaiting {
            remaining, options, ..
        } = &mut self.disposition
        else {
            return;
        };
        if matches!(terminal, Terminal::Retired) {
            *remaining -= 1;
            if *remaining != 0 {
                return;
            }
            Self::set_last_hop(&mut self.observation, *options);
        }
        self.disposition = Disposition::Ready;
    }

    fn frames(&self) -> usize {
        self.observation.recipients.len()
    }

    fn charge(&self) -> usize {
        self.frames() * self.observation.bytes.capacity()
    }
}
