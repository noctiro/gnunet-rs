//! Logical close, physical debt settlement, and NAT tuple quarantine.
use super::dns::DnsJobs;
use super::*;

#[derive(Clone, Copy)]
pub(super) enum Ready {
    Close,
    DnsCancel,
    DnsQuery,
    Processed,
}

pub(super) enum Quarantine {
    Draining,
    AwaitingSample(u64),
    Until(u64),
}

#[derive(Clone, Copy)]
pub(super) enum Wake {
    Active(u64),
    StartQuarantine(u64),
    EndQuarantine(u64),
}

impl Wake {
    pub(super) const fn at(self) -> u64 {
        match self {
            Self::Active(at) | Self::StartQuarantine(at) | Self::EndQuarantine(at) => at,
        }
    }
}

impl Record {
    pub(super) fn request_close(&mut self, failure: Option<Error>) {
        self.closing = true;
        if self.failure.is_none() {
            self.failure = failure;
        }
        if self
            .receipt
            .as_ref()
            .is_some_and(|receipt| !receipt.issued())
        {
            self.receipt = None;
        }
    }

    fn settled(&self) -> bool {
        self.closing
            && self.peer_closed
            && !self.has_dns()
            && self.writes == 0
            && self.batch.is_none()
            && self
                .receipt
                .as_ref()
                .is_none_or(|receipt| !receipt.issued())
    }

    fn active_deadline(&self) -> u64 {
        self.idle
            .min(self.receipt.as_ref().map_or(u64::MAX, |r| r.expires))
            .min(self.batch.as_ref().map_or(u64::MAX, |batch| batch.expires))
    }

    pub(super) fn note_settlement(&mut self, sample: Option<u64>) {
        if matches!(self.quarantine, Quarantine::Draining) && self.settled() {
            // This episode still needs a fresh sample to start quarantine.
            // Its wake stays due even if some other flow advances the clock.
            self.quarantine = Quarantine::AwaitingSample(sample.unwrap_or(self.last));
        }
    }

    pub(super) fn wake(&self) -> Option<Wake> {
        if !self.closing {
            return Some(Wake::Active(self.active_deadline()));
        }
        match self.quarantine {
            Quarantine::AwaitingSample(at) => Some(Wake::StartQuarantine(at)),
            Quarantine::Until(at) if self.reported => Some(Wake::EndQuarantine(at)),
            // Wait for the close notification to be taken before scheduling
            // reuse. An elapsed tombstone must not starve its own notification.
            Quarantine::Draining | Quarantine::Until(_) => None,
        }
    }

    pub(super) fn closed_ready(&self) -> bool {
        !self.reported && !matches!(self.quarantine, Quarantine::Draining)
    }

    pub(super) fn ready(&self, jobs: &DnsJobs) -> Option<Ready> {
        if self.closing && !self.peer_closed && !self.close_issued {
            return Some(Ready::Close);
        }
        if let Some(dns) = self.dns(jobs) {
            if dns.cancel_ready() {
                return Some(Ready::DnsCancel);
            }
            if !self.closing && dns.query_ready() {
                return Some(Ready::DnsQuery);
            }
        }
        (!self.closing
            && self
                .receipt
                .as_ref()
                .is_some_and(|r| r.state == ReceiptState::Ready))
        .then_some(Ready::Processed)
    }

    /// Commit the original effect before its borrowed view is returned.
    pub(super) fn take_ready(&mut self, jobs: &mut DnsJobs) -> Option<Ready> {
        let kind = self.ready(jobs)?;
        match kind {
            Ready::Close => self.close_issued = true,
            Ready::DnsCancel => self.dns_mut(jobs)?.issue_cancel(),
            Ready::DnsQuery => self.dns_mut(jobs)?.issue_query(),
            Ready::Processed => self.receipt.as_mut()?.state = ReceiptState::Issued,
        }
        Some(kind)
    }

    pub(super) fn describe_effect<'a>(
        &self,
        kind: Ready,
        slot: PackedSlot,
        owner: &Rc<Stamp>,
        jobs: &'a DnsJobs,
    ) -> Option<Effect<'a>> {
        let flow = || self.handle(slot, owner);
        Some(match kind {
            Ready::Close => Effect::Close { flow: flow() },
            Ready::DnsCancel => {
                let dns = self.dns(jobs)?;
                Effect::DnsCancel {
                    job: Dns {
                        owner: owner.clone(),
                        slot,
                        serial: dns.serial,
                    },
                }
            }
            Ready::DnsQuery => {
                let expires = MonoInstant(self.receipt.as_ref()?.expires);
                let dns = self.dns(jobs)?;
                Effect::DnsQuery {
                    flow: flow(),
                    job: Dns {
                        owner: owner.clone(),
                        slot,
                        serial: dns.serial,
                    },
                    packet: dns.query(),
                    expires,
                }
            }
            Ready::Processed => {
                let input = self.receipt.as_ref()?;
                Effect::Processed {
                    flow: flow(),
                    input: Input {
                        owner: owner.clone(),
                        slot,
                        serial: input.serial,
                    },
                }
            }
        })
    }
}

impl Engine<'_> {
    pub(super) fn close_slot(&mut self, slot: PackedSlot, failure: Option<Error>) {
        if self.flows.edit(slot, |r| {
            r.request_close(failure);
            r.writes != 0
        }) == Some(true)
        {
            for side in [Side::Tun, Side::Peer] {
                self.retain_outputs(side, |p, _| p.leased || p.flow.slot != slot);
            }
        }
    }

    /// Request actual original channel closure; all admitted leases retain debt.
    pub fn close(&mut self, flow: &Flow) -> Result<(), Error> {
        self.close_slot(self.flow_slot(flow)?, None);
        Ok(())
    }

    /// Observe actual peer-channel destruction while the native owner still
    /// holds earlier DATA. Only that original input may finish forwarding;
    /// `closed` follows its real processing completion or local cancellation.
    ///
    /// `unadmitted` is the exact peer output borrowed but never admitted to the
    /// native MQ. Other leased output retains its actual write/loss debt. New
    /// replies have no consumer; this observation grants no processing or ACK.
    pub fn peer_ended(&mut self, flow: &Flow, unadmitted: Option<&Write>) -> Result<(), Error> {
        let slot = self.flow_slot(flow)?;
        if let Some(write) = unadmitted
            && self
                .peer_queue
                .front()
                .is_none_or(|p| p.flow != *flow || p.write != *write || !p.leased_locally())
        {
            return Err(Error::Stale);
        }
        self.edit_record(slot, |r| r.peer_closed = true)?;
        self.retain_outputs(Side::Peer, |p, _| {
            p.flow.slot != slot || (p.leased && unadmitted != Some(&p.write))
        });
        Ok(())
    }

    /// Actual original channel close callback. Original leased MQ/TUN packets
    /// remain until their own real writes or source-loss callbacks settle them.
    pub fn closed(&mut self, flow: &Flow) -> Result<(), Error> {
        let slot = self.flow_slot(flow)?;
        self.close_slot(slot, None);
        self.edit_record(slot, |r| r.peer_closed = true)?;
        Ok(())
    }

    /// Actual MQ loss after physical detach. Desired new attachments get new
    /// generations; old payloads/flows cannot replay or acquire that new source.
    pub fn source_lost(&mut self, source: &Source) -> Result<(), Error> {
        self.valid_source(source)?;
        self.source = None;
        let reserved = &mut self.processing_reserved;
        self.flows.edit_all(|r| {
            if r.source == source.serial {
                r.request_close(Some(Error::Io));
                r.peer_closed = true;
                r.receipt = None;
                if let Some(batch) = r.batch.take() {
                    *reserved -= batch.frames.get();
                }
            }
        });
        self.retain_outputs(Side::Tun, |p, r| p.leased || !r.closing);
        self.retain_outputs(Side::Peer, |p, r| {
            p.source != source.serial && (p.leased || !r.closing)
        });
        Ok(())
    }

    /// Actual device close/loss. Every old whole packet is retired, including an
    /// unknown positive short write. No suffix or packet is moved to a new TUN.
    pub fn tun_lost(&mut self, tun: &Tun, uncertain: Option<&Write>) -> Result<(), Error> {
        self.valid_tun(tun)?;
        if let Some(write) = uncertain
            && !self.tun_queue.iter().any(|p| p.write == *write && p.leased)
        {
            return Err(Error::Stale);
        }
        self.tun = None;
        self.retain_outputs(Side::Tun, |p, r| {
            r.request_close(Some(Error::Io));
            if uncertain == Some(&p.write) {
                r.failure = Some(Error::OutcomeUnknown);
            }
            false
        });
        self.flows.edit_all(|r| {
            if r.tuple().is_some() {
                r.request_close(Some(Error::Io));
            }
        });
        self.retain_outputs(Side::Peer, |p, r| p.leased || !r.closing);
        Ok(())
    }

    /// Next exact close, processing, or socket effect. Taking it grants no IO success.
    pub fn effect(&mut self) -> Option<Effect<'_>> {
        if let Some(effect) = self.flows.take_effect(&self.stamp) {
            return Some(effect);
        }
        if self.stopping {
            if !self.source_close_issued
                && let Some(source) = &self.source
            {
                self.source_close_issued = true;
                return Some(Effect::CloseSource {
                    source: source.clone(),
                });
            }
            if !self.tun_close_issued
                && let Some(tun) = &self.tun
            {
                self.tun_close_issued = true;
                return Some(Effect::CloseTun {
                    tun: tun.token.clone(),
                });
            }
        }
        None
    }

    /// Supply a real nondecreasing caller-clock sample. Expiry requests native
    /// close, and NAT quarantine starts only after actual peer and IO retirement.
    pub fn advance(&mut self, now: MonoInstant) -> Result<(), Error> {
        let now = self.time(now)?;
        let peer_outputs_closed = self.expire_peer_outputs(now);
        let mut expiry = self.flows.expire(now, self.limits.quarantine);
        if peer_outputs_closed || expiry.needs_output_cleanup {
            self.drop_closing_outputs();
            expiry.result?;
            // Dropping unleased output can settle a closed flow. Start its
            // quarantine with this same real caller sample.
            expiry = self.flows.expire(now, self.limits.quarantine);
        }
        expiry.result
    }

    /// Earliest useful wake for idle, input, output or quarantine work. Waking
    /// to start quarantine still requires a fresh caller-clock sample.
    #[must_use]
    pub fn next_deadline(&self) -> Option<MonoInstant> {
        self.flows
            .next_deadline()
            .into_iter()
            .chain(self.peer_output_deadline())
            .min()
            .map(MonoInstant)
    }

    /// Actual physically settled original flow event, once. A memory-only NAT
    /// tombstone remains until the caller advances its configured reuse deadline.
    pub fn next_closed(&mut self) -> Option<Closed> {
        self.flows.take_closed(&self.stamp)
    }

    /// Request all original source closes; no clock or fabricated receipt needed.
    pub fn shutdown(&mut self) {
        self.stopping = true;
        self.flows.edit_all(|r| r.request_close(None));
        self.drop_closing_outputs();
    }
}
