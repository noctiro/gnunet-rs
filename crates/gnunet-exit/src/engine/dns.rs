//! Original official DNS exit193/194. Actual DNS socket operations stay outside
//! this core; transaction IDs and all completions retain original request scope.
use super::*;
use gnunet_wire::official::{FrameParts, HEADER_LEN, MessageHeader, message_type};

mod jobs;
pub(super) use jobs::{Job as DnsJob, JobSlot as DnsSlot, Jobs as DnsJobs};

impl Engine<'_> {
    pub(super) fn dns_start(
        &mut self,
        index: PackedSlot,
        packet: &[u8],
        now: u64,
        expires: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Input, Error> {
        let r = self.record(index)?;
        if !matches!(r.route, Route::Dns) {
            return Err(Error::PermissionDenied);
        }
        if r.has_dns() {
            return Err(Error::WouldBlock);
        }
        if packet.len() < 12 || packet.len() > self.limits.dns_bytes || packet[2] & 0x80 != 0 {
            return Err(Error::Malformed);
        }
        let draws = self.limits.entropy_draws;
        let job = self.serial()?;
        let input = Input {
            owner: self.stamp.clone(),
            serial: self.serial()?,
            slot: index,
        };
        let idle = now.checked_add(self.limits.idle).ok_or(Error::Overflow)?;
        self.edit_dns(index, |r, jobs| {
            r.start_dns(jobs, packet, job, draws, entropy)?;
            r.receipt = Some(Receipt::pending(input.serial, expires));
            r.last = now;
            r.idle = idle;
            Ok(())
        })??;
        Ok(input)
    }

    fn edit_dns<R>(
        &mut self,
        slot: PackedSlot,
        edit: impl FnOnce(&mut Record, &mut DnsJobs) -> R,
    ) -> Result<R, Error> {
        self.flows.edit_dns(slot, edit).ok_or(Error::Stale)
    }

    fn dns(&self, job: &Dns) -> Result<&DnsJob, Error> {
        self.flows
            .dns(self.dns_flow_slot(job)?)
            .filter(|dns| dns.serial == job.serial)
            .ok_or(Error::Stale)
    }

    fn dns_flow_slot(&self, job: &Dns) -> Result<PackedSlot, Error> {
        if Rc::ptr_eq(&self.stamp, &job.owner) {
            Ok(job.slot)
        } else {
            Err(Error::Stale)
        }
    }
    /// Borrow the exact wire query, including the transaction ID chosen for this job.
    ///
    /// # Errors
    /// Returns `Error::Stale` for a foreign, unissued, or retired job and
    /// `Error::Closed` once cancellation begins.
    pub fn dns_query(&self, job: &Dns) -> Result<&[u8], Error> {
        let dns = self.dns(job)?;
        if dns.query_ready() {
            return Err(Error::Stale);
        }
        if dns.cancelling() {
            return Err(Error::Closed);
        }
        Ok(dns.query())
    }
    /// Actual external socket port admitted this exact immutable query. No write
    /// or response is inferred; cancelling it still requires dns_retired.
    pub fn dns_admitted(&mut self, job: &Dns) -> Result<(), Error> {
        self.flows.admit_dns(self.dns_flow_slot(job)?, job.serial)
    }
    /// Actual whole UDP query write on its original socket. Only this completion
    /// makes the original VPN processing receipt ready; no DNS reply is invented.
    pub fn dns_written(&mut self, job: &Dns) -> Result<(), Error> {
        let i = self.dns_flow_slot(job)?;
        self.edit_dns(i, |r, jobs| {
            r.dns_mut(jobs)
                .filter(|dns| dns.serial == job.serial)
                .ok_or(Error::Stale)?
                .written()?;
            if !r.closing
                && let Some(input) = &mut r.receipt
            {
                input.written();
            }
            Ok(())
        })?
    }
    /// Queue a validated response from the original resolver, restoring the client's ID.
    ///
    /// # Errors
    /// A stale job or invalid response is refused. On `Error::WouldBlock`, the
    /// engine keeps the job; the caller retries with the same response bytes.
    pub fn dns_reply(&mut self, job: &Dns, packet: &[u8], now: MonoInstant) -> Result<Flow, Error> {
        self.dns(job)?;
        let i = job.slot;
        let now = self.time(now)?;
        let r = self.record(i)?;
        let d = self.flows.dns(i).ok_or(Error::Stale)?;
        if r.closing || d.cancelling() || !d.was_written() {
            return Err(Error::Closed);
        }
        if packet.len() < 12
            || packet.len() > self.limits.dns_bytes
            || !d.matches_wire_id(packet)
            || packet[2] & 0x80 == 0
        {
            return Err(Error::Authentication);
        }
        let flow = r.handle(i, &self.stamp);
        if r.peer_closed {
            // This actual response no longer has a peer consumer. Retire only
            // its original DNS job, leaving earlier held input/forwarding debts
            // intact until the native host reports their real completion.
            self.edit_dns(i, |r, jobs| drop(r.retire_dns(jobs)))?;
            return Ok(flow);
        }
        let mut prefix = [0; HEADER_LEN + 2];
        MessageHeader::new(message_type::VPN_DNS_FROM_INTERNET, packet.len())?
            .encode(&mut prefix)?;
        prefix[HEADER_LEN..].copy_from_slice(&d.original_id());
        let frame = FrameParts::new(&prefix, &packet[2..])?;
        let idle = now.checked_add(self.limits.idle).ok_or(Error::Overflow)?;
        self.queue_peer_parts(&flow, frame)?;
        self.edit_dns(i, |r, jobs| {
            drop(r.retire_dns(jobs));
            r.last = now;
            r.idle = idle;
        })?;
        Ok(flow)
    }
    /// Actual original socket request is now closed/drained. None with no reply
    /// does not manufacture NXDOMAIN or another negative answer.
    pub fn dns_retired(&mut self, job: &Dns, failure: Option<Error>) -> Result<(), Error> {
        let i = self.dns_flow_slot(job)?;
        let d = self
            .edit_dns(i, |r, jobs| {
                r.dns(jobs).filter(|dns| dns.serial == job.serial)?;
                r.retire_dns(jobs)
            })?
            .ok_or(Error::Stale)?;
        if !d.was_written() || failure.is_some() {
            self.close_slot(i, failure.or(Some(Error::Io)));
        }
        Ok(())
    }
}
