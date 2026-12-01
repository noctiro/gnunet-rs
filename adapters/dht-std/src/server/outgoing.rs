//! Borrow only actual carrier queues and their original completion debt. A pure
//! owner's frame can enter the selected native FIFO without an interim copy.
use super::*;
use gnunet_wire::official::{FrameParts, HEADER_LEN, core::SEND_PREFIX, dht::CoreEnvelope};
use std::time::Duration;

pub(super) enum Deadline {
    Original(Targets),
    OnAdmission(Duration),
}

pub(super) fn request_available<'id>(
    core: Option<&CoreSource<'id>>,
    ip: Option<&crate::ip::Client<'id>>,
    native: NativePeer<'id>,
    frame: usize,
) -> Result<bool, Error> {
    match native {
        NativePeer::Core(peer) => {
            let length = frame.checked_add(HEADER_LEN).ok_or(Fault::Overflow)?;
            core.ok_or(Fault::Closed)?
                .client
                .request_available(peer, length, length)
                .map_err(Into::into)
        }
        NativePeer::Ip(peer) => ip
            .ok_or(Fault::Closed)?
            .request_available(peer, frame)
            .map_err(Into::into),
    }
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
    /// Successful admission owns the only native payload allocation and its
    /// completion debt. Refusal leaves the borrowed pure frame untouched.
    pub(super) fn send(
        &mut self,
        native: NativePeer<'id>,
        job: Option<(Job<'id>, JobKind)>,
        frame: FrameParts<'_>,
        deadline: Deadline,
    ) -> Result<bool, Error> {
        let frame_len = frame.encoded_len();
        if self.sends.len() == self.limit
            || !request_available(self.core.as_ref(), self.ip.as_ref(), native, frame_len)?
        {
            return Ok(false);
        }
        let targets = match deadline {
            Deadline::Original(targets) => targets,
            Deadline::OnAdmission(lifetime) => Targets::after(self.clock, lifetime)?,
        };
        targets.check(self.clock)?;
        let (id, frame_bytes) = match native {
            NativePeer::Core(peer) => {
                let length = HEADER_LEN + frame_len;
                let mut bytes = discovery::buffer(length)?;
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
                (NativeSend::Core(id), length + SEND_PREFIX)
            }
            NativePeer::Ip(peer) => {
                let id =
                    self.ip
                        .as_mut()
                        .ok_or(Fault::Closed)?
                        .send_parts(peer, frame, targets.hard)?;
                self.report.ip_admitted = self.report.ip_admitted.saturating_add(1);
                (
                    NativeSend::Ip(id),
                    frame_len + crate::ip::DATAGRAM_PREFIX_LEN,
                )
            }
        };
        self.sends.push(Send {
            id,
            peer: native,
            job: job.map(|(job, _)| job),
            bound: targets.with_alarm(),
            cancelled: false,
            retirement: None,
            payload: None,
            frame_bytes,
        });
        Ok(true)
    }
}
