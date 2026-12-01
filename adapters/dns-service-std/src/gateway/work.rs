//! Fair dispatch of original client, resolver and source effects.
use super::{Gateway, GatewayProgress};
use crate::{
    Error, Event,
    core::{Destination, Work},
    packet_source::{self, OutputStop},
};
use gnunet_types::Error as Fault;

impl<'id> Gateway<'id> {
    pub(super) fn core_work(
        &mut self,
        observe: &mut impl FnMut(Event<'id>),
        admit: bool,
    ) -> Result<Option<GatewayProgress<'id>>, Error> {
        if self.server.close_expired_callback(observe)? {
            return Ok(Some(GatewayProgress::Activity));
        }
        let resolver = admit && !self.stub.vacant_admission_blocked();
        let source = admit && self.packets.writable();
        let mut round = self.server.engine_mut().provider_round(resolver, source);
        while let Some(request) = self.server.engine().next_provider_request(&mut round) {
            let work = match self.server.engine_mut().next_work(request) {
                Ok(w) => w,
                Err(Fault::WouldBlock) => continue,
                Err(e) => return Err(e.into()),
            };
            match work {
                Work::Resolve(request) => {
                    if let Some(progress) = self.jobs.queue(
                        &mut self.stub,
                        self.server.engine_mut(),
                        request,
                        &mut self.report,
                    )? {
                        return Ok(Some(progress));
                    }
                }
                Work::Cancel(job) => {
                    self.jobs
                        .cancel(&mut self.stub, self.server.engine_mut(), job)?;
                    return Ok(Some(GatewayProgress::Activity));
                }
                Work::Source { request, source } => {
                    if source != self.source {
                        return Err(Fault::StaleGeneration.into());
                    }
                    if !self.packets.writable() {
                        continue;
                    }
                    let span = self
                        .requests
                        .get_mut(request)
                        .ok_or(Fault::StaleGeneration)?;
                    let permit = span.permit().ok_or(Fault::Conflict)?;
                    #[cfg(any(target_os = "macos", target_os = "ios"))]
                    let native_flow = span.flow.is_some();
                    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
                    let native_flow = false;
                    let (effect, frame) =
                        match self
                            .packets
                            .prepare(self.server.engine_mut(), request, permit)
                        {
                            Ok(prepared) => prepared,
                            Err(Fault::WouldBlock) => continue,
                            Err(reason)
                                if matches!(reason, Fault::TooLarge | Fault::Capacity)
                                    || (native_flow
                                        && matches!(
                                            reason,
                                            Fault::Closed | Fault::StaleGeneration
                                        )) =>
                            {
                                self.server.engine_mut().abort(request)?;
                                self.report.packet_refusals =
                                    self.report.packet_refusals.saturating_add(1);
                                return Ok(Some(GatewayProgress::PacketRefused {
                                    request: Some(request),
                                    reason: reason.into(),
                                }));
                            }
                            Err(reason) => return Err(reason.into()),
                        };
                    let hard = span.hard();
                    let permit = span.take_permit().ok_or(Fault::Conflict)?;
                    match self.packets.queue(effect, frame, hard, permit) {
                        Ok(()) => {
                            self.server.engine_mut().queued(effect)?;
                            self.report.outputs_queued =
                                self.report.outputs_queued.saturating_add(1);
                        }
                        Err((e, _, permit)) => {
                            let restored = span.restore_permit(permit);
                            self.server.engine_mut().reject_prepared(effect)?;
                            restored?;
                            if matches!(&e, Error::Protocol(Fault::WouldBlock))
                                || matches!(&e, Error::Io(error) if error.kind() == std::io::ErrorKind::WouldBlock)
                            {
                                continue;
                            }
                            if native_flow
                                || packet_source::route_refusal(&e)
                                || matches!(
                                    &e,
                                    Error::Protocol(
                                        Fault::TooLarge | Fault::Capacity | Fault::Deadline
                                    )
                                )
                            {
                                self.server.engine_mut().abort(request)?;
                                self.report.packet_refusals =
                                    self.report.packet_refusals.saturating_add(1);
                                return Ok(Some(GatewayProgress::PacketRefused {
                                    request: Some(request),
                                    reason: e,
                                }));
                            }
                            return Err(e);
                        }
                    }
                    return Ok(Some(GatewayProgress::Activity));
                }
                Work::Close(Destination::Source(source)) => {
                    if source != self.source {
                        return Err(Fault::StaleGeneration.into());
                    }
                    match self.packets.cancel_output(request)? {
                        OutputStop::Requested => continue,
                        OutputStop::SourceRequired => return Err(Fault::Deadline.into()),
                    }
                }
                Work::Close(Destination::Client(_)) | Work::Client { .. } => {
                    return Err(Fault::Conflict.into());
                }
                Work::Retire(request) => {
                    self.server.engine_mut().retire(request)?;
                    self.requests.remove(request);
                    return Ok(Some(GatewayProgress::Activity));
                }
            }
        }
        Ok(None)
    }
}
