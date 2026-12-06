//! Fair dispatch of original client, resolver and source effects.
use super::{Gateway, GatewayProgress};
use crate::{
    Error, Event,
    core::{Destination, Work},
    packet_source::{self, OutputStop, SubmissionError},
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
        let source_ready = admit && self.packets.writable();
        let mut round = self
            .server
            .engine_mut()
            .provider_round(resolver, source_ready);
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
                    if !source_ready {
                        continue;
                    }
                    let span = self
                        .requests
                        .get_mut(request)
                        .ok_or(Fault::StaleGeneration)?;
                    #[cfg(apple_dns_proxy)]
                    let native_flow = span.flow.is_some();
                    #[cfg(not(apple_dns_proxy))]
                    let native_flow = false;
                    let hard = span.hard();
                    let permit = span.take_permit().ok_or(Fault::Conflict)?;
                    match self.packets.submit(self.server.engine_mut(), hard, permit) {
                        Ok(effect) => {
                            self.server.engine_mut().queued(effect)?;
                            self.report.outputs_queued =
                                self.report.outputs_queued.saturating_add(1);
                        }
                        Err((failure, permit)) => {
                            span.restore_permit(permit)?;
                            let reason = match failure {
                                SubmissionError::Prepare(Fault::WouldBlock) => continue,
                                SubmissionError::Prepare(reason)
                                    if matches!(reason, Fault::TooLarge | Fault::Capacity)
                                        || native_flow
                                            && matches!(
                                                reason,
                                                Fault::Closed | Fault::StaleGeneration
                                            ) =>
                                {
                                    reason.into()
                                }
                                SubmissionError::Admit(Error::Protocol(Fault::WouldBlock)) => {
                                    continue;
                                }
                                SubmissionError::Admit(Error::Io(error))
                                    if error.kind() == std::io::ErrorKind::WouldBlock =>
                                {
                                    continue;
                                }
                                SubmissionError::Admit(reason)
                                    if native_flow
                                        || packet_source::route_refusal(&reason)
                                        || matches!(
                                            &reason,
                                            Error::Protocol(
                                                Fault::TooLarge | Fault::Capacity | Fault::Deadline
                                            )
                                        ) =>
                                {
                                    reason
                                }
                                SubmissionError::Prepare(reason) => return Err(reason.into()),
                                SubmissionError::Rollback(reason) => return Err(reason.into()),
                                SubmissionError::Admit(reason) => return Err(reason),
                            };
                            self.server.engine_mut().abort(request)?;
                            self.report.packet_refusals =
                                self.report.packet_refusals.saturating_add(1);
                            return Ok(Some(GatewayProgress::PacketRefused {
                                request: Some(request),
                                reason,
                            }));
                        }
                    }
                    return Ok(Some(GatewayProgress::Activity));
                }
                Work::Close(Destination::Source(source)) => {
                    if source != self.source {
                        return Err(Fault::StaleGeneration.into());
                    }
                    match self.packets.cancel_output(request)? {
                        #[cfg(dns_output_cancel)]
                        OutputStop::Requested => continue,
                        #[cfg(dns_helper_source)]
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
