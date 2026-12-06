//! Polling and failure retirement for the communicator's shared service streams.

use super::{Activity, Admission, Communicator, HostError, services};
use crate::{ServiceCause, ServiceFailure};
use gnunet_tcp_communicator_core::session::Time;
use gnunet_types::Error;
use std::task::{Context, Poll};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Service {
    Peerstore,
    Transport,
}

impl Communicator<'_> {
    fn service_failure(&mut self, service: Service, time: Time, cause: ServiceCause) -> HostError {
        // Keep the original cause even if retiring its stream also fails.
        match service {
            Service::Peerstore => HostError::Peerstore(ServiceFailure {
                cause,
                retirement: self.peerstore_lost(time).err(),
            }),
            Service::Transport => HostError::Transport(ServiceFailure {
                cause,
                retirement: self.transport_lost(time).err(),
            }),
        }
    }

    /// Admission can be blocked while the registered TRANSPORT stream drains.
    fn stage_transport_output(&mut self) -> Result<bool, HostError> {
        if !self.transport.online() {
            return Ok(false);
        }
        if self.admission != Admission::Open
            && let Some(wire_id) = self
                .commands
                .front()
                .filter(|request| !request.claimed)
                .map(|request| request.wire_id)
        {
            let n = services::create_result(wire_id, false, &mut self.scratch)?;
            match self.transport.enqueue(&self.scratch[..n]) {
                Ok(()) => {
                    self.commands.pop_front();
                    return Ok(true);
                }
                Err(Error::WouldBlock) => {}
                Err(error) => return Err(error.into()),
            }
        }
        if self.announce {
            match self.announce() {
                Ok(()) => return Ok(true),
                Err(HostError::Core(Error::WouldBlock)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(false)
    }

    pub(super) fn poll_service_write(
        &mut self,
        cx: &mut Context<'_>,
        time: Time,
        service: Service,
    ) -> Poll<Result<Activity, HostError>> {
        let result = match service {
            Service::Peerstore => self.peerstore.poll_tx(cx),
            Service::Transport => {
                if self.stage_transport_output()? {
                    return Poll::Ready(Ok(Activity::Admitted));
                }
                self.transport.poll_tx(cx)
            }
        };
        result.map(|result| {
            result
                .map(|()| Activity::Io)
                .map_err(|error| self.service_failure(service, time, ServiceCause::Io(error)))
        })
    }

    pub(super) fn poll_service_read(
        &mut self,
        cx: &mut Context<'_>,
        time: Time,
        service: Service,
    ) -> Poll<Result<Activity, HostError>> {
        let callback = match service {
            Service::Peerstore => self
                .dispatch_peerstore_reply(time)
                .map(|handled| handled.then_some(Activity::Callback)),
            Service::Transport => self.dispatch_transport_message(time),
        };
        match callback {
            Ok(Some(activity)) => return Poll::Ready(Ok(activity)),
            Ok(None) | Err(Error::WouldBlock) => {}
            Err(error) => {
                return Poll::Ready(Err(self.service_failure(
                    service,
                    time,
                    ServiceCause::Protocol(error),
                )));
            }
        }
        let result = match service {
            Service::Peerstore => self.peerstore.poll_rx(cx),
            Service::Transport => self.transport.poll_rx(cx),
        };
        result.map(|result| {
            result
                .map(|()| Activity::Io)
                .map_err(|cause| self.service_failure(service, time, cause))
        })
    }
}

#[cfg(test)]
mod tests;
