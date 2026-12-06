//! Foreground termination and readiness belong to the process or extension that was started.
use crate::configured::Failure;
#[cfg(all(target_os = "macos", apple_dns_proxy))]
use std::io;
use std::task::{Context, Poll};

pub(in crate::configured) trait HostStop {
    const WRITES_READINESS: bool;
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Failure>>;
}

#[cfg(all(
    feature = "configured",
    not(any(target_os = "ios", target_os = "visionos"))
))]
impl HostStop for gnunet_service_startup::StopSignals {
    const WRITES_READINESS: bool = true;

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Failure>> {
        self.poll_stop(cx).map_err(Into::into)
    }
}

#[cfg(apple_dns_proxy)]
pub(in crate::configured) struct ProviderStop;

#[cfg(apple_dns_proxy)]
impl HostStop for ProviderStop {
    const WRITES_READINESS: bool = false;

    fn poll(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Failure>> {
        // The NetworkExtension controller delivers the owning stop callback.
        Poll::Pending
    }
}

#[cfg(all(target_os = "macos", apple_dns_proxy))]
pub(in crate::configured) struct SystemStop<F>(pub F);

#[cfg(all(target_os = "macos", apple_dns_proxy))]
impl<F: FnMut(&mut Context<'_>) -> Poll<io::Result<()>>> HostStop for SystemStop<F> {
    const WRITES_READINESS: bool = true;

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Failure>> {
        (self.0)(cx).map_err(Into::into)
    }
}
