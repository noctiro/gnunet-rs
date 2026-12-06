//! Apple app and system-extension entry points for the GNUnet DNS service.
#![cfg(any(
    target_os = "macos",
    all(target_os = "ios", not(target_abi = "macabi")),
    target_os = "visionos"
))]
#![forbid(unsafe_code)]

use std::{io, path::Path};

pub use gnunet_apple_dns_proxy::provider as controller;
pub use gnunet_dns_service_host::{
    FlowLimits, FlowRetirement, RejectedFlow, configured::Failure, flow_relay,
};

#[cfg(all(target_os = "macos", feature = "system-extension"))]
mod system_extension;
#[cfg(all(target_os = "macos", feature = "system-extension"))]
pub use system_extension::run as run_system_extension;

/// Drive one app-extension controller on the calling thread until native retirement.
/// Supply the original installation paths and call outside a Tokio runtime.
///
/// # Errors
/// Returns an original runtime, service or retirement failure.
pub fn run_provider(
    controller: controller::Controller,
    resources: &Path,
    binaries: &Path,
) -> Result<(), Failure> {
    runtime()?.block_on(gnunet_dns_service_host::configured::serve_provider(
        controller, resources, binaries,
    ))
}

fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
}
