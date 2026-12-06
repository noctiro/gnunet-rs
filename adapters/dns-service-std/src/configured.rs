//! Shared configured DNS lifecycle for the service command and Apple provider.

use gnunet_program_host::reporting::Reporter;
use std::error::Error;

#[cfg(all(
    feature = "configured",
    not(any(target_os = "ios", target_os = "visionos"))
))]
mod daemon;
mod foreground;
#[cfg(apple_dns_proxy)]
mod provider;
mod settings;
mod source;
mod statistics;

#[cfg(all(
    feature = "configured",
    not(any(target_os = "ios", target_os = "visionos"))
))]
pub use daemon::Service;

#[cfg(apple_dns_proxy)]
pub use provider::serve_provider;
#[cfg(all(target_os = "macos", apple_dns_proxy))]
pub use provider::serve_system_provider;

/// Original configured startup, service or retirement failure.
pub type Failure = Box<dyn Error>;

fn startup_check(reports: &Reporter) -> Result<(), Failure> {
    if reports.failed() {
        Err("DNS selected diagnostic destination failed".into())
    } else {
        Ok(())
    }
}
