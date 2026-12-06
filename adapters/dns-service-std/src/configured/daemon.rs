//! Configured process entry with its original parent and native stop sources.
use super::{Failure, foreground, settings};
use gnunet_config::Configuration;
use gnunet_program_host::{reporting::Reporter, shared_clock::SharedClock};
use gnunet_service_runtime::{BoundListeners, credentials::UnixAccess};
use gnunet_service_startup::{ControlReceiver, StopSignals};
use std::future::Future;

/// Validated DNS settings paired with the original configuration snapshot.
pub struct Service {
    configuration: Configuration,
    settings: settings::Settings,
}

impl Service {
    /// Validate settings before acquiring listener or packet source resources.
    ///
    /// # Errors
    /// Returns the invalid or unsupported configuration and resource policy.
    pub fn new(configuration: Configuration) -> Result<Self, Failure> {
        let settings = settings::Settings::read(&configuration)?;
        settings.statistics.validate()?;
        Ok(Self {
            configuration,
            settings,
        })
    }

    /// Original snapshot for native identity and listener preparation.
    #[must_use]
    pub fn configuration(&self) -> &Configuration {
        &self.configuration
    }

    /// Configured local listener credentials for the prepared DNS endpoints.
    #[must_use]
    pub fn local_access(&self) -> UnixAccess {
        self.settings.unix
    }

    /// Drive the original sources until stop, then retire them within the configured grace.
    ///
    /// Call with the adopted listeners and original parent control, if present.
    /// The readiness future is polled only after initializing the DNS sources.
    /// Requires an entered Tokio runtime with native signal, I/O and time support.
    ///
    /// # Errors
    /// Returns the original startup or service failure and independent retirement failures.
    pub async fn run(
        self,
        bound: BoundListeners,
        clock: SharedClock,
        reports: Reporter,
        parent: Option<ControlReceiver>,
        ready: impl Future<Output = Result<(), Failure>>,
    ) -> Result<(), Failure> {
        foreground::run(
            foreground::Inputs {
                config: self.configuration,
                settings: self.settings,
                bound,
                clock,
                reports,
            },
            ready,
            StopSignals::new(parent)?,
            #[cfg(all(target_os = "macos", apple_dns_proxy))]
            None,
        )
        .await
    }
}
