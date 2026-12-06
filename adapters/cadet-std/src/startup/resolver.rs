//! Drive a broker only when the selected endpoints can require name resolution.
use super::reports::Reports;
use std::{error::Error, future};
#[cfg(feature = "program")]
use {
    gnunet_client_host::{LiveConfiguration, resolution::SharedResolution},
    gnunet_resolver_broker::{Driver, DriverEvent, broker, native_profile},
    gnunet_service_runtime::clock::RuntimeClock,
    std::sync::Arc,
};

#[cfg(feature = "program")]
const REQUEST_SLOTS: usize = 16;
#[cfg(feature = "program")]
const NAME_BYTES: usize = 256;

#[derive(Default)]
pub(super) struct Resolver {
    #[cfg(feature = "program")]
    driver: Option<Driver<REQUEST_SLOTS, NAME_BYTES>>,
}

impl Resolver {
    #[cfg(feature = "program")]
    pub(super) fn program(
        config: LiveConfiguration,
        clock: Arc<dyn RuntimeClock>,
    ) -> Result<(Self, SharedResolution), Box<dyn Error>> {
        let (context, driver) = broker(config, Default::default(), native_profile()?, clock)?;
        Ok((
            Self {
                driver: Some(driver),
            },
            context.resolution_context(),
        ))
    }

    pub(super) async fn drive_waiting(&mut self, reports: &Reports) -> Result<(), Box<dyn Error>> {
        #[cfg(feature = "program")]
        if let Some(driver) = &mut self.driver {
            driver
                .drive_waiting(None, |event| report_event(reports, event))
                .await?;
            return Ok(());
        }
        let _ = (self, reports);
        future::pending().await
    }

    pub(super) fn diagnose(&mut self, reports: &Reports) {
        #[cfg(feature = "program")]
        if let Some(driver) = &mut self.driver {
            if let Some(error) = driver.take_io_error() {
                reports.warning(
                    "cadet.resolver.io",
                    format_args!("cadet resolver native IO: {error}"),
                );
            }
            if let Some(error) = driver.take_connect_error() {
                reports.warning(
                    "cadet.resolver.endpoint",
                    format_args!("cadet resolver endpoint: {error}"),
                );
            }
        }
        let _ = (self, reports);
    }

    pub(super) fn close(&mut self) -> Result<(), Box<dyn Error>> {
        #[cfg(feature = "program")]
        if let Some(driver) = &mut self.driver {
            driver.disconnect()?;
        }
        let _ = self;
        Ok(())
    }
}

#[cfg(feature = "program")]
fn report_event(reports: &Reports, event: DriverEvent) {
    match event {
        DriverEvent::Lost { .. } | DriverEvent::Unavailable | DriverEvent::SocketRetry { .. } => {
            reports.warning(
                "cadet.resolver.failed",
                format_args!("cadet resolver: {event:?}"),
            );
        }
        _ => reports.debug(
            "cadet.resolver.activity",
            format_args!("cadet resolver: {event:?}"),
        ),
    }
}
