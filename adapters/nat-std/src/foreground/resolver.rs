//! Optional Resolver drive and original cleanup for standalone NAT services.
use crate::Failure;
use gnunet_program_host::reporting::Reporter;
use std::future;
use tokio::time::Instant;

#[cfg(feature = "service")]
use {
    super::{Deferred, diagnostic},
    crate::{
        manager::Event,
        server::{Limits, Ports, ProviderPorts, Server},
        startup::ProviderSettings,
    },
    gnunet_config::Configuration,
    gnunet_resolver_broker::{Driver, LiveConfiguration},
    gnunet_service_runtime::clock::RuntimeClock,
    std::{cell::RefCell, rc::Rc, sync::Arc},
};

#[derive(Default)]
pub(super) struct Auxiliary {
    #[cfg(feature = "service")]
    resolver: Option<Resolver>,
}

impl Auxiliary {
    pub(super) fn close(&mut self) -> Option<Result<(), Failure>> {
        #[cfg(feature = "service")]
        {
            self.resolver.as_mut().map(Resolver::close)
        }
        #[cfg(not(feature = "service"))]
        {
            let _ = self;
            None
        }
    }

    pub(super) async fn drive(
        &mut self,
        until: Option<Instant>,
        reports: &Reporter,
    ) -> Result<(), Failure> {
        #[cfg(feature = "service")]
        if let Some(resolver) = &mut self.resolver {
            resolver
                .driver
                .drive_waiting(until, |event| {
                    diagnostic(reports, format_args!("NAT Resolver: {event:?}"));
                })
                .await?;
            return Ok(());
        }
        #[cfg(not(feature = "service"))]
        let _ = (self, until, reports);
        future::pending().await
    }
}

#[cfg(feature = "service")]
pub(super) fn connect(
    config: &Configuration,
    settings: ProviderSettings,
    limits: Limits,
    ports: Ports,
    clock: Arc<dyn RuntimeClock>,
    deferred: Rc<RefCell<Deferred>>,
) -> Result<(Server, Auxiliary), Failure> {
    let live = LiveConfiguration::new(config.duplicate()?);
    let (context, driver) = gnunet_resolver_broker::broker::<64, 1024>(
        live.clone(),
        settings.resolver,
        gnunet_resolver_broker::native_profile()?,
        clock,
    )?;
    let resolver = Resolver::new(driver, deferred);
    context.connect_live(live)?;
    let server = Server::new_discovery(
        config.duplicate()?,
        settings.discovery,
        settings.core,
        limits,
        ports,
        ProviderPorts {
            resolver: context.resolution_context(),
            changes: Default::default(),
            socket_policy: Default::default(),
        },
    )?;
    Ok((
        server,
        Auxiliary {
            resolver: Some(resolver),
        },
    ))
}

#[cfg(feature = "service")]
pub(super) fn observe_discovery(event: Event, reports: &Reporter) {
    match event {
        Event::Failed { job, source, error } => diagnostic(
            reports,
            format_args!("NAT job={job} source={source:?} failed: {error}"),
        ),
        Event::MappingUnknown { source, port } => diagnostic(
            reports,
            format_args!(
                "NAT source={} port={port} mapping outcome remains unknown",
                source.serial()
            ),
        ),
        #[cfg(feature = "reversal")]
        Event::Helper(event) => diagnostic(reports, format_args!("NAT helper: {event:?}")),
        #[cfg(feature = "reversal")]
        Event::ReversalDropped {
            helper,
            local,
            remote,
            error,
        } => diagnostic(
            reports,
            format_args!(
                "NAT helper={} local={local} observed {remote}; reversal dropped: {error}",
                helper.serial()
            ),
        ),
        _ => {}
    }
}

#[cfg(feature = "service")]
struct Resolver {
    driver: Driver<64, 1024>,
    deferred: Rc<RefCell<Deferred>>,
    done: bool,
}
#[cfg(feature = "service")]
impl Resolver {
    fn new(driver: Driver<64, 1024>, deferred: Rc<RefCell<Deferred>>) -> Self {
        Self {
            driver,
            deferred,
            done: false,
        }
    }
    fn close(&mut self) -> Result<(), Failure> {
        if self.done {
            return Ok(());
        }
        self.done = true;
        Ok(self.driver.disconnect()?)
    }
}
#[cfg(feature = "service")]
impl Drop for Resolver {
    fn drop(&mut self) {
        if let Err(error) = self.close() {
            self.deferred.borrow_mut().resolver = Some(error);
        }
    }
}
