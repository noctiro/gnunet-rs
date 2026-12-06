//! Common owner construction for the process and embedded SETU entry points.

#[cfg(any(unix, windows))]
mod embedded;
mod settings;

#[cfg(any(unix, windows))]
pub use embedded::{LocalEndpoints, serve_local};
pub use settings::Settings;

use crate::server::Server;
use gnunet_cadet_host::{ChannelSlot, Instance, PortSlot};
use gnunet_client_host::EndpointSource;
use std::error::Error;

type Cause = Box<dyn Error>;

/// CADET storage and checked policy for one SETU server.
pub struct Owners<'a> {
    settings: &'a Settings,
    instance: Instance,
    ports: Vec<PortSlot>,
    channels: Vec<ChannelSlot>,
}

impl<'a> Owners<'a> {
    /// Allocate the CADET slots required by the checked SETU policy.
    ///
    /// # Errors
    /// Returns a capacity error if the original slot storage cannot be reserved.
    pub fn new(settings: &'a Settings) -> Result<Self, Cause> {
        let mut ports = Vec::new();
        ports.try_reserve_exact(settings.native.ports)?;
        ports.resize_with(settings.native.ports, PortSlot::new);
        let mut channels = Vec::new();
        channels.try_reserve_exact(settings.native.channels)?;
        channels.resize_with(settings.native.channels, ChannelSlot::new);
        Ok(Self {
            settings,
            instance: Instance::new(),
            ports,
            channels,
        })
    }

    /// Construct the server using its one actual CADET client and source clock.
    /// No socket or listener is opened.
    ///
    /// # Errors
    /// Returns the original service or CADET construction failure.
    pub fn server(&mut self, source: EndpointSource) -> Result<Server<'_, '_>, Cause> {
        let cadet = gnunet_cadet_host::Client::new(
            &mut self.instance,
            source,
            &mut self.ports,
            &mut self.channels,
            self.settings.cadet,
        )?;
        let core = gnunet_setu::service::Service::new(self.settings.core, self.settings.abi)?;
        Ok(Server::new(
            core,
            cadet,
            self.settings.native,
            self.settings.options.clone(),
            self.settings.access,
        )?)
    }
}
