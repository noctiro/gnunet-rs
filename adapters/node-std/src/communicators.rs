//! Select and supervise the node's peer-facing communicators.
mod quic;
mod runtime;
#[cfg(test)]
mod tests;
#[cfg(unix)]
pub(crate) mod unix;

use crate::{IpBindings, QuicBindings};
use gnunet_config::Configuration;
use gnunet_quic_communicator_host::{Profile, embedded::Configured as QuicConfigured};
use gnunet_tcp_communicator_runtime::startup::LocalIngress as TcpIngress;
use gnunet_udp_communicator_runtime::LocalIngress as UdpIngress;
pub(crate) use runtime::Runtime;
use std::{error::Error, io, path::Path};

/// Independent communicator choices for the embedded node.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CommunicatorSelection {
    /// TCP listener and dial policy.
    pub tcp: TcpSelection,
    /// GNUnet UDP listeners.
    pub udp: IpListenerSelection,
    /// Raw QUIC listeners.
    pub quic: IpListenerSelection<QuicBindings>,
    /// HTTP/3 listeners.
    pub http3: IpListenerSelection<QuicBindings>,
    /// Local Unix datagram communicator.
    pub unix: UnixSelection,
}

/// TCP can initiate connections without owning a listener.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TcpSelection {
    /// Do not run the communicator.
    Disabled,
    /// Run when a listener is configured.
    #[default]
    Configured,
    /// Run with these required native listeners.
    Explicit(IpBindings),
    /// Run without opening a TCP listener.
    OutboundOnly,
}

/// Listener selection for an Internet datagram communicator.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum IpListenerSelection<B = IpBindings> {
    /// Do not run the communicator.
    Disabled,
    /// Run when its configuration selects listeners.
    #[default]
    Configured,
    /// Run with these required native listeners.
    Explicit(B),
}

/// Select the local Unix datagram communicator.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum UnixSelection {
    /// Do not run the communicator.
    Disabled,
    /// Run when a socket inside the private IPC directory is configured.
    #[default]
    Configured,
}

pub(crate) struct Prepared {
    pub(crate) tcp: Option<TcpIngress>,
    pub(crate) udp: Option<UdpIngress>,
    pub(crate) quic: Option<QuicConfigured>,
    pub(crate) http3: Option<QuicConfigured>,
    #[cfg(unix)]
    pub(crate) unix: Option<unix::Configured>,
}

impl CommunicatorSelection {
    /// Select only the TCP communicator, without a TCP listener. Independent
    /// networking such as direct IP DHT keeps its own configuration.
    #[must_use]
    pub const fn outbound_tcp_only() -> Self {
        Self {
            tcp: TcpSelection::OutboundOnly,
            udp: IpListenerSelection::Disabled,
            quic: IpListenerSelection::Disabled,
            http3: IpListenerSelection::Disabled,
            unix: UnixSelection::Disabled,
        }
    }

    pub(crate) fn prepare(
        self,
        config: &mut Configuration,
        ipc: &Path,
        services: impl Iterator<Item = &'static str>,
    ) -> Result<Prepared, Box<dyn Error>> {
        let tcp = match self.tcp {
            TcpSelection::Disabled => None,
            TcpSelection::Configured => TcpIngress::if_configured(config),
            TcpSelection::Explicit(bindings) => Some(TcpIngress::Explicit(bindings)),
            TcpSelection::OutboundOnly => Some(TcpIngress::OutboundOnly),
        };
        let udp = match self.udp {
            IpListenerSelection::Disabled => None,
            IpListenerSelection::Configured => UdpIngress::if_configured(config),
            IpListenerSelection::Explicit(bindings) => Some(UdpIngress::Explicit(bindings)),
        };
        let quic = quic::prepare(config, Profile::Raw, self.quic)?;
        let http3 = quic::prepare(config, Profile::Http3, self.http3)?;
        #[cfg(unix)]
        let unix = match self.unix {
            UnixSelection::Disabled => None,
            UnixSelection::Configured => unix::read(config, ipc, services)?,
        };
        #[cfg(not(unix))]
        let unix_enabled = {
            let (_ipc, _services) = (ipc, services);
            if self.unix == UnixSelection::Configured
                && config.get(b"communicator-unix", b"UNIXPATH").is_some()
            {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "the UNIX communicator requires native AF_UNIX datagrams",
                )
                .into());
            }
            false
        };
        #[cfg(unix)]
        let unix_enabled = unix.is_some();

        if tcp.is_none() && udp.is_none() && quic.is_none() && http3.is_none() && !unix_enabled {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "select at least one peer communicator",
            )
            .into());
        }
        if tcp.is_some() {
            config.set_value(b"communicator-tcp", b"USERNAME", None)?;
        }
        if udp.is_some() {
            config.set_value(b"communicator-udp", b"USERNAME", None)?;
        }
        Ok(Prepared {
            tcp,
            udp,
            quic,
            http3,
            #[cfg(unix)]
            unix,
        })
    }
}
