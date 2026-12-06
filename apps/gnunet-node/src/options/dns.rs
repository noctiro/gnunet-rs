//! Resolve one DNS policy at the foreground command boundary.
use crate::Result;
#[cfg(feature = "system-dns")]
use gnunet_node_host::SystemDns;
use gnunet_node_host::{MachineInputs, ResolverInputs, Upstreams};
use std::net::SocketAddr;

pub(super) enum Selection {
    Default,
    #[cfg(feature = "system-dns")]
    System,
    Explicit(Upstreams),
    Disabled,
}

impl Selection {
    #[cfg(feature = "system-dns")]
    pub(super) fn use_system(&mut self) -> Result<()> {
        self.set(Self::System, "--system-dns")
    }

    pub(super) fn disable(&mut self) -> Result<()> {
        self.set(Self::Disabled, "--no-dns")
    }

    fn set(&mut self, selection: Self, flag: &str) -> Result<()> {
        if !matches!(self, Self::Default) {
            return Err(format!("duplicate or conflicting {flag}").into());
        }
        *self = selection;
        Ok(())
    }

    pub(super) fn add_server(&mut self, endpoint: SocketAddr) -> Result<()> {
        match self {
            Self::Default => *self = Self::Explicit(Upstreams::new([endpoint])?),
            Self::Explicit(upstreams) => upstreams.insert(endpoint)?,
            #[cfg(feature = "system-dns")]
            Self::System => return Err("--dns-server excludes --system-dns".into()),
            Self::Disabled => return Err("--dns-server excludes --no-dns".into()),
        }
        Ok(())
    }

    pub(super) fn into_inputs(self) -> Result<ResolverInputs> {
        let endpoints = match self {
            #[cfg(feature = "system-dns")]
            Self::System => return Ok(ResolverInputs::System(system_resolver()?)),
            #[cfg(feature = "system-dns")]
            Self::Default if SystemDns::SUPPORTED => {
                return Ok(ResolverInputs::System(system_resolver()?));
            }
            Self::Explicit(upstreams) => upstreams.into_endpoints(),
            Self::Default | Self::Disabled => Vec::new(),
        };
        Ok(ResolverInputs::Datagram(MachineInputs {
            dns_endpoints: endpoints,
            ..MachineInputs::default()
        }))
    }
}

#[cfg(feature = "system-dns")]
fn system_resolver() -> std::io::Result<SystemDns> {
    #[cfg(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "freebsd"
    ))]
    {
        SystemDns::for_worker(std::env::current_exe()?)
    }
    #[cfg(not(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "freebsd"
    )))]
    {
        SystemDns::new()
    }
}
