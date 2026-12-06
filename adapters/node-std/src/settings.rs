#[cfg(feature = "system-dns")]
use crate::SystemDns;
use crate::{CommunicatorSelection, MachineInputs, NatReversal, communicators, names};
use gnunet_config::Configuration;
use gnunet_native::{
    filesystem::{Directory, FileIdentity},
    os_bytes,
};
use gnunet_service_runtime::network::{SocketPolicy, shorten_unixpath};
use gnunet_transport_peerstore_runtime::startup::{ConfiguredLimits, IncludedHellos};
use gnunet_vpn_host::startup::{ApplicationSettings, DiscoveryEndpoint, LocalEndpoints};
use std::{
    error::Error,
    io,
    num::NonZeroU64,
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

const IPC_SERVICES: &[&str] = &[
    "pils",
    "resolver",
    names::NAMECACHE,
    names::REVOCATION,
    names::GNS,
    "transport",
    "peerstore",
    "core",
    "nat",
    "nse",
    "dht",
    "cadet",
    "setu",
];

/// Application-selected directories. Both must exist and be private to the
/// current user. The IPC path must fit the native Unix socket address layout.
pub struct Paths {
    /// Contains the peer private key and independent Rust journals.
    pub state: PathBuf,
    /// Contains the local IPC endpoints for the node and its clients.
    pub ipc: PathBuf,
}

/// Startup deadline and TRANSPORT drain budget for one native node attempt.
#[derive(Debug)]
pub struct Timing {
    pub(crate) startup_deadline: Instant,
    pub(crate) transport_drain: NonZeroU64,
}

impl Timing {
    /// Begin the startup budget before preparing the node and its host resources.
    ///
    /// # Errors
    /// Returns an error if either interval is zero or cannot be represented
    /// as a deadline or a whole-microsecond TRANSPORT grace interval.
    pub fn start(startup: Duration, transport_drain: Duration) -> io::Result<Self> {
        if startup.is_zero() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let transport_drain = u64::try_from(transport_drain.as_micros())
            .ok()
            .and_then(NonZeroU64::new)
            .ok_or(io::ErrorKind::InvalidInput)?;
        Ok(Self {
            startup_deadline: Instant::now()
                .checked_add(startup)
                .ok_or(io::ErrorKind::InvalidInput)?,
            transport_drain,
        })
    }

    /// Time left for startup, or `None` once the deadline has elapsed.
    #[must_use]
    pub fn startup_remaining(&self) -> Option<Duration> {
        self.startup_deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
    }

    /// Grace period for draining outbound TRANSPORT work.
    #[must_use]
    pub const fn transport_drain(&self) -> Duration {
        Duration::from_micros(self.transport_drain.get())
    }
}

/// DNS source for one native node's embedded Resolver.
pub enum ResolverInputs {
    /// Hosts, upstream datagrams and application-owned network updates.
    Datagram(MachineInputs),
    /// System policy with its original DNS, search and cache authority.
    /// A node that requires application socket protection must use datagrams.
    #[cfg(feature = "system-dns")]
    System(SystemDns),
}

/// Explicit inputs from an application, extension or service manager.
pub struct Settings {
    /// GNUnet service settings, including any selected resource directory.
    pub config: Configuration,
    /// Explicit application data directory containing packaged `hellos`.
    /// When supplied, it selects the startup HELLO source.
    pub bootstrap_data_dir: Option<PathBuf>,
    /// Private persistent state and local IPC directories.
    pub paths: Paths,
    /// Independent peer communicator and listener choices.
    pub communicators: CommunicatorSelection,
    /// An explicitly supplied, independently owned application packet provider.
    /// Its host ensures that upstream networking bypasses its own VPN routes.
    pub vpn: Option<Box<dyn crate::VpnProvider + Send>>,
    /// Required protection of every original peer or upstream Internet socket
    /// for a protected host, or the default operating-system routing policy.
    pub socket_policy: SocketPolicy,
    /// Original Resolver backend.
    pub resolver: ResolverInputs,
    /// Deployment-selected authority for raw NAT reversal.
    pub nat_reversal: NatReversal,
    /// Startup and transport drain budgets.
    pub timing: Timing,
}

/// Prepared configuration and namespace owners for one native node.
/// Its driver runs on the caller's Tokio reactor and takes one stop future.
pub struct Node {
    pub(crate) config: Configuration,
    pub(crate) resolver: ResolverInputs,
    pub(crate) nat_reversal: NatReversal,
    pub(crate) state: PathBuf,
    pub(crate) ipc: PathBuf,
    pub(crate) key: PathBuf,
    pub(crate) gns_endpoint: PathBuf,
    pub(crate) timing: Timing,
    pub(crate) communicators: communicators::Prepared,
    pub(crate) vpn: Option<ApplicationVpn>,
    pub(crate) socket_policy: SocketPolicy,
    pub(crate) transport: ConfiguredLimits,
    pub(crate) topology: gnunet_topology_host::Limits,
    pub(crate) setu: gnunet_setu_host::startup::Settings,
    pub(crate) included_hellos: Option<IncludedHellos>,
    state_directory: Directory,
    ipc_directory: Directory,
}

pub(crate) struct ApplicationVpn {
    pub(crate) settings: ApplicationSettings,
    pub(crate) endpoints: LocalEndpoints,
    pub(crate) provider: Box<dyn crate::VpnProvider + Send>,
}

impl Node {
    /// Qualify private directories and route the node's services to original
    /// local endpoints. The caller keeps the namespace stable through `run`.
    /// This opens directory handles without opening a peer key or starting IPC.
    pub fn new(settings: Settings) -> Result<Self, Box<dyn Error>> {
        Self::prepare(settings, &Directory::open)
    }

    /// Open both private directory owners below a required Linux mount point.
    /// The caller keeps this mount and its namespace stable through `run`.
    ///
    /// # Errors
    /// Fails before key or IPC setup if the selected mount or either original
    /// directory fails mount, namespace or access qualification.
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    pub fn new_on_mount(settings: Settings, mount: &Path) -> Result<Self, Box<dyn Error>> {
        let mount = gnunet_native::filesystem::MountPoint::open(mount)?;
        Self::prepare(settings, &|path| mount.open_directory(path))
    }

    fn prepare(
        settings: Settings,
        open_directory: &dyn Fn(&Path) -> io::Result<Directory>,
    ) -> Result<Self, Box<dyn Error>> {
        let Settings {
            mut config,
            bootstrap_data_dir,
            paths,
            communicators,
            vpn,
            socket_policy,
            resolver,
            nat_reversal,
            timing,
        } = settings;
        #[cfg(feature = "system-dns")]
        if socket_policy.is_protected() && matches!(resolver, ResolverInputs::System(_)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "system DNS cannot apply the application's socket protection",
            )
            .into());
        }
        let state_directory = private_directory(&paths.state, open_directory)?;
        let ipc_directory = private_directory(&paths.ipc, open_directory)?;

        let services = IPC_SERVICES
            .iter()
            .copied()
            .chain(vpn.is_some().then_some("vpn"));
        for name in services.clone() {
            configure_ipc(&mut config, &paths.ipc, name)?;
        }
        let key = paths.state.join("peer.key");
        set_path(&mut config, b"peer", b"PRIVATE_KEY", &key)?;
        if config.get(b"PILS", b"PROFILE").is_none() {
            config.set_value(
                b"PILS",
                b"PROFILE",
                Some(gnunet_pils::Profile::default().configuration_label()),
            )?;
        }
        let vpn = vpn
            .map(|provider| -> Result<_, Box<dyn Error>> {
                let settings = ApplicationSettings::read(&config)?;
                let discovery = if settings.uses_regex() {
                    DiscoveryEndpoint::Regex(configure_ipc(&mut config, &paths.ipc, "regex")?)
                } else {
                    DiscoveryEndpoint::Configured
                };
                Ok(ApplicationVpn {
                    settings,
                    endpoints: LocalEndpoints {
                        vpn: paths.ipc.join("vpn"),
                        cadet: paths.ipc.join("cadet"),
                        discovery,
                    },
                    provider,
                })
            })
            .transpose()?;
        let transport = ConfiguredLimits::read(&config, Default::default())?;
        let topology = gnunet_topology_host::Limits::for_node(
            &config,
            transport.identity(),
            transport.discovery(),
        )?;
        let setu = gnunet_setu_host::startup::Settings::read(&config)?;
        let included_hellos = match bootstrap_data_dir {
            Some(directory) => Some(IncludedHellos::in_data_directory(&directory, &config)?),
            None => IncludedHellos::configured(&config)?,
        };
        let communicators = communicators.prepare(
            &mut config,
            &paths.ipc,
            services.chain(
                vpn.as_ref()
                    .is_some_and(|vpn| vpn.settings.uses_regex())
                    .then_some("regex"),
            ),
        )?;
        Ok(Self {
            config,
            resolver,
            nat_reversal,
            state: paths.state,
            gns_endpoint: paths.ipc.join(names::GNS),
            ipc: paths.ipc,
            key,
            timing,
            communicators,
            vpn,
            socket_policy,
            transport,
            topology,
            setu,
            included_hellos,
            state_directory,
            ipc_directory,
        })
    }

    /// Require separate persistent state and IPC directories for a deployment.
    /// Compares the open directories, so aliases of one directory are rejected
    /// and a distinct IPC directory inside the state directory is accepted.
    pub fn require_separate_directories(&self) -> io::Result<()> {
        if FileIdentity::of(self.state_directory.as_file())?
            == FileIdentity::of(self.ipc_directory.as_file())?
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "state and IPC directories must be distinct",
            ));
        }
        Ok(())
    }

    /// Private GNS client endpoint, usable after the node announces readiness.
    #[must_use]
    pub fn gns_endpoint(&self) -> &Path {
        &self.gns_endpoint
    }

    /// Configuration that local official IPC clients use for this node.
    #[must_use]
    pub fn configuration(&self) -> &Configuration {
        &self.config
    }
}

fn configure_ipc(
    config: &mut Configuration,
    directory: &Path,
    name: &str,
) -> Result<PathBuf, Box<dyn Error>> {
    let section = name.as_bytes();
    let endpoint = directory.join(name);
    if shorten_unixpath(endpoint.as_path().into())?.as_ref() != endpoint {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "GNUnet IPC requires a shorter private socket directory",
        )
        .into());
    }
    set_path(config, section, b"UNIXPATH", &endpoint)?;
    config.set_value(section, b"PORT", None)?;
    config.set_value(section, b"USERNAME", None)?;
    config.set_value(section, b"UNIX_MATCH_GID", Some(b"NO"))?;
    config.set_value(section, b"UNIX_MATCH_UID", Some(b"YES"))?;
    Ok(endpoint)
}

fn private_directory(
    path: &Path,
    open: &dyn Fn(&Path) -> io::Result<Directory>,
) -> io::Result<Directory> {
    if !path.is_absolute()
        || path.components().any(|part| part == Component::ParentDir)
        || os_bytes::encode(path.as_os_str())
            .iter()
            .any(|byte| matches!(byte, 0 | b'$'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "absolute literal private directory required",
        ));
    }
    let owned = open(path)?;
    owned.validate_private()?;
    Ok(owned)
}

fn set_path(
    config: &mut Configuration,
    section: &[u8],
    key: &[u8],
    path: &Path,
) -> Result<(), gnunet_config::Error> {
    let bytes = os_bytes::encode(path.as_os_str());
    config.set_value(section, key, Some(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_service_runtime::{LocalListenerAccess, credentials::UnixAccess};

    #[test]
    fn generated_ipc_requires_the_owner() -> Result<(), Box<dyn Error>> {
        let mut config = Configuration::default();
        let section = b"resolver";
        config.set_value(section, b"UNIX_MATCH_UID", Some(b"NO"))?;
        config.set_value(section, b"UNIX_MATCH_GID", Some(b"YES"))?;
        let directory = Path::new(if cfg!(windows) {
            r"C:\gnunet-ipc"
        } else {
            "/gnunet-ipc"
        });

        configure_ipc(&mut config, directory, "resolver")?;

        let access = UnixAccess::from_config(&config, section)?.map(LocalListenerAccess::from);
        if access == Some(LocalListenerAccess::Owner) {
            return Ok(());
        }
        Err(format!("expected owner-only node IPC access, got {access:?}").into())
    }
}
