use crate::{GnBytes, GnNodeOptions};
use gnunet_config::Configuration;
use gnunet_node_host::{
    CommunicatorSelection, IpBindings, IpListenerSelection, MachineInputs, Node, Paths,
    ResolverInputs, Settings, TcpSelection, Timing, Upstreams, VpnProvider,
};
use gnunet_service_runtime::network::SocketPolicy;
use std::{
    error::Error,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    str::FromStr,
    time::Duration,
};

pub(crate) const MAX_PATH: usize = 4096;
pub(crate) const PEERS_LISTENING: u32 = 1;
pub(crate) const PEERS_OUTBOUND_TCP: u32 = 2;
const MAX_ADDRESS: usize = 128;
const MAX_DNS_TEXT: usize = 4096;

enum PeerMode {
    Listening {
        tcp: Option<IpBindings>,
        udp: Option<IpBindings>,
    },
    OutboundTcp,
}

impl PeerMode {
    fn communicators(
        self,
        config: &Configuration,
    ) -> Result<CommunicatorSelection, Box<dyn Error>> {
        match self {
            Self::Listening { tcp, udp } => Ok(CommunicatorSelection {
                tcp: tcp.map_or(TcpSelection::Configured, TcpSelection::Explicit),
                udp: udp.map_or(
                    IpListenerSelection::Configured,
                    IpListenerSelection::Explicit,
                ),
                ..CommunicatorSelection::default()
            }),
            Self::OutboundTcp => {
                // DHTU can bind independently of the communicator selection.
                if config.get_optional_yesno(b"dhtu-ip", b"ENABLED")? == Some(true) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "outbound TCP mode requires direct-IP DHTU to be disabled",
                    )
                    .into());
                }
                Ok(CommunicatorSelection::outbound_tcp_only())
            }
        }
    }
}

pub(crate) struct Options {
    paths: Paths,
    config_file: Option<PathBuf>,
    bootstrap_data_dir: Option<PathBuf>,
    peer_mode: PeerMode,
    vpn: Option<Box<dyn VpnProvider + Send>>,
    socket_policy: SocketPolicy,
    resolver: MachineInputs,
    timing: Timing,
}

impl Options {
    #[expect(
        unsafe_code,
        reason = "SDK copies only caller-provided readable UTF-8 ranges"
    )]
    pub(crate) unsafe fn read(raw: &GnNodeOptions) -> Option<Self> {
        let peer_mode = match raw.peer_mode {
            PEERS_LISTENING => {
                // SAFETY: the ABI caller lends the nonempty bind ranges.
                let (tcp, udp4, udp6) = unsafe {
                    (
                        raw.tcp_bind.text(MAX_ADDRESS)?,
                        raw.udp4_bind.text(MAX_ADDRESS)?,
                        raw.udp6_bind.text(MAX_ADDRESS)?,
                    )
                };
                let tcp = optional_bind::<SocketAddr>(tcp)?
                    .map(IpBindings::try_from)
                    .transpose()
                    .ok()?;
                let udp = match (optional_bind(udp4)?, optional_bind(udp6)?) {
                    (None, None) => None,
                    (ipv4, ipv6) => Some(IpBindings::new(ipv4, ipv6).ok()?),
                };
                PeerMode::Listening { tcp, udp }
            }
            PEERS_OUTBOUND_TCP
                if raw.tcp_bind.len == 0 && raw.udp4_bind.len == 0 && raw.udp6_bind.len == 0 =>
            {
                PeerMode::OutboundTcp
            }
            _ => return None,
        };
        // SAFETY: the ABI caller lends every nonempty range through this call.
        let (state, ipc, config, bootstrap, dns) = unsafe {
            (
                raw.state_dir.text(MAX_PATH)?,
                raw.ipc_dir.text(MAX_PATH)?,
                raw.config_file.text(MAX_PATH)?,
                raw.bootstrap_data_dir.text(MAX_PATH)?,
                raw.dns_servers.text(MAX_DNS_TEXT)?,
            )
        };
        let paths = Paths {
            state: path(state)?,
            ipc: path(ipc)?,
        };
        let config_file = if config.is_empty() {
            None
        } else {
            Some(path(config)?)
        };
        let bootstrap_data_dir = if bootstrap.is_empty() {
            None
        } else {
            Some(path(bootstrap)?)
        };
        let timing = Timing::start(
            Duration::from_millis(raw.startup_timeout_ms.into()),
            Duration::from_millis(raw.drain_timeout_ms.into()),
        )
        .ok()?;
        Some(Self {
            paths,
            config_file,
            bootstrap_data_dir,
            peer_mode,
            vpn: None,
            socket_policy: SocketPolicy::default(),
            resolver: MachineInputs {
                dns_endpoints: parse_dns(dns)?.into_endpoints(),
                ..MachineInputs::default()
            },
            timing,
        })
    }

    pub(crate) fn with_vpn(
        mut self,
        vpn: Box<dyn VpnProvider + Send>,
        socket_policy: SocketPolicy,
    ) -> Self {
        self.vpn = Some(vpn);
        self.socket_policy = socket_policy;
        self
    }

    pub(crate) fn prepare(self) -> Result<Node, Box<dyn Error>> {
        let mut config = Configuration::default();
        if let Some(path) = &self.config_file {
            config.load_explicit(None, Some(path))?;
        }
        let communicators = self.peer_mode.communicators(&config)?;
        Node::new(Settings {
            config,
            bootstrap_data_dir: self.bootstrap_data_dir,
            paths: self.paths,
            communicators,
            vpn: self.vpn,
            socket_policy: self.socket_policy,
            resolver: ResolverInputs::Datagram(self.resolver),
            nat_reversal: Default::default(),
            timing: self.timing,
        })
    }
}

fn optional_bind<T: FromStr>(text: &str) -> Option<Option<T>> {
    (!text.is_empty()).then(|| text.parse()).transpose().ok()
}

impl GnBytes {
    #[expect(unsafe_code, reason = "The caller lends one bounded UTF-8 input range")]
    pub(crate) unsafe fn dns_upstreams(self) -> Option<Upstreams> {
        // SAFETY: the ABI caller lends the bytes through decoding and copying.
        parse_dns(unsafe { self.text(MAX_DNS_TEXT)? })
    }

    #[expect(
        unsafe_code,
        reason = "C range is borrowed only for input decoding after bounds checks"
    )]
    pub(crate) unsafe fn text(&self, maximum: usize) -> Option<&str> {
        if self.len == 0 {
            return Some("");
        }
        if self.len > maximum || self.data.is_null() {
            return None;
        }
        // SAFETY: the caller supplies a readable buffer with the stated extent.
        let bytes = unsafe { std::slice::from_raw_parts(self.data, self.len) };
        if bytes.contains(&0) {
            return None;
        }
        std::str::from_utf8(bytes).ok()
    }
}

pub(crate) fn path(text: &str) -> Option<PathBuf> {
    let path = PathBuf::from(text);
    (path.is_absolute() && !text.contains('$')).then_some(path)
}

fn parse_dns(text: &str) -> Option<Upstreams> {
    let mut endpoints =
        [SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0); Upstreams::MAX_ENDPOINTS];
    let mut count = 0;
    for value in text.split_ascii_whitespace() {
        *endpoints.get_mut(count)? = if let Ok(ip) = value.parse::<IpAddr>() {
            SocketAddr::new(ip, 53)
        } else {
            value.parse::<SocketAddr>().ok()?
        };
        count += 1;
    }
    Upstreams::new(endpoints[..count].iter().copied()).ok()
}
