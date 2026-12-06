//! Explicit foreground configuration, with no implicit service directories.
use crate::Result;
use gnunet_config::Configuration;
use gnunet_node_host::{
    CommunicatorSelection, IpBindings, IpFamilies, IpListenerSelection, NatReversal, Node, Paths,
    ResolverInputs, Settings, TcpSelection, Timing,
};
use std::{
    ffi::OsString, net::SocketAddr, num::NonZeroU16, path::PathBuf, str::FromStr, time::Duration,
};

mod dns;

pub(super) struct Options {
    paths: Paths,
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    storage_mount: Option<PathBuf>,
    config: Option<PathBuf>,
    bootstrap_data_dir: Option<PathBuf>,
    communicators: CommunicatorSelection,
    resolver: ResolverInputs,
    #[cfg(feature = "nat-reversal")]
    nat_helpers_directory: Option<PathBuf>,
    timing: Timing,
}

impl Options {
    #[cfg(windows)]
    pub(super) fn timing(&self) -> &Timing {
        &self.timing
    }

    pub(super) fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Self> {
        let mut state = None;
        let mut ipc = None;
        #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
        let mut storage_mount = None;
        let mut config = None;
        let mut bootstrap_data_dir = None;
        let mut outbound = false;
        let mut tcp4 = None;
        let mut tcp6 = None;
        let mut tcp_port = None;
        let mut udp4 = None;
        let mut udp6 = None;
        let mut startup_ms = None;
        let mut drain_ms = None;
        let mut dns = dns::Selection::Default;
        #[cfg(feature = "nat-reversal")]
        let mut nat_helpers_directory = None;
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let flag = arg.to_str().ok_or("invalid option name")?;
            let mut value = || {
                args.next()
                    .ok_or_else(|| format!("missing value for {flag}"))
            };
            match flag {
                "--state-directory" => set(&mut state, absolute(value()?, flag)?, flag)?,
                "--ipc-directory" => set(&mut ipc, absolute(value()?, flag)?, flag)?,
                #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
                "--require-storage-mount" => {
                    set(&mut storage_mount, absolute(value()?, flag)?, flag)?;
                }
                "--config" => set(&mut config, PathBuf::from(value()?), flag)?,
                "--bootstrap-data-directory" => {
                    set(&mut bootstrap_data_dir, absolute(value()?, flag)?, flag)?;
                }
                "--outbound-tcp" if !outbound => outbound = true,
                "--outbound-tcp" => return Err("duplicate --outbound-tcp".into()),
                "--tcp-bind" => match parse(value()?, flag)? {
                    SocketAddr::V4(address) => set(&mut tcp4, address, "IPv4 TCP bind")?,
                    SocketAddr::V6(address) => set(&mut tcp6, address, "IPv6 TCP bind")?,
                },
                "--tcp-dual-stack" => {
                    set(&mut tcp_port, parse::<NonZeroU16>(value()?, flag)?, flag)?
                }
                "--udp4-bind" => set(&mut udp4, parse(value()?, flag)?, flag)?,
                "--udp6-bind" => set(&mut udp6, parse(value()?, flag)?, flag)?,
                "--startup-timeout-ms" => {
                    set(&mut startup_ms, parse::<u32>(value()?, flag)?, flag)?
                }
                "--drain-timeout-ms" => set(&mut drain_ms, parse::<u32>(value()?, flag)?, flag)?,
                "--dns-server" => dns.add_server(parse(value()?, flag)?)?,
                #[cfg(feature = "system-dns")]
                "--system-dns" => dns.use_system()?,
                "--no-dns" => dns.disable()?,
                #[cfg(feature = "nat-reversal")]
                "--nat-helpers-directory" => {
                    set(&mut nat_helpers_directory, absolute(value()?, flag)?, flag)?;
                }
                _ => return Err(format!("unknown option {flag}. See --help").into()),
            }
        }
        let state = state.ok_or("--state-directory is required")?;
        let ipc = ipc.ok_or("--ipc-directory is required")?;
        if state == ipc {
            return Err("state and IPC directories must be distinct".into());
        }
        let tcp = match (tcp_port, tcp4, tcp6) {
            (Some(port), None, None) => Some(IpBindings::wildcard(port.get(), IpFamilies::Both)),
            (Some(_), _, _) => return Err("--tcp-dual-stack excludes --tcp-bind".into()),
            (None, None, None) => None,
            (None, v4, v6) => Some(IpBindings::new(v4, v6)?),
        };
        let udp = (udp4.is_some() || udp6.is_some())
            .then(|| IpBindings::new(udp4, udp6))
            .transpose()?;
        let communicators = if outbound {
            if tcp.is_some() || udp.is_some() {
                return Err("--outbound-tcp excludes all peer bind options".into());
            }
            CommunicatorSelection::outbound_tcp_only()
        } else {
            if config.is_none() && tcp.is_none() && udp.is_none() {
                return Err("select a peer bind, --config, or --outbound-tcp".into());
            }
            CommunicatorSelection {
                tcp: tcp.map_or(TcpSelection::Configured, TcpSelection::Explicit),
                udp: udp.map_or(
                    IpListenerSelection::Configured,
                    IpListenerSelection::Explicit,
                ),
                ..CommunicatorSelection::default()
            }
        };
        let resolver = dns.into_inputs()?;
        Ok(Self {
            paths: Paths { state, ipc },
            #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
            storage_mount,
            config,
            bootstrap_data_dir,
            communicators,
            resolver,
            #[cfg(feature = "nat-reversal")]
            nat_helpers_directory,
            timing: Timing::start(
                Duration::from_millis(u64::from(startup_ms.unwrap_or(30_000))),
                Duration::from_millis(u64::from(drain_ms.unwrap_or(10_000))),
            )?,
        })
    }

    pub(super) fn prepare(self) -> Result<Node> {
        let mut config = Configuration::default();
        if let Some(path) = &self.config {
            config.load_explicit(None, Some(path))?;
        }
        check_outbound_config(&self.communicators, &config)?;
        #[cfg(feature = "nat-reversal")]
        let nat_reversal = self
            .nat_helpers_directory
            .map(|directory| {
                let suffix = std::env::consts::EXE_SUFFIX;
                gnunet_node_host::NatHelperPrograms::new(
                    directory.join(format!("gnunet-helper-nat-server{suffix}")),
                    directory.join(format!("gnunet-helper-nat-client{suffix}")),
                )
            })
            .transpose()?
            .map_or(NatReversal::Disabled, NatReversal::Programs);
        #[cfg(not(feature = "nat-reversal"))]
        let nat_reversal = NatReversal::Disabled;
        let settings = Settings {
            config,
            bootstrap_data_dir: self.bootstrap_data_dir,
            paths: self.paths,
            communicators: self.communicators,
            vpn: None,
            socket_policy: Default::default(),
            resolver: self.resolver,
            nat_reversal,
            timing: self.timing,
        };
        #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
        let node = match &self.storage_mount {
            Some(mount) => Node::new_on_mount(settings, mount),
            None => Node::new(settings),
        }?;
        #[cfg(not(all(target_os = "linux", not(target_env = "ohos"))))]
        let node = Node::new(settings)?;
        node.require_separate_directories()?;
        Ok(node)
    }
}

fn check_outbound_config(
    communicators: &CommunicatorSelection,
    config: &Configuration,
) -> Result<()> {
    if matches!(communicators.tcp, TcpSelection::OutboundOnly)
        && config.get_optional_yesno(b"dhtu-ip", b"ENABLED")? == Some(true)
    {
        return Err("--outbound-tcp requires [dhtu-ip] ENABLED = NO".into());
    }
    Ok(())
}

fn absolute(value: OsString, flag: &str) -> Result<PathBuf> {
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err(format!("{flag} requires an absolute path").into());
    }
    Ok(path)
}

fn parse<T: FromStr>(value: OsString, flag: &str) -> Result<T> {
    value
        .to_str()
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| format!("invalid value for {flag}").into())
}

fn set<T>(slot: &mut Option<T>, value: T, flag: &str) -> Result<()> {
    if slot.is_some() {
        return Err(format!("duplicate or conflicting {flag}").into());
    }
    *slot = Some(value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "system-dns")]
    use gnunet_node_host::SystemDns;
    use gnunet_node_host::UnixSelection;

    fn args(extra: &[&str]) -> impl Iterator<Item = OsString> {
        let base = std::env::temp_dir();
        [
            "--state-directory".into(),
            base.join("node-test-state").into_os_string(),
            "--ipc-directory".into(),
            base.join("node-test-ipc").into_os_string(),
        ]
        .into_iter()
        .chain(extra.iter().copied().map(OsString::from))
    }

    #[test]
    fn selects_explicit_roles_and_ordered_resolvers() -> Result<()> {
        let listening = Options::parse(args(&[
            "--tcp-dual-stack",
            "4321",
            "--udp4-bind",
            "127.0.0.1:0",
            "--udp6-bind",
            "[::1]:0",
            "--dns-server",
            "192.0.2.53:5353",
            "--dns-server",
            "[fe80::1%4]:53",
            "--dns-server",
            "192.0.2.53:5353",
        ]))?;
        let CommunicatorSelection {
            tcp: TcpSelection::Explicit(tcp),
            udp: IpListenerSelection::Explicit(udp),
            ..
        } = listening.communicators
        else {
            return Err("expected a dual-stack TCP listener".into());
        };
        assert_eq!(tcp, IpBindings::wildcard(4321, IpFamilies::Both));
        assert!(
            udp.addresses()
                .eq(["127.0.0.1:0".parse()?, "[::1]:0".parse()?])
        );
        let expected = [
            "192.0.2.53:5353".parse::<SocketAddr>()?,
            "[fe80::1%4]:53".parse::<SocketAddr>()?,
        ];
        assert!(
            matches!(listening.resolver, ResolverInputs::Datagram(inputs)
            if inputs.dns_endpoints == expected)
        );
        Ok(())
    }

    #[test]
    fn outbound_tcp_disables_all_other_communicators_and_requires_no_ip_dhtu() -> Result<()> {
        let outbound = Options::parse(args(&["--outbound-tcp", "--config", "node.conf"]))?;
        assert!(matches!(
            outbound.communicators,
            CommunicatorSelection {
                tcp: TcpSelection::OutboundOnly,
                udp: IpListenerSelection::Disabled,
                quic: IpListenerSelection::Disabled,
                http3: IpListenerSelection::Disabled,
                unix: UnixSelection::Disabled,
            }
        ));
        let mut config = Configuration::default();
        check_outbound_config(&outbound.communicators, &config)?;
        config.set_value(b"dhtu-ip", b"ENABLED", Some(b"YES"))?;
        assert!(check_outbound_config(&outbound.communicators, &config).is_err());
        check_outbound_config(&CommunicatorSelection::default(), &config)?;
        Ok(())
    }

    #[test]
    fn tcp_and_udp_flags_select_either_native_family() -> Result<()> {
        for (flag, address) in [("--udp4-bind", "127.0.0.1:0"), ("--udp6-bind", "[::1]:0")] {
            let addr = address.parse::<SocketAddr>()?;
            let tcp = Options::parse(args(&["--tcp-bind", address]))?;
            assert!(matches!(
                tcp.communicators,
                CommunicatorSelection {
                    tcp: TcpSelection::Explicit(tcp), udp: IpListenerSelection::Configured, ..
                }
                    if tcp.addresses().eq([addr])
            ));
            let udp = Options::parse(args(&[flag, address]))?;
            let CommunicatorSelection {
                tcp: TcpSelection::Configured,
                udp: IpListenerSelection::Explicit(udp),
                ..
            } = udp.communicators
            else {
                return Err("expected only a UDP listener".into());
            };
            assert!(udp.addresses().eq([addr]));
        }
        let configured = Options::parse(args(&["--config", "quic.conf"]))?;
        assert!(matches!(
            configured.communicators,
            CommunicatorSelection {
                tcp: TcpSelection::Configured,
                udp: IpListenerSelection::Configured,
                quic: IpListenerSelection::Configured,
                http3: IpListenerSelection::Configured,
                unix: UnixSelection::Configured,
            }
        ));
        Ok(())
    }

    #[test]
    fn explicit_tcp_listeners_allow_one_address_per_family() -> Result<()> {
        let options = Options::parse(args(&[
            "--tcp-bind",
            "[::1]:4321",
            "--tcp-bind",
            "127.0.0.1:1234",
        ]))?;
        assert!(matches!(
            options.communicators,
            CommunicatorSelection { tcp: TcpSelection::Explicit(tcp), .. }
                if tcp.addresses().eq(["127.0.0.1:1234".parse()?, "[::1]:4321".parse()?])
        ));
        assert!(Options::parse(args(&["--tcp-bind", "[::1]:0", "--tcp-bind", "[::]:0"])).is_err());
        Ok(())
    }

    #[test]
    fn dns_options_follow_the_compiled_resolver_policy() -> Result<()> {
        let default = Options::parse(args(&["--outbound-tcp"]))?;
        let system = Options::parse(args(&["--outbound-tcp", "--system-dns"]));
        #[cfg(feature = "system-dns")]
        {
            assert_eq!(
                matches!(default.resolver, ResolverInputs::System(_)),
                SystemDns::SUPPORTED
            );
            if SystemDns::SUPPORTED {
                assert!(matches!(system?.resolver, ResolverInputs::System(_)));
            } else {
                assert!(system.is_err());
                assert!(matches!(default.resolver, ResolverInputs::Datagram(inputs)
                    if inputs.dns_endpoints.is_empty()));
            }
        }
        #[cfg(not(feature = "system-dns"))]
        {
            let error = system.err().ok_or("system DNS option was accepted")?;
            assert_eq!(error.to_string(), "unknown option --system-dns. See --help");
            assert!(matches!(default.resolver, ResolverInputs::Datagram(inputs)
                if inputs.dns_endpoints.is_empty()));
        }
        let disabled = Options::parse(args(&["--outbound-tcp", "--no-dns"]))?;
        assert!(matches!(disabled.resolver, ResolverInputs::Datagram(inputs)
            if inputs.dns_endpoints.is_empty()));
        Ok(())
    }

    #[test]
    fn nat_helper_option_matches_the_compiled_capability() -> Result<()> {
        let error = Options::parse(args(&[
            "--outbound-tcp",
            "--nat-helpers-directory",
            "relative",
        ]))
        .err()
        .ok_or("a relative helper path was accepted")?;
        let expected = if cfg!(feature = "nat-reversal") {
            "--nat-helpers-directory requires an absolute path"
        } else {
            "unknown option --nat-helpers-directory. See --help"
        };
        if error.to_string() != expected {
            return Err(error);
        }
        Ok(())
    }

    #[test]
    fn rejects_ambiguous_or_incomplete_roles_before_startup() {
        for invalid in [
            &["--outbound-tcp", "--tcp-bind", "127.0.0.1:0"][..],
            &["--outbound-tcp", "--udp6-bind", "[::1]:0"][..],
            &["--tcp-bind", "127.0.0.1:0", "--tcp-dual-stack", "4000"][..],
            &[][..],
            &[
                "--tcp-bind",
                "[::1]:0",
                "--udp6-bind",
                "[::ffff:127.0.0.1]:0",
            ][..],
            &["--outbound-tcp", "--bootstrap-data-directory", "relative"][..],
            #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
            &["--outbound-tcp", "--require-storage-mount", "relative"][..],
            #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
            &[
                "--outbound-tcp",
                "--require-storage-mount",
                "/first",
                "--require-storage-mount",
                "/second",
            ][..],
            &["--outbound-tcp", "--dns-server", "127.0.0.1:0"][..],
            &[
                "--outbound-tcp",
                "--system-dns",
                "--dns-server",
                "127.0.0.1:53",
            ][..],
            &["--outbound-tcp", "--system-dns", "--system-dns"][..],
            &["--outbound-tcp", "--no-dns", "--no-dns"][..],
            &["--outbound-tcp", "--system-dns", "--no-dns"][..],
            &["--outbound-tcp", "--no-dns", "--system-dns"][..],
            &["--outbound-tcp", "--no-dns", "--dns-server", "127.0.0.1:53"][..],
            &["--outbound-tcp", "--dns-server", "127.0.0.1:53", "--no-dns"][..],
            &["--outbound-tcp", "--startup-timeout-ms", "0"][..],
        ] {
            assert!(Options::parse(args(invalid)).is_err());
        }
    }
}
