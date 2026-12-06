//! NAT address registration, reversal monitoring and STUN options.
use super::{Failure, nat_monitor};
use crate::{
    PortProtocol,
    cli::{
        Execution,
        command::{Command, flag, string},
    },
};
use gnunet_program_host::{getopt::Options, helpers::Target};
use std::{net::SocketAddr, path::Path};

pub(super) struct Flags {
    local: Target<Option<Vec<u8>>>,
    remote: Target<Option<Vec<u8>>>,
    stun: Target<i32>,
    probe: Target<i32>,
    watch: Target<i32>,
}
impl Command for Flags {
    const NAME: &'static [u8] = b"gnunet-nat";
    const HELP: &'static [u8] =
        b"Monitor addresses and connection reversal requests for a local GNUnet NAT registration.";
    type Action = NatOptions;

    fn register(options: &mut Options<'static>) -> Self {
        Self {
            local: string(
                options,
                b'i',
                b"in",
                b"ADDRESS",
                b"local IP address and port",
            ),
            remote: string(
                options,
                b'r',
                b"remote",
                b"ADDRESS",
                b"IPv4 endpoint for connection reversal",
            ),
            stun: flag(options, b's', b"stun", b"receive and forward STUN packets"),
            probe: flag(
                options,
                b'P',
                b"probe-stun",
                b"probe configured STUN servers and match responses",
            ),
            watch: flag(
                options,
                b'W',
                b"watch",
                b"watch for connection reversal requests",
            ),
        }
    }
    fn select(
        self,
        protocol: Result<Option<PortProtocol>, &'static str>,
        section: Option<Vec<u8>>,
        _: Option<&Path>,
    ) -> Result<Option<NatOptions>, Failure> {
        let stun = if self.probe.get()? != 0 {
            StunMode::Probe
        } else if self.stun.get()? != 0 {
            StunMode::Receive
        } else {
            StunMode::Disabled
        };
        select_nat(
            protocol?,
            endpoint(&self.local)?,
            endpoint(&self.remote)?,
            section,
            stun,
            self.watch.get()? != 0,
        )
    }
    async fn execute(action: NatOptions, ctx: Execution<'_>) -> Result<(), Failure> {
        nat_monitor(action, ctx).await
    }
}

pub(super) struct NatOptions {
    pub(super) local: SocketAddr,
    pub(super) remote: Option<SocketAddr>,
    pub(super) section: Vec<u8>,
    pub(super) protocol: PortProtocol,
    pub(super) stun: StunMode,
    pub(super) watch: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum StunMode {
    Disabled,
    Receive,
    Probe,
}

fn select_nat(
    protocol: Option<PortProtocol>,
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
    section: Option<Vec<u8>>,
    stun: StunMode,
    watch: bool,
) -> Result<Option<NatOptions>, Failure> {
    let protocol = protocol.ok_or("select --tcp or --udp")?;
    let Some(local) = local else {
        return if remote.is_some() || watch || stun != StunMode::Disabled {
            Err("--remote, --watch and STUN require a local --in address".into())
        } else {
            Ok(None)
        };
    };
    if stun != StunMode::Disabled && protocol != PortProtocol::Udp {
        return Err("STUN requires UDP".into());
    }
    if remote.is_some_and(|addr| !addr.is_ipv4() || !local.is_ipv4()) {
        return Err("reversal requires IPv4 local and remote addresses".into());
    }
    Ok(Some(NatOptions {
        local,
        remote,
        section: section.unwrap_or_else(|| b"undefined".to_vec()),
        protocol,
        stun,
        watch,
    }))
}

fn endpoint(target: &Target<Option<Vec<u8>>>) -> Result<Option<SocketAddr>, Failure> {
    target
        .take()?
        .map(|raw| Ok(str::from_utf8(&raw)?.parse()?))
        .transpose()
}
