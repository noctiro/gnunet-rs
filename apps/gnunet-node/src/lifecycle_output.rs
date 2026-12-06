//! Public lifecycle messages shared by the foreground and service entries.
use gnunet_node_host::{Exit, Ready};
use std::{
    fmt,
    io::{self, Write},
    net::SocketAddr,
};

pub(super) struct ReadyLine<'node>(pub(super) &'node Ready);

impl fmt::Display for ReadyLine<'_> {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ready = self.0;
        output.write_str("READY ")?;
        for byte in ready.peer {
            write!(output, "{byte:02x}")?;
        }
        endpoints(output, "tcp", &ready.tcp_addresses)?;
        endpoints(output, "udp", &ready.udp_addresses)?;
        for (owner, addresses) in [
            ("quic", &ready.quic_addresses),
            ("http3", &ready.http3_addresses),
        ] {
            if !addresses.is_empty() {
                endpoints(output, owner, addresses)?;
            }
        }
        if let Some(mtu) = ready.unix_mtu {
            write!(output, " unix_mtu={mtu}")?;
        }
        Ok(())
    }
}

fn endpoints(output: &mut fmt::Formatter<'_>, owner: &str, addrs: &[SocketAddr]) -> fmt::Result {
    if let Some((first, others)) = addrs.split_first() {
        write!(output, " {owner}={first}")?;
        for address in others {
            write!(output, ",{address}")?;
        }
        Ok(())
    } else {
        write!(output, " {owner}=none")
    }
}

pub(super) const fn stopped(exit: &Exit) -> &'static str {
    match exit {
        Exit::BeforeReady => "STOPPED before-ready",
        Exit::AfterReady(_) => "STOPPED",
    }
}

pub(super) fn write(message: impl fmt::Display) -> io::Result<()> {
    let mut output = io::stdout().lock();
    writeln!(output, "{message}")?;
    output.flush()
}
