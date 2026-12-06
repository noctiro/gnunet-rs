//! NAT autoconfiguration and port-test options.
use super::{Failure, auto};
use crate::{
    PortProtocol,
    cli::{
        Execution,
        command::{Command, flag},
    },
};
use gnunet_program_host::{getopt::Options, helpers::Target};
use std::path::{Path, PathBuf};

pub(super) struct Flags {
    configure: Target<i32>,
    write: Target<i32>,
}
impl Command for Flags {
    const NAME: &'static [u8] = b"gnunet-nat-auto";
    const HELP: &'static [u8] =
        b"Query NAT autoconfiguration or test the port configured in an adapter section.";
    type Action = AutoOptions;

    fn register(options: &mut Options<'static>) -> Self {
        Self {
            configure: flag(options, b'a', b"auto", b"run NAT autoconfiguration"),
            write: flag(options, b'w', b"write", b"write the proposed configuration"),
        }
    }
    fn select(
        self,
        protocol: Result<Option<PortProtocol>, &'static str>,
        section: Option<Vec<u8>>,
        filename: Option<&Path>,
    ) -> Result<Option<AutoOptions>, Failure> {
        let proposal = if self.configure.get()? == 0 {
            None
        } else if self.write.get()? != 0 {
            Some(ProposalMode::Write(filename.map(Path::to_owned)))
        } else {
            Some(ProposalMode::Preview)
        };
        select_auto(proposal, section, protocol)
    }
    async fn execute(action: AutoOptions, ctx: Execution<'_>) -> Result<(), Failure> {
        auto(action, ctx).await
    }
}

pub(super) enum ProposalMode {
    Preview,
    Write(Option<PathBuf>),
}

pub(super) struct PortTest {
    pub(super) section: Vec<u8>,
    pub(super) protocol: PortProtocol,
}

/// Option errors for a test do not discard an independent proposal.
pub(super) enum AutoOptions {
    Proposal(ProposalMode),
    Test(PortTest),
    Both(ProposalMode, Result<PortTest, &'static str>),
}

fn select_auto(
    proposal: Option<ProposalMode>,
    section: Option<Vec<u8>>,
    protocol: Result<Option<PortProtocol>, &'static str>,
) -> Result<Option<AutoOptions>, Failure> {
    // The official command starts the proposal first. With conflicting selectors
    // it then skips the port test, even if a section was supplied.
    let protocol = match protocol {
        Ok(protocol) => protocol,
        Err(error) => return Ok(Some(AutoOptions::Proposal(proposal.ok_or(error)?))),
    };
    let test = section.map(|section| {
        Ok(PortTest {
            section,
            protocol: protocol.ok_or("--section test requires --tcp or --udp")?,
        })
    });
    Ok(match (proposal, test) {
        (Some(mode), Some(test)) => Some(AutoOptions::Both(mode, test)),
        (Some(mode), None) => Some(AutoOptions::Proposal(mode)),
        (None, Some(test)) => Some(AutoOptions::Test(test?)),
        (None, None) => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflicting_protocols_skip_the_test_only_when_a_proposal_was_requested() {
        let section = || Some(b"transport".to_vec());
        let conflict = Err("TCP and UDP are mutually exclusive");
        assert!(matches!(
            select_auto(Some(ProposalMode::Preview), section(), conflict),
            Ok(Some(AutoOptions::Proposal(ProposalMode::Preview)))
        ));
        assert!(select_auto(None, section(), conflict).is_err());
        assert!(matches!(
            select_auto(Some(ProposalMode::Preview), section(), Ok(None)),
            Ok(Some(AutoOptions::Both(ProposalMode::Preview, Err(_))))
        ));
    }
}
