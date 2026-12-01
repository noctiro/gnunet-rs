//! Active pinned NAT-auto production behavior: propose ENABLE_UPNP based on
//! actual available implementation, without pretending to classify reachability.
use gnunet_config::{Configuration, Entry, Installation, ProcessEnvironment, ProjectData};
use gnunet_wire::official::nat_auto::{NatType, Request, Response, Status};
use std::sync::Arc;

const NAT: &[u8] = b"NAT";
const ENABLE_UPNP: &[u8] = b"ENABLE_UPNP";
const YES: &[u8] = b"YES";

/// Actual bounded serialized proposal, not a receipt of system configuration.
#[derive(Debug)]
pub struct Proposal(Vec<u8>);

impl Proposal {
    /// Borrow the successful proposal in the official response format.
    #[must_use]
    pub fn as_response(&self) -> Response<'_> {
        Response {
            status: Status::SUCCESS,
            nat_type: NatType::UNCLASSIFIED,
            configuration_diff: &self.0,
        }
    }
}

/// Propose configuration changes using the host's built-in IGD capability.
pub struct Proposer {
    base: Configuration,
}

impl Proposer {
    /// Resolve the installation context once, without loading NAT settings.
    ///
    /// # Errors
    ///
    /// Returns an error if configuration or installation setup fails.
    pub fn new(project: Arc<ProjectData>) -> Result<Self, gnunet_config::Error> {
        let installation = Installation::discover(&project, &ProcessEnvironment)?;
        Ok(Self {
            base: Configuration::with_installation(project, installation, Default::default())?,
        })
    }

    /// Compute the official diff without applying it or testing connectivity.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid configuration or an oversized message.
    pub fn propose(&self, serialized: &[u8]) -> Result<Proposal, Box<dyn std::error::Error>> {
        Request {
            configuration: serialized,
        }
        .encoded_len()?;
        let mut original = self.base.duplicate()?;
        original.deserialize(serialized, None)?;

        let mut diff = self.base.duplicate()?;
        let entry = original.entry(NAT, ENABLE_UPNP);
        if entry.and_then(Entry::value) != Some(YES) {
            let section = original
                .section_values(NAT)
                .next()
                .map_or(NAT, |(section, _, _)| section);
            diff.set_value(section, entry.map_or(ENABLE_UPNP, Entry::key), Some(YES))?;
        }
        Ok(Proposal(diff.serialize()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn proposer() -> Result<Proposer, gnunet_config::Error> {
        let project = Arc::new(ProjectData::default());
        let installation = Installation::from_locations(&project, Path::new("gnunet"), None)?;
        Ok(Proposer {
            base: Configuration::with_installation(project, installation, Default::default())?,
        })
    }

    #[test]
    #[expect(clippy::panic_in_result_fn, reason = "assert exact configuration text")]
    fn keeps_the_original_spelling_and_emits_only_the_changed_value()
    -> Result<(), Box<dyn std::error::Error>> {
        let proposer = proposer()?;
        for (input, expected) in [
            (
                b"[paths]\nPREFIX = other\n[ignored]\nvalue = secret\n[nAt]\nenable_upnp = NO\n[NAT]\nENABLE_UPNP = yes\n".as_slice(),
                b"[nAt]\nenable_upnp = YES\n\n[PATHS]\n\n".as_slice(),
            ),
            (
                b"[nAt]\nenable_upnp = YES\n",
                b"[PATHS]\n\n",
            ),
            (
                b"[nAt]\nBINDTO = 127.0.0.1\n",
                b"[nAt]\nENABLE_UPNP = YES\n\n[PATHS]\n\n",
            ),
            (
                b"",
                b"[NAT]\nENABLE_UPNP = YES\n\n[PATHS]\n\n",
            ),
        ] {
            assert_eq!(proposer.propose(input)?.as_response().configuration_diff, expected);
        }
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "assert rejection before producing a reply"
    )]
    fn rejects_malformed_and_file_backed_input() -> Result<(), Box<dyn std::error::Error>> {
        let proposer = proposer()?;
        for input in [
            b"[NAT]\nENABLE_UPNP = NO\nmalformed\n".as_slice(),
            b"@INLINE@ config.conf\n",
        ] {
            assert!(proposer.propose(input).is_err());
        }
        Ok(())
    }
}
