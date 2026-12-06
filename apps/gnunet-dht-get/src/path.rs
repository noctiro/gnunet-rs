//! Diagnostic recipient selected by the official verbose GET command.
use gnunet_config::{Configuration, ProcessEnvironment};
use gnunet_dht::path;
use gnunet_dht_client_host::ipc::ResultMessage;
use gnunet_dht_command_host::{Cause, RouteDiagnostics};
use gnunet_eddsa::EddsaPublicKey;
use gnunet_program_host::reporting::Reporter;

pub(super) enum RouteCheck {
    Recipient(EddsaPublicKey),
    Missing(Option<Cause>),
}

impl RouteCheck {
    /// Prepare outside socket polling. Only the initial public key survives.
    pub(super) fn configured(config: &Configuration) -> Self {
        let load = || -> Result<EddsaPublicKey, Cause> {
            let file = config.get_filename(b"PEER", b"PRIVATE_KEY", &ProcessEnvironment)?;
            Ok(gnunet_pils_host::identity::read_public_key(&file)?)
        };
        match load() {
            Ok(key) => Self::Recipient(key),
            Err(cause) => Self::Missing(Some(cause)),
        }
    }

    fn warning(&mut self, result: ResultMessage<'_>) -> Option<Failure> {
        if result.put_path.is_empty() && result.get_path.is_empty() {
            return None;
        }
        let recipient = match self {
            Self::Recipient(key) => key,
            Self::Missing(error) => return error.take().map(Failure::Identity),
        };
        path::verify(
            result.payload,
            result.expiration.as_micros(),
            result.truncated_peer,
            result.put_path,
            result.get_path,
            recipient.as_bytes(),
        )
        .err()
        .map(Failure::Hop)
    }
}

impl RouteDiagnostics for RouteCheck {
    fn diagnose(&mut self, result: ResultMessage<'_>, reporter: &Reporter) {
        match self.warning(result) {
            None => {}
            Some(Failure::Identity(error)) => reporter.warning(
                "dht.route.identity",
                format_args!("Cannot verify DHT route: [PEER] PRIVATE_KEY unavailable: {error}"),
            ),
            Some(Failure::Hop(failure)) => reporter.warning(
                "dht.route.signature",
                format_args!(
                    "DHT route does not verify against the configured initial identity at hop {} (PUT then GET): {}",
                    failure.index + 1,
                    failure.reason
                ),
            ),
        }
    }
}

#[derive(Debug)]
enum Failure {
    Identity(Cause),
    Hop(path::Failure),
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_dht_client_host::ipc::RequestId;
    use gnunet_eddsa::EddsaPrivateKey;
    use gnunet_hash::hash512;
    use gnunet_types::AbsoluteTime;
    use gnunet_wire::dht::{PATH_ELEMENT_LEN, Path};

    #[test]
    fn diagnostic_requires_the_configured_recipient_and_complete_result() -> Result<(), Cause> {
        let signer = EddsaPrivateKey::from_seed([1; 32]);
        let recipient = EddsaPrivateKey::from_seed([2; 32]).public_key();
        let predecessor = [3; 32];
        let payload = b"recorded TEST block";
        let region = path::region(&hash512(payload), 42, &predecessor, recipient.as_bytes());
        let mut element = [0; PATH_ELEMENT_LEN];
        element[..64].copy_from_slice(signer.sign(path::PURPOSE, &region)?.as_bytes());
        element[64..].copy_from_slice(signer.public_key().as_bytes());
        let row = ResultMessage {
            id: RequestId([0; 8]),
            block_type: 8,
            expiration: AbsoluteTime::from_micros(42),
            key: &[0; 64],
            options: u32::from(gnunet_wire::dht::RouteOptions::TRUNCATED.bits()),
            get_path: Path::new(&element)?,
            put_path: Path::empty(),
            truncated_peer: Some(&predecessor),
            payload,
        };
        let mut check = RouteCheck::Recipient(recipient);
        assert!(check.warning(row).is_none());
        assert!(matches!(
            RouteCheck::Recipient(signer.public_key()).warning(row),
            Some(Failure::Hop(path::Failure { index: 0, .. }))
        ));
        assert!(matches!(
            check.warning(ResultMessage {
                payload: b"changed",
                ..row
            }),
            Some(Failure::Hop(_))
        ));
        let mut missing = RouteCheck::Missing(Some("no configured key".into()));
        assert!(
            missing
                .warning(ResultMessage {
                    get_path: Path::empty(),
                    ..row
                })
                .is_none()
        );
        assert!(matches!(missing.warning(row), Some(Failure::Identity(_))));
        assert!(missing.warning(row).is_none());
        Ok(())
    }
}
