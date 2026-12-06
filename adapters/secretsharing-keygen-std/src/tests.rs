//! Prepared source cases only; no native source, entropy or key is accessed.
use crate::{Error, Limits, Request};
use gnunet_types::Error as Fault;
use gnunet_wire::official::secretsharing::Generate;
fn check(value: bool) -> Result<(), Error> {
    if value {
        Ok(())
    } else {
        Err(Fault::Malformed.into())
    }
}
fn frame(threshold: u16) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![0; 120];
    Generate {
        session: &[2; 64],
        start: 10,
        deadline: 20,
        threshold,
        peers: &[3; 32],
    }
    .encode(&mut bytes)?;
    Ok(bytes)
}
#[test]
fn exact780_keeps_original_intent_and_does_not_claim_round1_done() -> Result<(), Error> {
    let request = Request::from_frame(frame(1)?, Limits::default())?;
    check(
        request.session == [2; 64]
            && request.start == 10
            && request.deadline == 20
            && request.threshold == 1,
    )
}
#[test]
fn zero_threshold_and_trailing_original_bytes_refuse_admission() -> Result<(), Error> {
    check(matches!(
        Request::from_frame(frame(0)?, Limits::default()),
        Err(Error::Protocol(Fault::InvalidInput))
    ))?;
    let mut bytes = frame(1)?;
    bytes.push(0);
    check(Request::from_frame(bytes, Limits::default()).is_err())
}

#[test]
fn commitment_round_binds_the_configured_peer_and_releases_its_key_on_cancel() -> Result<(), Error>
{
    use crate::{Bounds, Round1, Sources};
    use gnunet_client_host::EndpointSource;
    use gnunet_eddsa::EddsaPrivateKey;
    use gnunet_service_runtime::clock::SystemClock;
    use std::{sync::Arc, time::Duration};

    let signer = Arc::new(EddsaPrivateKey::from_seed([29; 32]));
    let peer = signer.public_key();
    let lease = Arc::downgrade(&signer);
    let clock = Arc::new(SystemClock);
    let bounds = Bounds::after(clock.as_ref(), Duration::from_secs(30))?;
    let endpoint = EndpointSource::unix_with_clock("unused-consensus.sock".into(), clock);
    let sources = Sources::new(signer, endpoint)?;
    let limits = Limits {
        peers: 1,
        ..Limits::default()
    };
    let request = Generate {
        session: &[2; 64],
        start: bounds.expires() - 1_000_000,
        deadline: bounds.expires(),
        threshold: 1,
        peers: peer.as_bytes(),
    };
    let mut frame = vec![0; request.encoded_len()?];
    request.encode(&mut frame)?;
    let mut round = Round1::new(sources, Request::from_frame(frame, limits)?, limits, bounds)?;
    let report = round.close().ok_or(Fault::NotReady)?;
    check(report.identity == Some(*peer.as_bytes()) && lease.upgrade().is_none())?;
    check(
        report.cancelled
            && !report.completed
            && report.signature.is_none()
            && report.contribution.is_none(),
    )
}
