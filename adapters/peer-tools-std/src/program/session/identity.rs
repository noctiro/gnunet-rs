//! Public observations come from the ordered PILS connection.
use super::{Failure, Instant, Output, Owners, Signals, Wake, choose, output, pils, print_pils};
use gnunet_pils::client::{Inbound, LocalKeyStatus};
use std::ops::ControlFlow::{self, Break, Continue};

pub(super) async fn next<'id>(
    owners: &mut Owners<pils::Client<'id, 2>>,
    signals: &mut Signals,
    until: Option<Instant>,
    resolver_first: &mut bool,
) -> Result<ControlFlow<&'static str, pils::Progress<'id, 2>>, Failure> {
    loop {
        let wake = choose(
            owners.client.drive(until),
            &mut owners.resolver,
            Some(signals),
            until,
            *resolver_first,
        )
        .await?;
        *resolver_first = !*resolver_first;
        match wake {
            Wake::Provider(event) => {
                let event = event?;
                print_pils(&owners.resolver.reports, &event);
                match &event {
                    pils::Progress::Closed => {
                        return Err("PILS source closed before the requested result".into());
                    }
                    pils::Progress::Inbound(Inbound::Identity { local_key, .. })
                        if *local_key != LocalKeyStatus::Disabled =>
                    {
                        return Err("public PILS command unexpectedly obtained a local key".into());
                    }
                    _ => return Ok(Continue(event)),
                }
            }
            Wake::Resolver => {}
            Wake::Signal => return Ok(Break("canceled before the requested output was available")),
            Wake::Deadline => {
                return Ok(Break(
                    "PILS result was not received before original deadline",
                ));
            }
        }
    }
}

pub(super) async fn observe(
    owners: &mut Owners<pils::Client<'_, 2>>,
    signals: &mut Signals,
    stdout: &mut Output,
    once: bool,
    until: Option<Instant>,
) -> Result<(), Failure> {
    let mut resolver_first = false;
    let mut line = [b'\n'; (32usize * 8).div_ceil(5) + 1];
    loop {
        let event = match next(owners, signals, until, &mut resolver_first).await? {
            Break(_) if !once => break,
            Break(reason) => return Err(reason.into()),
            Continue(event) => event,
        };
        if let pils::Progress::Inbound(Inbound::Identity { identity, .. }) = event {
            gnunet_types::base32::encode(identity.peer().as_bytes(), &mut line)?;
            output(stdout, &line, &mut owners.resolver, signals, until).await?;
            if once {
                break;
            }
        }
    }
    Ok(())
}
