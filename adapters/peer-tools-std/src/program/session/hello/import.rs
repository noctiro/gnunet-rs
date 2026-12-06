//! HELLO input validation and original PEERSTORE hello_add completion.
use super::super::{
    ADDRESS_BYTES, Bounds, Failure, Output, Owners, RuntimeClock, STOP_GRACE, Settings, Signals,
    Wake, buffer, choose, diagnostic, hello_limits, input, output, print_ps, ps,
};
use gnunet_hello::Hello;
use gnunet_peerstore_client_host::hello::{AddOutcome, AddProgress, HelloAdd};
use std::sync::Arc;
pub(crate) async fn import<'id>(
    owners: &mut Owners<ps::Client<'id>>,
    signals: &mut Signals,
    stdout: &mut Output,
    clock: &Arc<dyn RuntimeClock>,
    settings: &Settings,
    bounds: Option<Bounds>,
) -> Result<(), Failure> {
    let reports = owners.resolver.reports.clone();
    let until = bounds.map(Bounds::hard);
    let raw = input(&mut owners.resolver, signals, until).await?;
    let mut scratch = buffer(ADDRESS_BYTES)?;
    let is_url = raw
        .get(..15)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"gnunet://hello/"));
    let mut canonical = buffer(0)?;
    let frame: &[u8] = if is_url {
        let mut end = raw.len();
        while end > 0 && matches!(raw[end - 1], b'\n' | b'\r') {
            end -= 1;
        }
        let hello = Hello::parse_url(&raw[..end], &mut scratch, hello_limits())?;
        canonical = buffer(hello.message_len()?)?;
        let n = hello.encode_message(&mut canonical)?;
        &canonical[..n]
    } else {
        &raw
    };
    let client = &mut owners.client;
    let mut add = HelloAdd::start(
        client,
        frame,
        &mut scratch,
        ps::hello::Options {
            profile: settings.profile.hello(),
            hello: hello_limits(),
            now: clock.sample()?.now,
            bounds,
            grace: STOP_GRACE,
        },
    )?;
    // The concrete helper retained an immutable exact-length original copy.
    // Do not hold redundant caller input/encoding slabs throughout the scan.
    drop(raw);
    drop(canonical);
    let mut first = false;
    let mut interrupted = None;
    let done = loop {
        if let Some(done) = add.take_completion() {
            break done;
        }
        let wait = if interrupted.is_some() {
            add.retirement_deadline()
        } else {
            until
        };
        let signal = interrupted.is_none().then_some(&mut *signals);
        let wake = choose(add.drive(wait), &mut owners.resolver, signal, wait, first).await?;
        match wake {
            Wake::Provider(event) => match event? {
                AddProgress::Native(event) => print_ps(&reports, &event),
                AddProgress::Finished(done) => break done,
                AddProgress::Admitted | AddProgress::WaitDeadline => {}
                AddProgress::Closed => return Err("HELLO import closed without a result".into()),
            },
            Wake::Resolver => {}
            Wake::Signal | Wake::Deadline if interrupted.is_none() => {
                interrupted = Some(if matches!(wake, Wake::Signal) {
                    "canceled"
                } else {
                    "timed out"
                });
                let cancel = add.cancel()?;
                diagnostic(
                    &reports,
                    format_args!("HELLO import cancellation: {cancel:?}"),
                );
            }
            Wake::Deadline => {
                if let Some(event) = add.close()? {
                    print_ps(&reports, &event);
                }
                return Err(
                    "HELLO import did not retire within the cancellation grace period".into(),
                );
            }
            Wake::Signal => {}
        }
        first = !first;
    };
    diagnostic(
        &reports,
        format_args!(
            "HELLO import: scan={:?} store={:?} coverage={:?} outcome={:?}",
            done.scan, done.store, done.coverage, done.outcome
        ),
    );
    if let Some(reason) = interrupted {
        return Err(format!("HELLO import {reason}; final outcome: {:?}", done.outcome).into());
    }
    match done.outcome {
        AddOutcome::StoreResult(1) | AddOutcome::ExistingNewer { .. } => {
            output(
                stdout,
                b"HELLO imported.",
                &mut owners.resolver,
                signals,
                until,
            )
            .await
        }
        other => Err(format!("HELLO import failed: {other:?}").into()),
    }
}
