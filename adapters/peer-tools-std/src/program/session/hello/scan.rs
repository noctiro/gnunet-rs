//! Original PEERSTORE iteration, record validation and bounded cancellation.
use super::super::{
    ADDRESS_BYTES, Bounds, Failure, Instant, Output, Owners, Resolver, RuntimeClock, STOP_GRACE,
    Settings, Signals, Wake, buffer, choose, diagnostic, hello_limits, output, print_ps, ps,
};
use gnunet_hello::Hello;
use gnunet_program_host::diagnostics::{absolute_time, peer_short};
use gnunet_wire::official::peerstore::{HELLO_KEY, HELLO_SUBSYSTEM};
use std::sync::Arc;
async fn cancel_scan<'id>(
    client: &mut ps::Client<'id>,
    operation: ps::Operation<'id>,
    resolver: &mut Resolver,
    hard: Option<Instant>,
) -> Result<(), Failure> {
    let reports = resolver.reports.clone();
    let cancel = client.cancel(operation)?;
    diagnostic(
        &reports,
        format_args!(
            "actual original iterator cancellation={cancel:?}; STOP has no processing ACK"
        ),
    );
    let now = Instant::now();
    let until = Some(
        hard.map_or(now, |hard| now.min(hard))
            .checked_add(STOP_GRACE)
            .ok_or("HELLO iterator retirement deadline overflow")?,
    );
    let mut first = false;
    loop {
        if !client.live(operation) && client.pending() == 0 {
            return Ok(());
        }
        match choose(client.drive(until), resolver, None, until, first).await? {
            Wake::Provider(event) => {
                let event = event?;
                print_ps(&reports, &event);
                if matches!(event, ps::Progress::Completed { operation: original, .. }
                    if original == operation)
                {
                    return Ok(());
                }
            }
            Wake::Resolver | Wake::Signal => {}
            Wake::Deadline => {
                return Err("original PEERSTORE STOP/suffix did not retire within grace".into());
            }
        }
        first = !first;
    }
}
fn listing(hello: Hello<'_>) -> Result<Vec<u8>, Failure> {
    let peer = peer_short(Some(hello.peer().as_bytes()));
    let expiration = absolute_time(hello.expiration())?;
    let prefix = b"' (expires: ";
    let suffix = b"):\n";
    let header_len = 1 + peer.len() + prefix.len() + expiration.len() + suffix.len();
    // Each address byte may expand to four bytes. Its NUL accounts for "|- " and a newline.
    let capacity = hello
        .address_bytes()
        .len()
        .checked_mul(4)
        .and_then(|n| n.checked_add(header_len))
        .ok_or("public HELLO listing bound overflow")?;
    let mut text = Vec::new();
    text.try_reserve_exact(capacity)?;
    text.push(b'`');
    text.extend_from_slice(&peer);
    text.extend_from_slice(prefix);
    text.extend_from_slice(&expiration);
    text.extend_from_slice(suffix);
    for address in hello.addresses() {
        text.extend_from_slice(b"|- ");
        for byte in address.as_bytes() {
            if byte.is_ascii_graphic() || *byte == b' ' {
                text.push(*byte);
            } else {
                text.extend(std::ascii::escape_default(*byte));
            }
        }
        text.push(b'\n');
    }
    Ok(text)
}
pub(crate) async fn dump<'id>(
    owners: &mut Owners<ps::Client<'id>>,
    signals: &mut Signals,
    stdout: &mut Output,
    clock: &Arc<dyn RuntimeClock>,
    settings: &Settings,
    bounds: Option<Bounds>,
) -> Result<(), Failure> {
    let reports = owners.resolver.reports.clone();
    let until = bounds.map(Bounds::hard);
    let operation = owners.client.iterate(
        ps::Filter {
            peer: None,
            subsystem: Some(HELLO_SUBSYSTEM),
            key: Some(HELLO_KEY),
        },
        bounds.map(Bounds::expires),
    )?;
    let mut scratch = buffer(ADDRESS_BYTES)?;
    let mut first = false;
    let mut records = 0u64;
    let mut epoch = None;
    loop {
        let client = &mut owners.client;
        let event = match choose(
            client.drive(until),
            &mut owners.resolver,
            Some(signals),
            until,
            first,
        )
        .await?
        {
            Wake::Provider(event) => event?,
            Wake::Resolver => {
                first = !first;
                continue;
            }
            wake @ (Wake::Signal | Wake::Deadline) => {
                cancel_scan(client, operation, &mut owners.resolver, until).await?;
                let cause = if matches!(wake, Wake::Signal) {
                    "canceled"
                } else {
                    "timed out"
                };
                return Err(format!(
                    "HELLO enumeration {cause} after {records} records without END"
                )
                .into());
            }
        };
        first = !first;
        print_ps(&reports, &event);
        match event {
            ps::Progress::Connected(source) => {
                if epoch.is_some_and(|old| old != source) {
                    return Err("HELLO iterator changed original physical source".into());
                }
                epoch = Some(source);
            }
            ps::Progress::Record(observation) => {
                if observation.operation() != operation
                    || epoch.is_some_and(|old| old != observation.epoch())
                {
                    return Err("HELLO original iterator/source mismatch".into());
                }
                epoch = Some(observation.epoch());
                let record = observation.record()?.record;
                if record.subsystem != Some(HELLO_SUBSYSTEM) || record.key != Some(HELLO_KEY) {
                    return Err("HELLO record selector mismatch".into());
                }
                let now = clock.sample()?.now;
                match Hello::parse_message(record.value, None, &mut scratch, hello_limits())
                    .and_then(|hello| {
                        if hello.peer().as_bytes() != &record.peer {
                            return Err(gnunet_types::Error::Authentication);
                        }
                        let checked = hello.verify_at(settings.profile.hello(), now)?;
                        Ok((hello, checked.coverage()))
                    }) {
                    Ok((hello, coverage)) => {
                        diagnostic(
                            &reports,
                            format_args!("HELLO signature coverage: {coverage:?}"),
                        );
                        let bytes = listing(hello)?;
                        output(stdout, &bytes, &mut owners.resolver, signals, until).await?;
                        records = records.saturating_add(1);
                    }
                    Err(reason) => diagnostic(
                        &reports,
                        format_args!("invalid/expired public HELLO record skipped: {reason}"),
                    ),
                }
                let client = &mut owners.client;
                if client.credit(operation)? == 0 {
                    client.next(operation, 1)?;
                }
            }
            ps::Progress::Completed {
                operation: original,
                outcome,
                ..
            } if original == operation => {
                diagnostic(
                    &reports,
                    format_args!("actual HELLO iterator terminal={outcome:?} listed={records}"),
                );
                return if matches!(outcome, ps::Outcome::IterationEnd(1)) {
                    Ok(())
                } else {
                    Err(format!("HELLO enumeration interrupted with original{outcome:?}").into())
                };
            }
            ps::Progress::Lost { .. } => return Err(format!(
                "original HELLO iteration source lost after{records} records; no snapshot replay"
            )
            .into()),
            ps::Progress::Closed => {
                return Err("HELLO iteration closed without original END".into());
            }
            _ => {}
        }
    }
}
