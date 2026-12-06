use super::*;
use std::{
    cell::Cell,
    future::{pending, ready},
    task::Waker,
};

struct PendingTest<'a>(&'a Cell<bool>);

impl Drop for PendingTest<'_> {
    fn drop(&mut self) {
        self.0.set(true);
    }
}

#[test]
fn proposal_cannot_start_io_after_its_original_native_deadline() -> Result<(), Failure> {
    let instance = Instance::new();
    let source = client::EndpointSource::unix("unused-nat-auto.sock".into());
    let until = source.clock().sample()?.now.as_micros() + 60_000_000;
    let bounds = Bounds::from_targets(
        gnunet_types::AbsoluteTime::from_micros(until),
        tokio::time::Instant::now(),
    )?;
    let query = AutoQuery::new(
        &instance,
        source,
        b"[nat]\nENABLE_UPNP = NO\n",
        Deadlines {
            send_until: until,
            first_input_until: None,
            until,
        },
        Default::default(),
    )?;
    let mut result = pin!(receive_proposal(query, bounds));
    let Poll::Ready(Err(error)) = result
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    else {
        return Err("query continued past its original native deadline".into());
    };
    assert_eq!(
        error.downcast_ref::<BoundsError>(),
        Some(&BoundsError::Deadline)
    );
    Ok(())
}

#[test]
fn write_without_nat_changes_needs_no_destination() -> Result<(), Failure> {
    let mut config = Configuration::new(Default::default());
    config.set_value(b"nat", b"ENABLE_UPNP", Some(b"YES"))?;
    let response = client::auto_ipc::Response {
        status: client::auto_ipc::Status::SUCCESS,
        nat_type: client::auto_ipc::NatType::UNCLASSIFIED,
        configuration_diff: b"[unrelated]\nKEEP = YES\n",
    };
    let reports = reporter()?;
    let mut stdout = Vec::new();
    let mut show = |response| {
        proposal::show(
            &config,
            ProposalMode::Write(None),
            response,
            &reports,
            &mut stdout,
        )
    };
    show(response)?;
    show(client::auto_ipc::Response {
        configuration_diff: b"[NAT]\nenable_upnp = YES\n",
        ..response
    })?;
    let changed = client::auto_ipc::Response {
        configuration_diff: b"[nat]\nENABLE_UPNP = NO\n",
        ..response
    };
    let Err(error) = show(changed) else {
        return Err("a nonempty NAT write needs a destination".into());
    };
    assert_eq!(
        error.to_string(),
        "no selected configuration filename for --write"
    );
    assert_eq!(stdout, b"enable_upnp: YES\nENABLE_UPNP: NO\n");
    Ok(())
}

fn reporter() -> Result<Reporter, Failure> {
    use gnunet_program_host::{logging::Logger, shared_clock::SharedClock};
    Ok(Reporter::new(
        Logger::new(b"gnunet-nat-auto", 1, false)?,
        SharedClock::native(1)?,
    ))
}

#[test]
fn proposal_outputs_original_bytes_and_translates_only_known_statuses() -> Result<(), Failure> {
    use client::auto_ipc::{NatType, Status};
    use gnunet_program_host::locale::{Translations, disabled};
    struct Catalog;
    impl Translations for Catalog {
        fn gettext(&self, domain: Option<&[u8]>, msg: &[u8]) -> io::Result<Vec<u8>> {
            match (domain, msg) {
                (Some(b"gnunet"), b"Operation Successful") => Ok(b"ok%".to_vec()),
                _ => Err(io::Error::other("unexpected translated message")),
            }
        }
        fn ngettext(&self, _: Option<&[u8]>, _: &[u8], _: &[u8], _: u64) -> io::Result<Vec<u8>> {
            Err(io::Error::other("unexpected plural message"))
        }
    }
    if proposal::status_line(&Catalog, Status::SUCCESS, NatType::NO_NAT)?
        != b"NAT status: ok%/NO NAT\n"
        || proposal::status_line(&Catalog, Status(-1), NatType(-1))?
            != b"NAT status: unknown status code/NAT unknown, type 4294967295\n"
    {
        return Err("status, type or catalog domain changed".into());
    }
    let mut stdout = Vec::new();
    write_success(disabled().as_ref(), &mut stdout)?;
    assert_eq!(stdout, b"NAT test result: Operation Successful\n");
    stdout.clear();
    write_success(&Catalog, &mut stdout)?;
    assert_eq!(stdout, b"NAT test result: ok%\n");
    let config = Configuration::new(Default::default());
    stdout.clear();
    proposal::show(
        &config,
        ProposalMode::Preview,
        client::auto_ipc::Response {
            status: Status::SUCCESS,
            nat_type: NatType::UNCLASSIFIED,
            configuration_diff: b"[other]\nkeep = private\n[nat]\nX = 50%\xff\n",
        },
        &reporter()?,
        &mut stdout,
    )?;
    if stdout != b"X: 50%\xff\n" {
        return Err("proposal added diagnostics or changed original option bytes".into());
    }
    Ok(())
}

#[test]
fn stop_drops_pending_test_and_preserves_proposal_failure() -> Result<(), Failure> {
    let stopped = Cell::new(false);
    let dropped = Cell::new(false);
    let test = async {
        let _original = PendingTest(&dropped);
        pending().await
    };
    let mut actions = pin!(drive_actions(
        Some(ready(Err("rejected proposal".into()))),
        Some(test),
        |_| if stopped.get() {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        },
    ));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(actions.as_mut().poll(&mut cx).is_pending());
    assert!(!dropped.get());
    stopped.set(true);
    let Poll::Ready(Err(error)) = actions.as_mut().poll(&mut cx) else {
        return Err("stop lost the proposal failure".into());
    };
    assert!(
        error
            .to_string()
            .contains("autoconfiguration=(rejected proposal)")
    );
    assert!(dropped.get());
    Ok(())
}

#[test]
fn reports_independent_proposal_and_test_failures() -> Result<(), Failure> {
    let mut actions = pin!(drive_actions(
        Some(ready(Err("bad proposal".into()))),
        Some(ready(Err("could not bind".into()))),
        |_| Poll::Pending,
    ));
    let Poll::Ready(Err(error)) = actions
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    else {
        return Err("expected both action failures".into());
    };
    assert!(
        error
            .to_string()
            .contains("autoconfiguration=(bad proposal)")
    );
    assert!(
        error
            .to_string()
            .contains("reachability test=(could not bind)")
    );
    Ok(())
}
