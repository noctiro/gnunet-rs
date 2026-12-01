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
#[expect(
    clippy::panic_in_result_fn,
    reason = "check the missing write destination"
)]
fn write_without_nat_changes_needs_no_destination() -> Result<(), Failure> {
    let config = Configuration::new(Default::default());
    let response = client::auto_ipc::Response {
        status: client::auto_ipc::Status::SUCCESS,
        nat_type: client::auto_ipc::NatType::UNCLASSIFIED,
        configuration_diff: b"[unrelated]\nKEEP = YES\n",
    };
    show_proposal(&config, ProposalMode::Write(None), response)?;
    let changed = client::auto_ipc::Response {
        configuration_diff: b"[nat]\nENABLE_UPNP = NO\n",
        ..response
    };
    let Err(error) = show_proposal(&config, ProposalMode::Write(None), changed) else {
        return Err("a nonempty NAT write needs a destination".into());
    };
    assert_eq!(
        error.to_string(),
        "no selected configuration filename for --write"
    );
    Ok(())
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assert deterministic action ownership"
)]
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
#[expect(
    clippy::panic_in_result_fn,
    reason = "assert both original action failures"
)]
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
