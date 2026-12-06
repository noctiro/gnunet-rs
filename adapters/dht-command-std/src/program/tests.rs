//! Request and default-timeout tests for the installed CLI options.
use super::*;
use crate::{RouteDiagnostics, query::QueryOptions, request::Command};
use gnunet_dht_client_host::ipc::ResultMessage;
use gnunet_program_host::reporting::Reporter;
use gnunet_wire::dht::RouteOptions;
use std::{cell::Cell, ffi::OsString};

struct CountedDiagnostics;
impl RouteDiagnostics for CountedDiagnostics {
    fn diagnose(&mut self, _: ResultMessage<'_>, _: &Reporter) {}
}

#[test]
fn only_a_verbose_recorded_get_opens_the_identity() -> Result<(), Cause> {
    for (flags, expected) in [
        (&[][..], false),
        (&["-R"], false),
        (&["-V"], false),
        (&["-RV"], true),
    ] {
        let mut options = Options::new();
        let query = QueryOptions::register(&mut options);
        let common = CommonOptions::register(Program::Get, &mut options);
        let args = ["get", "-k", "test"]
            .into_iter()
            .chain(flags.iter().copied())
            .map(OsString::from);
        let parsed = options.run(Program::Get.name(), args, false);
        let query = query.finish(parsed.remaining().ok_or("option parsing failed")?)?;
        let opened = Cell::new(false);
        let request = query.get(common.verbose.get()? != 0, || {
            opened.set(true);
            CountedDiagnostics
        });
        assert!(matches!(request, Command::Get { routes, .. } if routes.is_some() == expected));
        assert_eq!(opened.get(), expected);
    }
    Ok(())
}

#[test]
fn the_put_expiration_and_wait_are_independent() -> Result<(), Cause> {
    let mut options = Options::new();
    let query = QueryOptions::register(&mut options);
    let common = CommonOptions::register(Program::Put, &mut options);
    let args = ["put", "-k", "topic", "-Rx", "-T", "2 s"]
        .into_iter()
        .map(OsString::from);
    let parsed = options.run(Program::Put.name(), args, false);
    let request = query
        .finish(parsed.remaining().ok_or("option parsing failed")?)?
        .put(
            b"data".to_vec(),
            crate::RelativeTime::from_micros(10_000_000),
        )?;
    assert_eq!(request.data, b"data");
    assert_eq!(request.expiry.as_micros(), 10_000_000);
    assert_eq!(request.query.key, gnunet_hash::hash512(b"topic"));
    assert!(
        request
            .query
            .route
            .contains(RouteOptions::RECORD_ROUTE | RouteOptions::DEMULTIPLEX_EVERYWHERE)
    );
    assert_eq!(common.timeout.get()?, 2_000_000);
    for (mode, expected) in [
        (Program::Get, 60_000_000),
        (Program::Monitor, 60_000_000),
        (Program::Put, u64::MAX),
        (Program::Hello, u64::MAX),
    ] {
        assert_eq!(
            CommonOptions::register(mode, &mut Options::new())
                .timeout
                .get()?,
            expected
        );
    }
    Ok(())
}
