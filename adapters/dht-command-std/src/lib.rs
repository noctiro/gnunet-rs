//! Standard DHT commands composed with the existing caller-driven native client.
#![forbid(unsafe_code)]
use gnunet_config::Configuration;
use gnunet_dht_client_host::Monitor;
pub use gnunet_program_host::getopt::Options;
use gnunet_service_startup::{ClientError, ClientStartup};
pub use gnunet_types::RelativeTime;
use program::Program;
use request::{Command, Submission};
pub use request::{Offer, Put, Query, RouteDiagnostics};
use std::{error::Error, process::ExitCode};

mod budget;
mod control;
#[cfg(feature = "query")]
mod key;
mod output;
mod program;
#[cfg(feature = "query")]
pub mod query;
mod request;
mod run;

/// Errors from PROGRAM preparation, service IO, diagnostics or cleanup.
pub type Cause = Box<dyn Error>;

/// Result of the executable's first, exclusive inheritance capture.
pub type Startup = Result<ClientStartup, ClientError>;

/// Look up one validated query; initialize route diagnostics only for -R -V.
pub fn get<R: RouteDiagnostics + 'static>(
    startup: Startup,
    options: Options<'static>,
    query: impl FnOnce(&[Vec<u8>]) -> Result<Query, Cause>,
    diagnostics: impl FnOnce(&Configuration) -> R,
) -> ExitCode {
    Program::Get.run(startup, options, |args| {
        Ok(query(args.remaining)?.get(args.verbose, || diagnostics(args.config)))
    })
}

/// Write a validated block once; success reports its complete local MQ write.
pub fn put(
    startup: Startup,
    options: Options<'static>,
    select: impl FnOnce(&[Vec<u8>]) -> Result<Put, Cause>,
) -> ExitCode {
    Program::Put.run(startup, options, |args| {
        Ok(Command::Submit(Submission::Put(select(args.remaining)?)))
    })
}

/// Monitor exactly the matching service notifications.
pub fn monitor(
    startup: Startup,
    options: Options<'static>,
    select: impl FnOnce(&[Vec<u8>]) -> Result<Monitor, Cause>,
) -> ExitCode {
    Program::Monitor.run(startup, options, |args| {
        Ok(Command::Monitor(select(args.remaining)?))
    })
}

/// Request the service's HELLO, or submit one positional URL on the first connection.
pub fn hello(startup: Startup, submit: Offer) -> ExitCode {
    Program::Hello.run(startup, Options::new(), |args| {
        Command::hello(args.remaining, submit)
    })
}

struct Settings {
    command: request::Command,
    timeout: u64,
    verbose: bool,
}
