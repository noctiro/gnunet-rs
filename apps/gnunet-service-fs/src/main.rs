//! Standard official FS SERVICE using the existing actual Rust FS owners.
#![deny(unsafe_code)]
use std::{
    error::Error,
    io::{self, Write},
    process::ExitCode,
};
type Cause = Box<dyn Error>;
#[cfg(unix)]
mod early;
#[cfg(any(unix, windows))]
mod foreground;
#[cfg(any(unix, windows))]
mod peer;
#[cfg(any(unix, windows))]
mod settings;
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            #[cfg(any(unix, windows))]
            if error.is::<gnunet_program_host::reporting::Reported>() {
                return ExitCode::FAILURE;
            }
            let _actual = writeln!(io::stderr().lock(), "gnunet-service-fs: {error}");
            ExitCode::FAILURE
        }
    }
}
#[cfg(not(any(unix, windows)))]
fn run() -> Result<(), Cause> {
    Err("FS SERVICE requires a native Unix or Windows runtime".into())
}
#[cfg(any(unix, windows))]
fn finish(
    result: Result<(), Cause>,
    reports: &gnunet_program_host::reporting::Reporter,
) -> Result<(), Cause> {
    reports.finish_service("fs.failure", "gnunet-service-fs", result)
}

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix::run;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::run;
