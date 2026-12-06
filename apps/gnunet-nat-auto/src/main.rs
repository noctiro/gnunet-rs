//! GNUnet NAT command.
#![deny(unsafe_code)]
use std::{
    io::{self, Write},
    process::ExitCode,
};
#[expect(
    unsafe_code,
    reason = "Fresh process captures client inheritance before competing native resources"
)]
fn main() -> ExitCode {
    // SAFETY: first and only initialization in this fresh single-threaded process.
    let result = unsafe { gnunet_service_startup::ClientStartup::capture() }
        .map_err(|error| Box::new(error) as Box<dyn std::error::Error>)
        .and_then(gnunet_nat_test_host::cli::auto::run);
    match result {
        Ok(code) => code,
        Err(error) => {
            let _diagnostic = writeln!(io::stderr().lock(), "gnunet-nat-auto: {error}");
            ExitCode::FAILURE
        }
    }
}
