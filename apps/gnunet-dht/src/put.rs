//! Standard DHT PUT command.
use gnunet_dht_command_host::{Options, RelativeTime, query::QueryOptions};
use gnunet_program_host::helpers::{self, Target};
use std::process::ExitCode;

#[expect(
    unsafe_code,
    reason = "The fresh binary uniquely owns process inheritance"
)]
fn main() -> ExitCode {
    // SAFETY: first initialization in this fresh process, before any handle or thread owners.
    let startup = unsafe { gnunet_service_startup::ClientStartup::capture() };
    let mut options = Options::new();
    let query = QueryOptions::register(&mut options);
    let data = Target::new(None);
    let expiration = Target::new(3_600_000_000);
    options.add(helpers::string(
        b'd',
        b"data",
        b"DATA",
        b"Nonempty block bytes",
        data.clone(),
    ));
    options.add(helpers::relative_time(
        b'e',
        b"expiration",
        b"EXPIRATION",
        b"Record lifetime, default 1 h",
        expiration.clone(),
    ));
    gnunet_dht_command_host::put(startup, options, |remaining| {
        query.finish(remaining)?.put(
            data.take()?.ok_or("PUT requires -d/--data")?,
            RelativeTime::from_micros(expiration.get()?),
        )
    })
}
