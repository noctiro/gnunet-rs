//! GET with optional verification of the recorded path against the local initial identity.
use gnunet_dht_command_host::{Options, query::QueryOptions};

mod path;

#[expect(
    unsafe_code,
    reason = "The fresh binary uniquely owns process inheritance"
)]
fn main() -> std::process::ExitCode {
    // SAFETY: first initialization in this fresh process, before any handle or thread owners.
    let startup = unsafe { gnunet_service_startup::ClientStartup::capture() };
    let mut options = Options::new();
    let query = QueryOptions::register(&mut options);
    gnunet_dht_command_host::get(
        startup,
        options,
        |remaining| query.finish(remaining),
        path::RouteCheck::configured,
    )
}
