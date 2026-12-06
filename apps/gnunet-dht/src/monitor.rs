//! Standard DHT monitoring command.
use gnunet_dht_command_host::{Options, query::FilterOptions};

#[expect(
    unsafe_code,
    reason = "The fresh binary uniquely owns process inheritance"
)]
fn main() -> std::process::ExitCode {
    // SAFETY: first initialization in this fresh process, before any handle or thread owners.
    let startup = unsafe { gnunet_service_startup::ClientStartup::capture() };
    let mut options = Options::new();
    let filter = FilterOptions::register(&mut options);
    gnunet_dht_command_host::monitor(startup, options, |remaining| filter.monitor(remaining))
}
