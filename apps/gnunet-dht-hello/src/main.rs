//! Obtain a public DHT HELLO URL or submit one checked offer.
use gnunet_dht_client_host::Client;

#[expect(
    unsafe_code,
    reason = "The fresh binary uniquely owns process inheritance"
)]
fn main() -> std::process::ExitCode {
    // SAFETY: first initialization in this fresh process, before any handle or thread owners.
    let startup = unsafe { gnunet_service_startup::ClientStartup::capture() };
    gnunet_dht_command_host::hello(startup, |client, url, now, diagnostics| {
        let (id, coverage) = Client::offer_hello(client, url, now)?;
        if let Some(reporter) = diagnostics {
            reporter.debug(
                "dht.hello.offer",
                format_args!("Official HELLO signature coverage: {coverage:?}"),
            );
        }
        Ok(id)
    })
}
