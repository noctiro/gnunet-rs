//! Build the standard REGEX DHT provider over service IPC.
use crate::{Context, Factory, Failure};
use gnunet_regex_server_host::{dht::IpcProvider, startup::dht_limits};
/// Construct the standard DHT IPC provider. Storage is owned outside the borrowed
/// provider, after fresh-exec privilege/runtime/listener preparation.
pub struct IpcFactory;
impl Factory for IpcFactory {
    type Storage = gnunet_dht_client_host::Instance;
    type Provider<'a> = IpcProvider<'a>;
    fn storage() -> Result<Self::Storage, Failure> {
        Ok(gnunet_dht_client_host::Instance::new())
    }
    fn create<'a>(context: Context<'a, Self::Storage>) -> Result<Self::Provider<'a>, Failure> {
        let limits = dht_limits(
            context.settings.core,
            context.settings.host,
            context.settings.driver,
        )?;
        IpcProvider::new(
            context.storage,
            context.endpoint,
            limits,
            context.startup_until,
        )
    }
    fn ready(provider: &Self::Provider<'_>) -> Result<bool, Failure> {
        Ok(provider.ready())
    }
}
