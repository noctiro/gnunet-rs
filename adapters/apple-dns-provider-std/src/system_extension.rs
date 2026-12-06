//! macOS system-extension launch, bundle layout and main run-loop ownership.
use crate::{Failure, runtime};
use gnunet_apple_dns_proxy::provider::{self, Controller, ProviderLimits};
use gnunet_dns_service_host::configured::serve_system_provider;
use gnunet_service_runtime::signals::Termination;
use std::{
    io,
    task::{Context, Poll},
};

struct WorkerExit(provider::ShutdownHandle);
impl Drop for WorkerExit {
    fn drop(&mut self) {
        self.0.request_shutdown();
        provider::stop_run_loop();
    }
}

fn register_stop() -> io::Result<impl FnMut(&mut Context<'_>) -> Poll<io::Result<()>>> {
    let mut signals = Termination::new()?;
    Ok(move |cx: &mut Context<'_>| signals.poll_stop(cx))
}

/// Run the macOS system-extension worker and its main-thread NetworkExtension loop.
///
/// # Errors
/// Returns the original registration, run-loop, worker or service failure.
pub fn run() -> Result<(), Failure> {
    let executable = std::env::current_exe()?;
    let binaries = executable
        .parent()
        .ok_or("DNS provider binary directory is absent")?;
    let resources = binaries
        .parent()
        .ok_or("DNS provider bundle layout is invalid")?
        .join("Resources");
    let binaries = binaries.to_owned();
    let controller = Controller::register(ProviderLimits::default())?;
    let shutdown = controller.shutdown_handle();
    let worker_shutdown = shutdown.clone();
    let worker = std::thread::Builder::new()
        .name("gnunet-dns-provider".to_owned())
        .spawn(move || {
            let _exit = WorkerExit(worker_shutdown);
            runtime()
                .map_err(|error| error.to_string())?
                .block_on(serve_system_provider(
                    controller,
                    &resources,
                    &binaries,
                    register_stop,
                ))
                .map_err(|error| error.to_string())
        })?;
    let native = provider::run_system_extension();
    shutdown.request_shutdown();
    let owned = worker
        .join()
        .map_err(|_| io::Error::other("DNS provider worker panicked"))?;
    native?;
    owned.map_err(Into::into)
}
