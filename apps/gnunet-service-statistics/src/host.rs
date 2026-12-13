//! Actual STATISTICS protocol/store assembly; no private readiness/control files.
use crate::{
    Failure, aggregate,
    reporting::Reports,
    settings::{Database, Settings},
};
use gnunet_program_host::policy::Level;
use gnunet_service_runtime::{BoundListeners, clock::RuntimeClock, private_parents};
use gnunet_service_startup::{ControlReceiver, StopSignals};
use gnunet_statistics::{AllocatedStatistics, ResourceLimits};
use gnunet_statistics_host::{
    IpcError,
    server::{ServeContext, serve_statistics_controlled_with_async_ready},
};
use gnunet_statistics_store::{LoadReport, SaveReport, Store, StoreError};
use std::{
    future::{Future, poll_fn},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Arc,
    task::Poll,
};
type Core = AllocatedStatistics;
fn normalized(path: &Path) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "expected file/socket path"))?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(parent.canonicalize()?.join(name))
}

struct Persistence {
    store: Store,
    scratch: Vec<u8>,
}

impl Persistence {
    fn open(
        database: &Database,
        bound: &BoundListeners,
        limits: ResourceLimits,
    ) -> Result<(Self, Core, LoadReport), Failure> {
        private_parents(&database.path)?;
        let path = normalized(&database.path)?;
        for socket in bound.unix_paths() {
            if path == normalized(socket)? {
                return Err("statistics socket and DATABASE must differ".into());
            }
        }
        // Publish no partially replayed state. Reserve the reusable save
        // buffer once the temporary load buffer has been released.
        let store = Store::new(path, database.limits)?;
        let (mut core, loaded) = store.load_with(|| Core::with_limits(limits))?;
        let mut scratch = Vec::new();
        let frame = database.limits.max_frame_bytes;
        scratch.try_reserve_exact(frame)?;
        core.set_external_retained_bytes(scratch.capacity())?;
        scratch.resize(frame, 0);
        Ok((Self { store, scratch }, core, loaded))
    }

    fn save(&mut self, core: &Core) -> Result<SaveReport, StoreError> {
        self.store.save(core, &mut self.scratch)
    }
}

pub(crate) struct Inputs<'a, 'route, 'log> {
    pub(crate) bound: &'a BoundListeners,
    pub(crate) parent: Option<ControlReceiver>,
    pub(crate) settings: &'a Settings,
    pub(crate) clock: Arc<dyn RuntimeClock>,
    pub(crate) reports: &'a Reports<'route, 'log>,
}
pub(crate) async fn run<Ready: Future<Output = Result<(), IpcError>>>(
    input: Inputs<'_, '_, '_>,
    ready: impl FnOnce() -> Ready,
) -> Result<(), Failure> {
    let Inputs {
        bound,
        parent,
        settings,
        clock,
        reports,
    } = input;
    let (mut persistence, mut core) = if let Some(database) = &settings.database {
        let (persistence, core, loaded) = Persistence::open(database, bound, settings.core)?;
        reports.message(
            Level::INFO,
            "statistics.database.loaded",
            format_args!("statistics actual database load: {loaded:?}"),
        );
        (Some(persistence), core)
    } else {
        reports.warning(
            "statistics.database.memory",
            format_args!("statistics DATABASE absent: memory-only values"),
        );
        (None, Core::with_limits(settings.core)?)
    };
    reports.startup_check()?;
    let mut signals = StopSignals::new(parent)?;
    let mut control_error = None;
    let shutdown = poll_fn(|cx| {
        reports.register(cx);
        if reports.failed() {
            return Poll::Ready(());
        }
        signals.poll_stop(cx).map(|result| {
            control_error = result.err().map(|error| error.into_source());
        })
    });
    let listeners = bound.listeners();
    let result = serve_statistics_controlled_with_async_ready(
        &listeners,
        &mut core,
        settings.host,
        ServeContext {
            options: &settings.options,
            unix_access: settings.access,
            clock: Some(clock),
            shutdown_grace: Some(settings.shutdown_grace),
        },
        shutdown,
        || {
            let preparation = (|| -> Result<(), IpcError> {
                reports.message(
                    Level::INFO,
                    "statistics.ready",
                    format_args!("STATISTICS host and database ready"),
                );
                if let Some(error) = reports.take_failure() {
                    return Err(IpcError::Io(error));
                }
                let mut output = io::stdout().lock();
                writeln!(
                    output,
                    "READY statistics persistence={}",
                    if persistence.is_some() {
                        "official-set-snapshot"
                    } else {
                        "memory-only"
                    }
                )?;
                output.flush()?;
                Ok(())
            })();
            async move {
                preparation?;
                ready().await
            }
        },
        |event| reports.observe(event),
    )
    .await;
    // Returned/dropped serving state physically released all original MQs and
    // retired their core generations before this one real snapshot save.
    let report = result.as_ref().ok().copied();
    let mut cleanup = Vec::new();
    let outcome = match (control_error, result) {
        (Some(original), Err(error)) => {
            cleanup.push(Box::new(error) as Failure);
            Err(original)
        }
        (Some(original), Ok(_)) => Err(original),
        (None, result) => result.map(|_| ()).map_err(|e| Box::new(e) as Failure),
    };
    let saved = persistence.as_mut().map(|storage| storage.save(&core));
    match &saved {
        Some(Ok(actual)) => reports.message(
            Level::INFO,
            "statistics.database.saved",
            format_args!("statistics actual shutdown snapshot: {actual:?}"),
        ),
        Some(Err(error)) => reports.warning(
            "statistics.database.failed",
            format_args!("statistics actual shutdown save failed: {error}"),
        ),
        None => {}
    }
    let stopped = {
        let mut out = io::stdout().lock();
        writeln!(out, "STOPPED statistics local={report:?} store={saved:?}")
            .and_then(|()| out.flush())
    };
    if let Some(Err(error)) = saved {
        cleanup.push(Box::new(error));
    }
    if let Err(error) = stopped {
        cleanup.push(Box::new(error));
    }
    aggregate(outcome, cleanup)
}
