use crate::{config::Options, readiness::InitialReadiness};
use gnunet_gns_client_host::{EndpointSource, Error as ClientError};
use gnunet_node_host::{
    NetworkChangeNotifier, NetworkChanges, Ready, Settings, Upstreams, network_changes,
};
use gnunet_service_runtime::clock::SystemClock;
use std::{
    error::Error,
    io,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Mutex, MutexGuard},
    thread::JoinHandle,
};
use tokio::sync::{oneshot, watch};

const ERROR_BYTES: usize = 4096;

#[repr(u32)]
#[derive(Clone, Copy)]
enum Phase {
    Starting = 0,
    Ready = 1,
    Stopping = 2,
    Stopped = 3,
    Failed = 4,
}

enum Retirement {
    Stopping,
    Stopped,
    Failed(String),
}

enum Lifecycle {
    Starting,
    Ready {
        initial: InitialReadiness,
        gns: GnsEndpoint,
    },
    Retired {
        initial: Option<InitialReadiness>,
        phase: Retirement,
    },
}

struct State {
    lifecycle: Lifecycle,
    stop: Option<oneshot::Sender<()>>,
    network_change: NetworkChangeNotifier,
}

struct GnsEndpoint {
    source: EndpointSource,
    running: watch::Sender<()>,
}

pub(crate) struct GnsAccess {
    pub(crate) source: EndpointSource,
    pub(crate) running: watch::Receiver<()>,
}

impl Lifecycle {
    fn status(&self) -> (Phase, Option<&InitialReadiness>) {
        match self {
            Self::Starting => (Phase::Starting, None),
            Self::Ready { initial, .. } => (Phase::Ready, Some(initial)),
            Self::Retired { initial, phase } => (
                match phase {
                    Retirement::Stopping => Phase::Stopping,
                    Retirement::Stopped => Phase::Stopped,
                    Retirement::Failed(_) => Phase::Failed,
                },
                initial.as_ref(),
            ),
        }
    }

    fn error(&self) -> &str {
        match self {
            Self::Retired {
                phase: Retirement::Failed(error),
                ..
            } => error,
            _ => "",
        }
    }

    fn retire(&mut self, phase: Retirement) -> Option<GnsEndpoint> {
        let (initial, gns) = match std::mem::replace(self, Self::Starting) {
            Self::Starting => (None, None),
            Self::Ready { initial, gns } => (Some(initial), Some(gns)),
            Self::Retired { initial, .. } => (initial, None),
        };
        *self = Self::Retired { initial, phase };
        gns
    }
}

impl State {
    fn ready(&mut self, original: &Ready, gns: EndpointSource) {
        if !matches!(self.lifecycle, Lifecycle::Starting) {
            return;
        }
        self.lifecycle = Lifecycle::Ready {
            initial: original.into(),
            gns: GnsEndpoint {
                source: gns,
                running: watch::Sender::new(()),
            },
        };
    }

    fn finish(&mut self, result: Result<(), String>) -> Option<GnsEndpoint> {
        let phase = match result {
            Ok(()) => Retirement::Stopped,
            Err(mut error) => {
                let limit = error.floor_char_boundary(ERROR_BYTES);
                error.truncate(limit);
                Retirement::Failed(error)
            }
        };
        self.lifecycle.retire(phase)
    }
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(crate) struct Node {
    state: Arc<Mutex<State>>,
    thread: Option<JoinHandle<()>>,
}

impl Node {
    pub(crate) fn start(options: Options) -> io::Result<Self> {
        Self::spawn(move || options.prepare())
    }

    pub(crate) fn start_rust(settings: Settings) -> io::Result<Self> {
        Self::spawn(move || gnunet_node_host::Node::new(settings))
    }

    fn spawn(
        prepare: impl FnOnce() -> Result<gnunet_node_host::Node, Box<dyn Error>> + Send + 'static,
    ) -> io::Result<Self> {
        let (stop, stopped) = oneshot::channel();
        let (network_change, changes) = network_changes();
        let state = Arc::new(Mutex::new(State {
            lifecycle: Lifecycle::Starting,
            stop: Some(stop),
            network_change,
        }));
        let worker = state.clone();
        let thread = std::thread::Builder::new()
            .name("gnunet-node".into())
            .stack_size(2 * 1024 * 1024)
            .spawn(move || {
                let outcome = catch_unwind(AssertUnwindSafe(|| {
                    run(prepare, &worker, changes, stopped).map_err(|error| error.to_string())
                }))
                .unwrap_or_else(|_| Err("GNUnet node worker panicked".into()));
                let retired = {
                    let mut state = lock(&worker);
                    (state.stop.take(), state.finish(outcome))
                };
                drop(retired);
            })?;
        Ok(Self {
            state,
            thread: Some(thread),
        })
    }

    pub(crate) fn stop(&self) {
        let (stop, gns) = {
            let mut state = lock(&self.state);
            let Some(stop) = state.stop.take() else {
                return;
            };
            (stop, state.lifecycle.retire(Retirement::Stopping))
        };
        drop(gns);
        let _delivered = stop.send(());
    }

    pub(crate) fn gns(&self) -> Result<Option<GnsAccess>, ClientError> {
        let state = lock(&self.state);
        let Lifecycle::Ready { gns, .. } = &state.lifecycle else {
            return Ok(None);
        };
        Ok(Some(GnsAccess {
            source: gns.source.duplicate()?,
            running: gns.running.subscribe(),
        }))
    }

    pub(crate) fn is_ready(&self) -> bool {
        matches!(lock(&self.state).lifecycle, Lifecycle::Ready { .. })
    }

    pub(crate) fn notify_network_change(&self) {
        let state = lock(&self.state);
        if !matches!(state.lifecycle, Lifecycle::Retired { .. }) {
            state.network_change.notify();
        }
    }

    pub(crate) fn set_dns_upstreams(&self, upstreams: Upstreams) {
        let state = lock(&self.state);
        if !matches!(state.lifecycle, Lifecycle::Retired { .. }) {
            state.network_change.set_dns_upstreams(upstreams);
        }
    }

    pub(crate) fn with_status<T>(
        &self,
        inspect: impl FnOnce(u32, Option<&InitialReadiness>) -> T,
    ) -> T {
        let state = lock(&self.state);
        let (phase, initial) = state.lifecycle.status();
        inspect(phase as u32, initial)
    }

    pub(crate) fn with_error<T>(&self, inspect: impl FnOnce(&str) -> T) -> T {
        inspect(lock(&self.state).lifecycle.error())
    }

    pub(crate) fn join(mut self) {
        self.stop();
        if let Some(thread) = self.thread.take() {
            let _joined = thread.join();
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run(
    prepare: impl FnOnce() -> Result<gnunet_node_host::Node, Box<dyn Error>>,
    state: &Mutex<State>,
    changes: NetworkChanges,
    stopped: oneshot::Receiver<()>,
) -> Result<(), Box<dyn Error>> {
    if !matches!(lock(state).lifecycle, Lifecycle::Starting) {
        return Ok(());
    }
    let node = prepare()?;
    let clock = Arc::new(SystemClock);
    let gns = EndpointSource::unix_with_clock(node.gns_endpoint().to_path_buf(), clock.clone())
        .fixed_endpoint()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    runtime.block_on(node.run(
        clock,
        changes,
        async move { stopped.await.map_err(io::Error::other) },
        |original| {
            lock(state).ready(original, gns);
            Ok(())
        },
    ))?;
    Ok(())
}

#[cfg(test)]
mod tests;
