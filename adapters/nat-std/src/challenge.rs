//! Bounded native work for the official one-shot NAT_TEST server.
use crate::{
    Error, Failure,
    deadline::{Bounds, Gate},
    helpers, work_settings,
};
use gnunet_config::Configuration;
use gnunet_nat::state::{Reversal, Source};
use gnunet_service_runtime::{clock::RuntimeClock, network::SocketPolicy};
use gnunet_types::Error as Fault;
use gnunet_wire::official::nat::TestRequest;
use std::{
    future::Future,
    io,
    net::SocketAddr,
    num::NonZeroU16,
    path::PathBuf,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    time::{Instant, Sleep},
};

/// Explicit authority to launch the raw reversal sender.
pub struct HelperSettings {
    /// Installed sender executable. No interface observer is needed.
    pub client: PathBuf,
    /// Limits for child admission and native retirement.
    pub limits: helpers::Limits,
}

/// Validated policy for admitted challenge work, independent of IPC limits.
pub struct Settings {
    socket_jobs: usize,
    timeout: Duration,
    helper: Option<HelperSettings>,
}

impl Settings {
    /// Read only the worker deadline, capacities and reversal sender path.
    ///
    /// # Errors
    /// Returns invalid challenge limits or failure resolving the sender path.
    pub fn read(config: &Configuration) -> Result<Self, Failure> {
        let socket_jobs = work_settings::jobs::<Failure>(config)?;
        let timeout = work_settings::job_timeout::<Failure>(config)?;
        let limits = work_settings::helper_limits::<Failure>(config)?;
        let client = config.suid_binary_path(b"gnunet-helper-nat-client")?;
        Ok(Self {
            socket_jobs,
            timeout,
            helper: Some(HelperSettings { client, limits }),
        })
    }

    /// Set a maximum number of concurrent socket jobs and a finite deadline
    /// for all admitted work. Raw reversal is available only with a sender.
    ///
    /// # Errors
    /// Returns an error for zero or out-of-range limits.
    pub fn new(
        socket_jobs: usize,
        timeout: Duration,
        helper: Option<HelperSettings>,
    ) -> Result<Self, Failure> {
        Ok(Self {
            socket_jobs: work_settings::validate_count(socket_jobs)?,
            timeout: work_settings::validate_duration(timeout)?,
            helper,
        })
    }
}

/// Local effects of an admitted challenge; the request carries no IPC reply.
#[derive(Debug)]
pub enum Event {
    /// The original two challenge bytes were written locally.
    Written {
        /// Original source, retained after its request connection closes.
        source: Source,
    },
    /// Original socket operation failed.
    Failed {
        /// Original source, retained after its request connection closes.
        source: Source,
        /// Deadline or native operation error.
        error: Error,
    },
    /// Actual reversal sender lifecycle observation.
    Helper(helpers::Event),
}

impl Event {
    /// Whether an actual operation or process lifecycle failure was observed.
    pub fn is_failure(&self) -> bool {
        match self {
            Self::Failed { .. }
            | Self::Helper(
                helpers::Event::Failed { .. }
                | helpers::Event::StopFailed { .. }
                | helpers::Event::RetirementUnknown { .. },
            ) => true,
            Self::Helper(helpers::Event::Exited { status, .. }) => !status.success(),
            Self::Written { .. } | Self::Helper(_) => false,
        }
    }
}

enum Plan {
    Socket {
        target: SocketAddr,
        transport: Transport,
        data: [u8; 2],
    },
    Raw {
        remote: [u8; 4],
        port: NonZeroU16,
    },
}

enum Transport {
    Tcp,
    Udp,
}

impl TryFrom<TestRequest> for Plan {
    type Error = Fault;

    fn try_from(request: TestRequest) -> Result<Self, Self::Error> {
        if let Some(port) = NonZeroU16::new(request.port) {
            Ok(Self::Socket {
                target: SocketAddr::from((request.destination, port.get())),
                // Preserve the official selector: exactly one means TCP.
                transport: if request.is_tcp == 1 {
                    Transport::Tcp
                } else {
                    Transport::Udp
                },
                data: request.data,
            })
        } else {
            Ok(Self::Raw {
                remote: request.destination,
                port: NonZeroU16::new(u16::from_be_bytes(request.data))
                    .ok_or(Fault::InvalidInput)?,
            })
        }
    }
}

type SendFuture = Pin<Box<dyn Future<Output = Result<(), Error>>>>;

struct Job {
    source: Source,
    bounds: Bounds,
    send: SendFuture,
}

/// Owns work after IPC admission. Losing the requester does not cancel it.
pub struct Owner {
    clock: Arc<dyn RuntimeClock>,
    socket_policy: SocketPolicy,
    socket_limit: usize,
    timeout: Duration,
    jobs: Vec<Job>,
    helpers: Option<helpers::Supervisor>,
    timer: Option<Pin<Box<Sleep>>>,
    cursor: usize,
    helper_first: bool,
    stopping: bool,
    unresolved: usize,
}

impl Owner {
    /// Create a caller-driven owner without opening a socket or launching a child.
    ///
    /// # Errors
    /// Returns invalid child limits or incompatible raw helper and socket policy.
    pub fn new(
        settings: Settings,
        clock: Arc<dyn RuntimeClock>,
        socket_policy: SocketPolicy,
    ) -> Result<Self, Failure> {
        if settings.helper.is_some() && socket_policy.is_protected() {
            return Err(Fault::Unsupported.into());
        }
        let helpers = settings
            .helper
            .map(|helper| helpers::Supervisor::sender_only(helper.client, helper.limits))
            .transpose()?;
        Ok(Self {
            clock,
            socket_policy,
            socket_limit: settings.socket_jobs,
            timeout: settings.timeout,
            jobs: Vec::new(),
            helpers,
            timer: None,
            cursor: 0,
            helper_first: true,
            stopping: false,
            unresolved: 0,
        })
    }

    /// Original shared logical time source for request admission and native work.
    pub fn clock(&self) -> &Arc<dyn RuntimeClock> {
        &self.clock
    }

    /// Interpret the wire request once and admit one independently bounded effect.
    ///
    /// # Errors
    /// Returns malformed, closed, unavailable or capacity errors without admitting
    /// a socket job. The reversal path also returns native child startup errors.
    pub fn submit(&mut self, source: Source, request: TestRequest) -> Result<(), Failure> {
        if self.stopping {
            return Err(Fault::Cancelled.into());
        }
        match Plan::try_from(request)? {
            Plan::Socket {
                target,
                transport,
                data,
            } => {
                if self.jobs.len() >= self.socket_limit {
                    return Err(Fault::WouldBlock.into());
                }
                self.jobs.try_reserve(1).map_err(|_| Fault::Capacity)?;
                let bounds = Bounds::after(&*self.clock, self.timeout)?;
                let gate = Gate::new_with_socket_policy(
                    self.clock.clone(),
                    bounds,
                    self.socket_policy.clone(),
                )?;
                self.jobs.push(Job {
                    source,
                    bounds,
                    send: Box::pin(send(gate, target, transport, data)),
                });
            }
            Plan::Raw { remote, port } => {
                let helper = self.helpers.as_mut().ok_or(Fault::Unsupported)?;
                let bounds = Bounds::after(&*self.clock, self.timeout)?;
                helper.start_test(
                    Reversal {
                        source,
                        local: [0; 4],
                        remote,
                        port: port.get(),
                    },
                    bounds,
                    &*self.clock,
                )?;
            }
        }
        Ok(())
    }

    /// Actual outstanding socket jobs and child retirement.
    pub fn pending(&self) -> usize {
        self.jobs.len()
            + self
                .helpers
                .as_ref()
                .map_or(0, helpers::Supervisor::pending)
    }

    /// Child retirements whose final state could not be established.
    pub const fn unresolved(&self) -> usize {
        self.unresolved
    }

    /// Stop admission; retain already admitted work until its original deadline
    /// or until the enclosing SERVICE aborts at its independent grace bound.
    pub fn shutdown(&mut self) {
        self.stopping = true;
    }

    /// Physically cancel all originals. Continue polling native child retirement.
    pub fn abort(&mut self) {
        self.shutdown();
        self.jobs.clear();
        self.timer = None;
        if let Some(helpers) = &mut self.helpers {
            helpers.stop_all();
        }
    }

    /// Enforce and register original native deadlines without a clock sample.
    /// Returns true when this turn observed a local effect.
    pub fn poll_native(&mut self, cx: &mut Context<'_>, observe: &mut impl FnMut(Event)) -> bool {
        let mut advanced = false;
        if let Some(event) = self
            .helpers
            .as_mut()
            .and_then(|helper| helper.poll_native(cx))
        {
            self.observe_helper(event, observe);
            advanced = true;
        }
        if self.jobs.is_empty() {
            return advanced;
        }
        let now = Instant::now();
        // All socket jobs use the same timeout on the native monotonic clock.
        // Later admissions cannot precede the alarm; an early wake after a job
        // already finished just prompts one scan to find the next target.
        if let Some(timer) = &mut self.timer
            && timer.deadline() > now
            && timer.as_mut().poll(cx).is_pending()
        {
            return advanced;
        }
        let mut i = 0;
        let mut next = None::<Instant>;
        while let Some(job) = self.jobs.get(i) {
            let hard = job.bounds.hard();
            if hard <= now {
                let job = self.jobs.swap_remove(i);
                let source = job.source;
                drop(job);
                observe(Event::Failed {
                    source,
                    error: Fault::Deadline.into(),
                });
                advanced = true;
            } else {
                next = Some(next.map_or(hard, |old| old.min(hard)));
                i += 1;
            }
        }
        if let Some(next) = next {
            let timer = self
                .timer
                .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(next)));
            timer.as_mut().reset(next);
            if timer.as_mut().poll(cx).is_ready() {
                cx.waker().wake_by_ref();
            }
        } else {
            self.timer = None;
        }
        advanced
    }

    /// Poll bounded admitted work; use the caller's stabilized time for children.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        now: u64,
        observe: &mut impl FnMut(Event),
    ) -> Poll<()> {
        if self.helper_first && self.poll_helper(cx, now, observe) {
            return Poll::Ready(());
        }
        let count = self.jobs.len();
        for offset in 0..count {
            let index = (self.cursor + offset) % count;
            if let Poll::Ready(result) = self.jobs[index].send.as_mut().poll(cx) {
                let job = self.jobs.swap_remove(index);
                let source = job.source;
                drop(job);
                observe(match result {
                    Ok(()) => Event::Written { source },
                    Err(error) => Event::Failed { source, error },
                });
                // Start beyond the removed slot so a newly swapped-in job
                // cannot repeatedly stand ahead of already queued work.
                self.cursor = index + 1;
                self.helper_first = true;
                return Poll::Ready(());
            }
        }
        if !self.helper_first && self.poll_helper(cx, now, observe) {
            return Poll::Ready(());
        }
        Poll::Pending
    }

    fn poll_helper(
        &mut self,
        cx: &mut Context<'_>,
        now: u64,
        observe: &mut impl FnMut(Event),
    ) -> bool {
        if let Some(helpers) = &mut self.helpers
            && let Poll::Ready(event) = helpers.poll(cx, Some(now))
        {
            self.helper_first = false;
            self.observe_helper(event, observe);
            return true;
        }
        false
    }

    fn observe_helper(&mut self, event: helpers::Event, observe: &mut impl FnMut(Event)) {
        if matches!(event, helpers::Event::RetirementUnknown { .. }) {
            self.unresolved = self.unresolved.saturating_add(1);
        }
        observe(Event::Helper(event));
    }
}

async fn send(
    mut gate: Gate,
    target: SocketAddr,
    transport: Transport,
    data: [u8; 2],
) -> Result<(), Error> {
    match transport {
        Transport::Tcp => {
            gate.check()?;
            let socket = gate.socket_policy().tcp_socket(target)?;
            let mut stream = gate.run(socket.connect(target)).await?;
            gate.run(stream.write_all(&data)).await?;
        }
        Transport::Udp => {
            let socket = gate.bind_udp(SocketAddr::from(([0, 0, 0, 0], 0))).await?;
            if gate.run(socket.send_to(&data, target)).await? != data.len() {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "short NAT challenge").into());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_nat::state::SourceIds;
    use gnunet_service_runtime::clock::SystemClock;

    #[test]
    fn shutdown_fences_admission_without_discarding_owned_work() -> Result<(), Failure> {
        let runtime = tokio::runtime::Builder::new_current_thread().build()?;
        let _enter = runtime.enter();
        let mut owner = Owner::new(
            Settings::new(1, Duration::from_secs(30), None)?,
            Arc::new(SystemClock),
            SocketPolicy::default(),
        )?;
        let mut sources = SourceIds::new()?;
        let request = TestRequest {
            destination: [127, 0, 0, 1],
            port: 1,
            data: [1, 2],
            is_tcp: 0,
        };
        owner.submit(sources.issue()?, request)?;
        let full = owner.submit(sources.issue()?, request);
        if !matches!(full, Err(error) if error.downcast_ref() == Some(&Fault::WouldBlock)) {
            return Err("challenge socket capacity was not enforced".into());
        }
        owner.shutdown();
        let stopped = owner.submit(sources.issue()?, request);
        if !matches!(stopped, Err(error) if error.downcast_ref() == Some(&Fault::Cancelled))
            || owner.pending() != 1
        {
            return Err("soft shutdown did not retain the original admitted job".into());
        }
        owner.abort();
        if owner.pending() != 0 {
            return Err("immediate shutdown retained a socket job".into());
        }
        Ok(())
    }
}
