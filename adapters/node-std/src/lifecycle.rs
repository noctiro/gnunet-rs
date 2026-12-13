use crate::{Exit, Ready};
use gnunet_service_runtime::readiness::ReadySources;
use std::{
    cell::Cell,
    error::Error,
    fmt,
    future::{Future, poll_fn},
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    sync::{mpsc, watch},
    time::Instant,
};

type Cause = Box<dyn Error>;

mod plan;

pub(crate) use plan::Phase;
pub use plan::Service;
use plan::Stage;

type Children<T> = [T; Service::ALL.len()];
pub(crate) const EVENT_CAPACITY: usize = Service::ALL.len() * 2;

/// A service's original startup, drive or retirement error.
#[derive(Debug)]
pub struct ServiceFailure {
    /// The owner that reported the failure.
    pub service: Service,
    /// Original error including its own cleanup details where available.
    pub cause: Cause,
}

/// The first observed reason the node started to retire.
#[derive(Debug)]
pub enum FailureCause {
    /// A service failed or exited before being asked to stop.
    Service(ServiceFailure),
    /// The host's stop future failed.
    Stop(io::Error),
    /// The host's readiness callback failed.
    Ready(io::Error),
    /// The initial readiness deadline elapsed.
    Deadline,
    /// The initial verified peer identity disagreed across owners.
    Identity(Service),
    /// The embedding host lacks its required runtime context.
    Runtime(io::Error),
}

/// The original node failure and any independent later service failures.
#[derive(Debug)]
pub struct Failure {
    /// First cause, preserved through retirement.
    pub cause: FailureCause,
    /// Errors returned later by other original owners.
    pub retirement: Vec<ServiceFailure>,
}

impl From<FailureCause> for Failure {
    fn from(cause: FailureCause) -> Self {
        Self {
            cause,
            retirement: Vec::new(),
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.cause {
            FailureCause::Service(failure) => {
                write!(f, "{:?}: {}", failure.service, failure.cause)?
            }
            FailureCause::Stop(error) => write!(f, "node stop: {error}")?,
            FailureCause::Ready(error) => write!(f, "node readiness: {error}")?,
            FailureCause::Deadline => f.write_str("node startup deadline")?,
            FailureCause::Identity(service) => {
                write!(f, "inconsistent peer identity at {service:?} readiness")?
            }
            FailureCause::Runtime(error) => write!(f, "node runtime: {error}")?,
        }
        for failure in &self.retirement {
            write!(
                f,
                ". {:?} retirement failed with {}",
                failure.service, failure.cause
            )?;
        }
        Ok(())
    }
}

impl Error for Failure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            FailureCause::Service(failure) => Some(failure.cause.as_ref()),
            FailureCause::Stop(error)
            | FailureCause::Ready(error)
            | FailureCause::Runtime(error) => Some(error),
            FailureCause::Deadline | FailureCause::Identity(_) => None,
        }
    }
}

pub(crate) enum ReadyNotice {
    Local,
    Peer([u8; 32]),
    Tcp {
        peer: [u8; 32],
        endpoints: Vec<SocketAddr>,
    },
    Udp {
        peer: [u8; 32],
        endpoints: Vec<SocketAddr>,
    },
    Quic {
        peer: [u8; 32],
        endpoints: Vec<SocketAddr>,
    },
    Http3 {
        peer: [u8; 32],
        endpoints: Vec<SocketAddr>,
    },
    #[cfg(unix)]
    Unix {
        peer: [u8; 32],
        mtu: std::num::NonZeroU16,
    },
}

pub(crate) enum ChildExit {
    Skipped,
    Finished {
        result: Result<(), Cause>,
        stopping: bool,
    },
}

pub(crate) enum Notice {
    Ready {
        service: Service,
        notice: ReadyNotice,
    },
    Exited {
        service: Service,
        result: ChildExit,
    },
}

pub(crate) struct Readiness {
    service: Service,
    notices: mpsc::Sender<Notice>,
    published: bool,
}

impl Readiness {
    pub(crate) fn publish(&mut self, ready: ReadyNotice) -> io::Result<()> {
        if !self.published {
            self.notices
                .try_send(Notice::Ready {
                    service: self.service,
                    notice: ready,
                })
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            self.published = true;
        }
        Ok(())
    }
}

pub(crate) struct Stop<'owner> {
    phase: watch::Receiver<Phase>,
    threshold: Phase,
    observed: &'owner Cell<bool>,
}

impl Stop<'_> {
    pub(crate) async fn wait(mut self) -> io::Result<()> {
        let _reached = self.phase.wait_for(|phase| *phase >= self.threshold).await;
        self.observed.set(true);
        Ok(())
    }
}

pub(crate) type Driver<'a> = Pin<Box<dyn Future<Output = ()> + 'a>>;

pub(crate) fn join_drivers<'a, const COUNT: usize>(
    drivers: [Driver<'a>; COUNT],
) -> io::Result<impl Future<Output = ()> + 'a> {
    let mut sources = ReadySources::new(COUNT).map_err(io::Error::other)?;
    for driver in drivers {
        sources.insert(|_| Ok(driver)).map_err(io::Error::other)?;
    }
    Ok(poll_fn(move |context| {
        sources.begin(context.waker());
        while let Some((slot, waker)) = sources.next_ready() {
            if let Some(driver) = sources.get_mut(slot)
                && driver
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_ready()
            {
                drop(sources.remove(slot));
            }
        }
        if sources.rows().is_empty() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }))
}

pub(crate) fn drive<'a>(
    service: Service,
    mut phase: watch::Receiver<Phase>,
    notices: mpsc::Sender<Notice>,
    run: impl AsyncFnOnce(Stop<'_>, Readiness) -> Result<(), Cause> + 'a,
) -> Driver<'a> {
    Box::pin(async move {
        let start = phase
            .wait_for(|phase| *phase >= Phase::Starting(service.stage()))
            .await
            .is_ok_and(|phase| !phase.is_stopping());
        let result = if start {
            let observed = Cell::new(false);
            let result = run(
                Stop {
                    phase,
                    threshold: Phase::stopping(service.stage()),
                    observed: &observed,
                },
                Readiness {
                    service,
                    notices: notices.clone(),
                    published: false,
                },
            )
            .await;
            ChildExit::Finished {
                result,
                stopping: observed.get(),
            }
        } else {
            ChildExit::Skipped
        };
        let _delivered = notices.send(Notice::Exited { service, result }).await;
    })
}

pub(crate) struct OptionalServices {
    pub(crate) regex: bool,
    pub(crate) vpn: bool,
    pub(crate) tcp: bool,
    pub(crate) udp: bool,
    pub(crate) quic: bool,
    pub(crate) http3: bool,
    pub(crate) unix: bool,
}

impl OptionalServices {
    fn enabled(&self, service: Service) -> bool {
        match service {
            Service::Regex => self.regex,
            Service::Vpn => self.vpn,
            Service::Tcp => self.tcp,
            Service::Udp => self.udp,
            Service::Quic => self.quic,
            Service::Http3 => self.http3,
            Service::Unix => self.unix,
            _ => true,
        }
    }
}

#[derive(Default)]
struct Initial {
    peer: Option<[u8; 32]>,
    tcp: Vec<SocketAddr>,
    udp: Vec<SocketAddr>,
    quic: Vec<SocketAddr>,
    http3: Vec<SocketAddr>,
    unix: Option<std::num::NonZeroU16>,
    vpn: bool,
    ready: Option<Ready>,
}

impl Initial {
    fn apply(&mut self, service: Service, notice: ReadyNotice) -> Result<(), FailureCause> {
        match notice {
            ReadyNotice::Local => self.vpn |= service == Service::Vpn,
            ReadyNotice::Peer(peer) if service == Service::Pils => self.peer = Some(peer),
            ReadyNotice::Peer(peer) => self.check_peer(service, peer)?,
            ReadyNotice::Tcp { peer, endpoints } => {
                self.check_peer(service, peer)?;
                self.tcp = endpoints;
            }
            ReadyNotice::Udp { peer, endpoints } => {
                self.check_peer(service, peer)?;
                self.udp = endpoints;
            }
            ReadyNotice::Quic { peer, endpoints } => {
                self.check_peer(service, peer)?;
                self.quic = endpoints;
            }
            ReadyNotice::Http3 { peer, endpoints } => {
                self.check_peer(service, peer)?;
                self.http3 = endpoints;
            }
            #[cfg(unix)]
            ReadyNotice::Unix { peer, mtu } => {
                self.check_peer(service, peer)?;
                self.unix = Some(mtu);
            }
        }
        Ok(())
    }

    fn complete(&mut self) -> Option<Ready> {
        Some(Ready {
            peer: self.peer?,
            tcp_addresses: std::mem::take(&mut self.tcp),
            udp_addresses: std::mem::take(&mut self.udp),
            quic_addresses: std::mem::take(&mut self.quic),
            http3_addresses: std::mem::take(&mut self.http3),
            unix_mtu: self.unix,
            vpn_ready: self.vpn,
        })
    }

    fn check_peer(&self, service: Service, peer: [u8; 32]) -> Result<(), FailureCause> {
        if self.peer != Some(peer) {
            return Err(FailureCause::Identity(service));
        }
        Ok(())
    }
}

struct Progress {
    ready: Children<bool>,
    exited: Children<bool>,
}

impl Progress {
    fn new(optional: OptionalServices) -> Self {
        let disabled = Service::ALL.map(|service| !optional.enabled(service));
        Self {
            ready: disabled,
            exited: disabled,
        }
    }

    fn advance(&self, mut phase: Phase) -> Phase {
        while let Phase::Starting(stage) = phase {
            let Some(next) = stage.successor() else { break };
            if Service::ALL.iter().any(|service| {
                service.stage() == stage
                    && service.gates_successor()
                    && !self.ready[*service as usize]
            }) {
                break;
            }
            phase = Phase::Starting(next);
        }
        phase
    }

    fn retire(&self, mut phase: Phase) -> Phase {
        for stage in Stage::ALL.into_iter().rev() {
            if phase == Phase::stopping(stage)
                && Service::ALL
                    .iter()
                    .filter(|service| service.stage() == stage)
                    .all(|service| self.exited[*service as usize])
                && let Some(previous) = (stage as usize)
                    .checked_sub(1)
                    .and_then(|i| Stage::ALL.get(i))
            {
                phase = Phase::stopping(*previous);
            }
        }
        phase
    }
}

pub(crate) async fn supervise(
    phases: watch::Sender<Phase>,
    mut notices: mpsc::Receiver<Notice>,
    deadline: Instant,
    optional: OptionalServices,
    stop: impl Future<Output = io::Result<()>>,
    publish: impl FnOnce(&Ready) -> io::Result<()>,
) -> Result<Exit, Failure> {
    let mut stop = std::pin::pin!(stop);
    let mut deadline_reached = std::pin::pin!(async {
        if Instant::now() < deadline {
            tokio::time::sleep_until(deadline).await;
        }
    });
    let mut publish = Some(publish);
    let mut initial = Initial::default();
    let mut progress = Progress::new(optional);
    let mut failure = None::<Failure>;
    let mut phase = Phase::START;
    let mut batch = Vec::with_capacity(EVENT_CAPACITY);

    while !progress.exited.iter().all(|ended| *ended) {
        let next = tokio::select! {
            biased;
            stopped = &mut stop, if !phase.is_stopping() => {
                failure = stopped.err().map(|error| FailureCause::Stop(error).into());
                Phase::STOP
            }
            () = &mut deadline_reached, if matches!(phase, Phase::Starting(_)) => {
                failure = Some(FailureCause::Deadline.into());
                Phase::STOP
            }
            received = notices.recv_many(&mut batch, EVENT_CAPACITY) => {
                if received == 0 {
                    return Err(FailureCause::Runtime(io::ErrorKind::BrokenPipe.into()).into());
                }
                let mut next = phase;
                for notice in batch.drain(..) {
                    match notice {
                        Notice::Ready { service, notice } if !next.is_stopping() => {
                            match initial.apply(service, notice) {
                                Ok(()) => progress.ready[service as usize] = true,
                                Err(error) => {
                                    failure = Some(error.into());
                                    next = Phase::STOP;
                                }
                            }
                        }
                        Notice::Ready { .. } => {}
                        Notice::Exited { service, result } => {
                            progress.exited[service as usize] = true;
                            let error = match result {
                                ChildExit::Finished { result: Err(error), .. } => Some(error),
                                ChildExit::Finished { result: Ok(()), stopping: false } => {
                                    Some(io::Error::other("required GNUnet service stopped early").into())
                                }
                                ChildExit::Finished { result: Ok(()), stopping: true } | ChildExit::Skipped => None,
                            };
                            if let Some(cause) = error {
                                let original = ServiceFailure { service, cause };
                                if let Some(prior) = &mut failure {
                                    prior.retirement.push(original);
                                } else {
                                    failure = Some(FailureCause::Service(original).into());
                                }
                                next = next.max(Phase::STOP);
                            }
                        }
                    }
                }
                next = progress.advance(next);
                if matches!(next, Phase::Starting(_))
                    && progress.ready.iter().all(|ready| *ready)
                    && let Some(ready) = initial.complete()
                    && let Some(publish) = publish.take()
                {
                    if Instant::now() >= deadline {
                        failure = Some(FailureCause::Deadline.into());
                        next = Phase::STOP;
                    } else if let Err(error) = publish(&ready) {
                        failure = Some(FailureCause::Ready(error).into());
                        next = Phase::STOP;
                    } else {
                        initial.ready = Some(ready);
                        next = Phase::Running;
                    }
                }
                next
            }
        };

        let next = if next.is_stopping() {
            progress.retire(next)
        } else {
            next
        };
        if next != phase {
            phase = next;
            phases.send_replace(phase);
        }
    }

    match failure {
        Some(error) => Err(error),
        None => Ok(initial.ready.map_or(Exit::BeforeReady, Exit::AfterReady)),
    }
}

#[cfg(test)]
mod tests;
