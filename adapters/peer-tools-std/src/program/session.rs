//! Explicit original client/Resolver ownership, finite stdio and signal waits.
use super::{Action, Failure, Failures, PilsAction, Reporter, Settings, diagnostic};
use crate::lifecycle::{Cleanup, Resolver};
use crate::stdio::Output;
use gnunet_client_host::EndpointSource;
#[cfg(feature = "hello")]
use gnunet_peerstore_client_host as ps;
use gnunet_pils::HelloLimits;
use gnunet_pils_host::client as pils;
use gnunet_service_runtime::clock::{Bounds, RuntimeClock};
use gnunet_service_startup::StopSignals as Signals;
use std::{
    future::{Future, poll_fn},
    io,
    sync::Arc,
    task::Poll,
};
use tokio::time::Instant;
#[cfg(feature = "hello")]
use zeroize::Zeroizing;
#[cfg(feature = "hello")]
mod hello;
mod identity;
#[cfg(test)]
mod tests;
#[cfg(feature = "hello")]
const MESSAGE_BYTES: usize = 65535;
const ADDRESS_BYTES: usize = 65423;
const URL_BYTES: usize = 3 * 65535 + 256;
#[cfg(feature = "hello")]
const STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(5);
enum Wake<T> {
    Provider(T),
    Resolver,
    Signal,
    Deadline,
}
async fn choose<P: Future>(
    provider: P,
    resolver: &mut Resolver,
    mut signals: Option<&mut Signals>,
    until: Option<Instant>,
    resolver_first: bool,
) -> Result<Wake<P::Output>, Failure> {
    let mut provider = std::pin::pin!(provider);
    let reports = resolver.reports.clone();
    let mut resolving = std::pin::pin!(resolver.driver.drive_waiting(until, |_| {}));
    let mut alarm = std::pin::pin!(until.map(tokio::time::sleep_until));
    poll_fn(|cx| {
        reports.register(cx);
        if reports.failed() {
            return Poll::Ready(Err("selected public-peer Logger failed".into()));
        }
        if let Some(signals) = signals.as_mut()
            && let Poll::Ready(signal) = signals.poll_stop(cx)
        {
            return Poll::Ready(signal.map(|()| Wake::Signal).map_err(Into::into));
        }
        if alarm
            .as_mut()
            .as_pin_mut()
            .is_some_and(|alarm| alarm.poll(cx).is_ready())
        {
            return Poll::Ready(Ok(Wake::Deadline));
        }
        for i in 0..2 {
            if reports.failed() {
                return Poll::Ready(Err("selected public-peer Logger failed".into()));
            }
            if (i == 0) == resolver_first {
                if let Poll::Ready(result) = resolving.as_mut().poll(cx) {
                    return Poll::Ready(result.map(|_| Wake::Resolver).map_err(Into::into));
                }
            } else if let Poll::Ready(value) = provider.as_mut().poll(cx) {
                return Poll::Ready(Ok(Wake::Provider(value)));
            }
        }
        Poll::Pending
    })
    .await
}
#[cfg(feature = "hello")]
fn buffer(size: usize) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let mut b = Vec::new();
    b.try_reserve_exact(size)?;
    b.resize(size, 0);
    Ok(Zeroizing::new(b))
}
async fn output(
    io: &mut Output,
    bytes: &[u8],
    resolver: &mut Resolver,
    signals: &mut Signals,
    until: Option<Instant>,
) -> Result<(), Failure> {
    let mut at = 0;
    let mut first = false;
    loop {
        let flushing = at == bytes.len();
        let operation = poll_fn(|_| {
            if flushing {
                Poll::Ready(io.flush().map(|()| 0))
            } else {
                Poll::Ready(io.write(&bytes[at..bytes.len().min(at + 4096)]))
            }
        });
        match choose(operation, resolver, Some(signals), until, first).await? {
            Wake::Provider(Ok(n)) => {
                if !flushing {
                    if n == 0 {
                        return Err(
                            io::Error::new(io::ErrorKind::WriteZero, "public stdout").into()
                        );
                    }
                    at = at
                        .checked_add(n)
                        .filter(|at| *at <= bytes.len())
                        .ok_or("invalid public output byte count")?;
                }
                if until.is_some_and(|at| Instant::now() >= at) || resolver.reports.failed() {
                    return Err(format!("public output guard failed after {at}/{} stdio-accepted bytes; flush-completed={flushing}", bytes.len()).into());
                }
                if flushing {
                    return Ok(());
                }
            }
            Wake::Provider(Err(error)) => return Err(error.into()),
            Wake::Resolver => {}
            Wake::Signal => {
                return Err(format!(
                    "public output interrupted after {at}/{} stdio-accepted bytes",
                    bytes.len()
                )
                .into());
            }
            Wake::Deadline => {
                return Err(format!(
                    "public output expired after {at}/{} stdio-accepted bytes",
                    bytes.len()
                )
                .into());
            }
        }
        first = !first;
    }
}

#[cfg(feature = "hello")]
async fn input(
    resolver: &mut Resolver,
    signals: &mut Signals,
    until: Option<Instant>,
) -> Result<Zeroizing<Vec<u8>>, Failure> {
    use std::io::Read as _;
    let mut io = std::io::stdin();
    let mut bytes = buffer(4096)?;
    let mut at = 0;
    let mut first = false;
    loop {
        let limit = if at < 15 || bytes[..15].eq_ignore_ascii_case(b"gnunet://hello/") {
            URL_BYTES
        } else {
            MESSAGE_BYTES
        };
        let end = (at + 4096).min(limit + 1);
        if bytes.len() < end {
            let length = bytes.len().saturating_mul(2).max(end).min(limit + 1);
            let additional = length - bytes.len();
            bytes.try_reserve_exact(additional)?;
            if bytes.capacity() > URL_BYTES + 1 {
                return Err("public input retained capacity exceeds its bound".into());
            }
            bytes.resize(length, 0);
        }
        match choose(
            poll_fn(|_| Poll::Ready(io.read(&mut bytes[at..end]))),
            resolver,
            Some(signals),
            until,
            first,
        )
        .await?
        {
            Wake::Provider(Ok(0)) => {
                if until.is_some_and(|at| Instant::now() >= at) || resolver.reports.failed() {
                    return Err(format!("public input guard failed after {at} stdio bytes").into());
                }
                bytes.truncate(at);
                return Ok(bytes);
            }
            Wake::Provider(Ok(n)) => {
                at += n;
                if at > limit {
                    return Err("public HELLO input exceeds its binary/URL bound".into());
                }
                if until.is_some_and(|at| Instant::now() >= at) || resolver.reports.failed() {
                    return Err(format!("public input guard failed after {at} stdio bytes").into());
                }
            }
            Wake::Provider(Err(e)) => return Err(e.into()),
            Wake::Resolver => {}
            Wake::Signal => return Err("public HELLO input interrupted".into()),
            Wake::Deadline => {
                return Err("public HELLO input incomplete before original deadline".into());
            }
        }
        first = !first;
    }
}
fn hello_limits() -> HelloLimits {
    HelloLimits {
        maximum_input_bytes: URL_BYTES,
        maximum_address_bytes: ADDRESS_BYTES,
        maximum_addresses: 1024,
    }
}
fn print_pils(reports: &Reporter, progress: &pils::Progress<'_, 2>) {
    match progress {
        pils::Progress::Connected(epoch) => diagnostic(
            reports,
            format_args!("actual PILS MQ attached {epoch:?}; public identity pending"),
        ),
        pils::Progress::Written(written) => diagnostic(
            reports,
            format_args!(
                "actual PILS whole local write operation={:?} kind={:?} canceled={}; signature result still required",
                written.operation, written.kind, written.canceled
            ),
        ),
        pils::Progress::Lost {
            epoch,
            cause,
            report,
        } => diagnostic(
            reports,
            format_args!(
                "actual PILS original loss epoch={epoch:?} cause={cause:?} retained-ops={} lost-feeds={}; no local key substitute",
                report.retained(),
                report.feeds().count()
            ),
        ),
        pils::Progress::ConnectRetry {
            epoch,
            retry_after,
            error,
        } => diagnostic(
            reports,
            format_args!(
                "PILS original connect retry epoch={epoch:?} after={retry_after:?}: {error}"
            ),
        ),
        pils::Progress::Unavailable(error) => diagnostic(
            reports,
            format_args!("PILS actual endpoint unavailable: {error}"),
        ),
        pils::Progress::Activity {
            read_bytes,
            written_bytes,
        } => {
            let _actual = (read_bytes, written_bytes);
        }
        pils::Progress::Inbound(_) | pils::Progress::WaitDeadline | pils::Progress::Closed => {}
    }
}
#[cfg(feature = "hello")]
fn print_ps(reports: &Reporter, progress: &ps::Progress<'_>) {
    match progress {
        ps::Progress::Connected(epoch) => diagnostic(
            reports,
            format_args!("actual PEERSTORE MQ attached {epoch:?}"),
        ),
        ps::Progress::Written {
            epoch,
            operation,
            write,
            command,
        } => diagnostic(
            reports,
            format_args!(
                "PEERSTORE original whole local write epoch={epoch:?} operation={operation:?} write={write:?} command={command:?}; no saved ACK inferred"
            ),
        ),
        ps::Progress::Completed {
            epoch,
            operation,
            kind,
            outcome,
        } => diagnostic(
            reports,
            format_args!(
                "PEERSTORE original result epoch={epoch:?} operation={operation:?} kind={kind:?} outcome={outcome:?}"
            ),
        ),
        ps::Progress::Lost {
            epoch,
            cause,
            monitor_retained,
        } => diagnostic(
            reports,
            format_args!(
                "PEERSTORE original source loss epoch={epoch:?} cause={cause:?} monitor-retained={monitor_retained}; original writes not replayed"
            ),
        ),
        ps::Progress::ConnectRetry { error, retry_after } => diagnostic(
            reports,
            format_args!("PEERSTORE actual connect retry after={retry_after:?}: {error}"),
        ),
        ps::Progress::Unavailable(error) => diagnostic(
            reports,
            format_args!("PEERSTORE actual endpoint unavailable: {error}"),
        ),
        ps::Progress::Capacity(epoch) => diagnostic(
            reports,
            format_args!("PEERSTORE exact RX retained for original epoch={epoch:?}"),
        ),
        ps::Progress::Ignored(epoch) => {
            let _actual = epoch;
        }
        ps::Progress::Activity {
            epoch,
            read_bytes,
            written_bytes,
        } => {
            let _actual = (epoch, read_bytes, written_bytes);
        }
        ps::Progress::Sync { epoch, operation } => {
            let _unexpected = (epoch, operation);
        }
        ps::Progress::Record(_) | ps::Progress::WaitDeadline | ps::Progress::Closed => {}
    }
}
trait Retire {
    fn retire(&mut self, reports: &Reporter) -> Result<(), Failure>;
}
impl Retire for pils::Client<'_, 2> {
    fn retire(&mut self, reports: &Reporter) -> Result<(), Failure> {
        let retired = self.close();
        diagnostic(
            reports,
            format_args!(
                "closed PILS, retired operations={}",
                retired.iter().flatten().count()
            ),
        );
        Ok(())
    }
}
#[cfg(feature = "hello")]
impl Retire for ps::Client<'_> {
    fn retire(&mut self, reports: &Reporter) -> Result<(), Failure> {
        if let Some(event) = self.close()? {
            print_ps(reports, &event);
        }
        Ok(())
    }
}

struct Owners<C: Retire> {
    client: C,
    resolver: Resolver,
    cleanup: Cleanup,
    closed: bool,
}
impl<C: Retire> Owners<C> {
    fn new(client: C, resolver: Resolver, cleanup: Cleanup) -> Self {
        Self {
            client,
            resolver,
            cleanup,
            closed: false,
        }
    }

    fn close(&mut self) -> (Option<Failure>, Option<Failure>) {
        if std::mem::replace(&mut self.closed, true) {
            return (None, None);
        }
        let client = self.client.retire(&self.resolver.reports).err();
        let resolver = self.resolver.close().err().map(|e| Box::new(e) as Failure);
        (client, resolver)
    }

    fn finish(mut self, result: Result<(), Failure>) -> Result<(), Failure> {
        let (client, resolver) = self.close();
        Failures {
            task: result.err(),
            client,
            resolver,
            ..Default::default()
        }
        .finish()
    }
}
impl<C: Retire> Drop for Owners<C> {
    fn drop(&mut self) {
        let (client, resolver) = self.close();
        if let Some(error) = client {
            self.cleanup.client(error);
        }
        if let Some(error) = resolver {
            self.cleanup.resolver(error);
        }
    }
}

pub(super) async fn run(
    source: EndpointSource,
    resolver: Resolver,
    clock: Arc<dyn RuntimeClock>,
    settings: Settings,
    mut signals: Signals,
    cleanup: Cleanup,
) -> Result<(), Failure> {
    let mut stdout = Output::new(cleanup.clone());
    let bounds = settings
        .duration
        .map(|duration| Bounds::after(clock.as_ref(), duration))
        .transpose()?;
    let until = bounds.map(Bounds::hard);
    match settings.action {
        Action::Pils(action) => {
            let mut instance = gnunet_pils::client::Instance::new();
            let client = pils::Client::new(
                &mut instance,
                source,
                settings.profile,
                pils::Limits {
                    pending_operations: 2,
                    frame_bytes: 65535,
                    io_slice_bytes: settings.slice,
                },
                hello_limits(),
            )?;
            let mut owners = Owners::new(client, resolver, cleanup);
            let result = match action {
                PilsAction::Identity { once } => {
                    identity::observe(&mut owners, &mut signals, &mut stdout, once, until).await
                }
                #[cfg(feature = "hello")]
                PilsAction::Export { binary, expiry } => {
                    hello::export(
                        &mut owners,
                        &mut signals,
                        &mut stdout,
                        &clock,
                        binary,
                        expiry,
                        until,
                    )
                    .await
                }
            };
            owners.finish(result)
        }
        #[cfg(feature = "hello")]
        Action::Import | Action::Dump => {
            let mut instance = ps::Instance::new();
            let client = ps::Client::new(
                &mut instance,
                source,
                ps::Limits {
                    operations: 4,
                    source_bytes: 256 * 1024,
                    output: gnunet_service_runtime::framing::Budget {
                        frames: 4,
                        bytes: 256 * 1024,
                    },
                    io_slice_bytes: settings.slice,
                    ..Default::default()
                },
            )?;
            let mut owners = Owners::new(client, resolver, cleanup);
            let result = if settings.action == Action::Import {
                hello::import(
                    &mut owners,
                    &mut signals,
                    &mut stdout,
                    &clock,
                    &settings,
                    bounds,
                )
                .await
            } else {
                hello::dump(
                    &mut owners,
                    &mut signals,
                    &mut stdout,
                    &clock,
                    &settings,
                    bounds,
                )
                .await
            };
            owners.finish(result)
        }
    }
}
