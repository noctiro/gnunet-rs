//! Initial PILS announcement and attachment for one independent DV actor source.
use gnunet_client_host::EndpointSource;
use gnunet_pils::client::{Identity, Instance};
use gnunet_pils_host::client::{Client, Limits, Progress};
use gnunet_service_runtime::clock::RuntimeClock;
use gnunet_transport_dv_runtime_host::Budget;
use gnunet_types::Error;
use gnunet_wire::official::AbsoluteTime;
use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};

/// Original PILS, clock or enclosing attachment failure.
pub type Failure = Box<dyn std::error::Error>;

/// Configuration for an original independent PILS source.
#[derive(Clone, Copy)]
pub struct Policy {
    /// Official wire and identity profile.
    pub profile: gnunet_pils::Profile,
    /// Bounded original PILS client resources.
    pub client: Limits,
    /// Accepted HELLO bounds.
    pub hello: gnunet_hello::Limits,
    /// Lifetime of the original attached source, including bootstrap.
    pub source: Duration,
    /// Wait for the first verified identity under the source lifetime.
    pub initial: Duration,
    /// Maximum wait after the first byte of an incomplete frame.
    pub input: Duration,
}

#[derive(Debug)]
struct SourceLoss(gnunet_pils_host::client::LossCause);
impl std::fmt::Display for SourceLoss {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DV original PILS source lost: {:?}", self.0)
    }
}
impl std::error::Error for SourceLoss {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        use gnunet_pils_host::client::LossCause;
        match &self.0 {
            LossCause::Io(error) => Some(error),
            LossCause::Protocol(error) | LossCause::Resource(error) => Some(error),
            LossCause::Setup(error) => Some(error),
            LossCause::Eof | LossCause::Requested => None,
        }
    }
}

/// Whether a fresh bootstrap may retry after an original connection or deadline.
pub fn is_source_loss(error: &(dyn std::error::Error + 'static)) -> bool {
    error
        .downcast_ref::<SourceLoss>()
        .is_some_and(|error| retryable_loss(&error.0))
        || matches!(
            error.downcast_ref::<Error>(),
            Some(Error::Deadline | Error::Stale)
        )
}

/// A physical loss permits reconnecting with a new original PILS source.
pub fn retryable_loss(cause: &gnunet_pils_host::client::LossCause) -> bool {
    use gnunet_pils_host::client::LossCause;
    matches!(
        cause,
        LossCause::Eof | LossCause::Io(_) | LossCause::Requested
    )
}

/// One actual ready native source, its matching original Engine scope and
/// unchanged source targets. Private construction requires real announcements.
pub struct Ready<'pils, S> {
    client: Client<'pils, 32>,
    identity: Identity<'pils>,
    scope: S,
    source: Budget,
}
impl<'pils, S> Ready<'pils, S> {
    /// Actual independent PILS source observation, not the Owner's MQ epoch.
    pub fn identity(&self) -> Identity<'pils> {
        self.identity
    }
    /// Actual Engine allocation checked at ready admission.
    pub fn scope(&self) -> &S {
        &self.scope
    }
    /// Original source targets, including time spent connecting and waiting.
    pub fn source_bounds(&self) -> Budget {
        self.source
    }
    /// Transfer the original actual client once. Runtime construction must
    /// retain these source targets and recheck the current exact Owner scope.
    pub fn into_parts(self) -> (Client<'pils, 32>, S, Budget) {
        (self.client, self.scope, self.source)
    }
}

/// Explicitly polled actual source attachment and initial public announcement.
/// It owns one native client, never an MQ per neighbour or an autonomous task.
#[must_use = "poll or close the original source; dropping it cannot yield Ready"]
pub struct Bootstrap<'pils> {
    client: Option<Client<'pils, 32>>,
    clock: Arc<dyn RuntimeClock>,
    source: Budget,
    initial: Budget,
    partial: Option<Instant>,
    input: Duration,
    alarm: Option<Pin<Box<Sleep>>>,
}
fn original_bounds(start: Instant, now: u64, duration: Duration) -> Result<Budget, Error> {
    let us = u64::try_from(duration.as_micros()).map_err(|_| Error::Overflow)?;
    if us == 0 {
        return Err(Error::InvalidInput);
    }
    Ok(Budget {
        until: AbsoluteTime::from_micros(
            now.checked_add(us)
                .filter(|n| *n != u64::MAX)
                .ok_or(Error::Overflow)?,
        ),
        hard: start.checked_add(duration).ok_or(Error::Overflow)?,
    })
}
fn live(budget: Budget, now: u64) -> bool {
    now < budget.until.as_micros() && Instant::now() < budget.hard
}

impl<'pils> Bootstrap<'pils> {
    /// Capture both original budgets before client construction. Only the real
    /// supplied CLIENT source and explicit configured PILS profile are used.
    pub fn new(
        instance: &'pils mut Instance,
        endpoint: EndpointSource,
        policy: Policy,
    ) -> Result<Self, Failure> {
        let start = Instant::now();
        let clock = endpoint.clock();
        let now = clock.sample()?.now.as_micros();
        let source = original_bounds(start, now, policy.source)?;
        let mut initial = original_bounds(start, now, policy.initial)?;
        initial.until = initial.until.min(source.until);
        initial.hard = initial.hard.min(source.hard);
        if !live(initial, now) || policy.input.is_zero() {
            return Err(Error::Deadline.into());
        }
        let mut client = Client::new(
            instance,
            endpoint,
            policy.profile,
            policy.client,
            policy.hello,
        )?;
        if Instant::now() >= initial.hard {
            let _original = client.close();
            return Err(Error::Deadline.into());
        }
        Ok(Self {
            client: Some(client),
            clock,
            source,
            initial,
            partial: None,
            input: policy.input,
            alarm: None,
        })
    }
    fn native_guard(&mut self, cx: &mut Context<'_>) -> Result<(), Error> {
        let hard = self
            .partial
            .map_or(self.initial.hard, |at| at.min(self.initial.hard));
        if Instant::now() >= hard {
            return Err(Error::Deadline);
        }
        let alarm = self
            .alarm
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(hard)));
        if alarm.deadline() != hard {
            alarm.as_mut().reset(hard);
        }
        let _registered = alarm.as_mut().poll(cx);
        Ok(())
    }
    fn ready<S>(
        &mut self,
        now: Option<u64>,
        attach: &mut impl FnMut(
            Identity<'pils>,
            &Arc<dyn RuntimeClock>,
            u64,
        ) -> Result<Option<S>, Failure>,
    ) -> Result<Option<Ready<'pils, S>>, Failure> {
        let client = self.client.as_ref().ok_or(Error::Closed)?;
        // Keep a partial frame and its original first-byte deadline together.
        if self.partial.is_some() || !client.is_idle() {
            return Ok(None);
        }
        let Some(identity) = client.identity() else {
            return Ok(None);
        };
        if client.epoch() != Some(identity.epoch()) {
            return Err(Error::Stale.into());
        }
        self.initial.check_native()?;
        let now = match now {
            Some(now) => now,
            None => self.clock.sample()?.now.as_micros(),
        };
        if !live(self.initial, now)
            || !live(self.source, now)
            || now >= identity.expiration().as_micros()
        {
            return Err(Error::Deadline.into());
        }
        let Some(scope) = attach(identity, &self.clock, now)? else {
            return Ok(None);
        };
        self.initial.check_native()?;
        let client = self.client.take().ok_or(Error::Closed)?;
        self.alarm = None;
        Ok(Some(Ready {
            client,
            identity,
            scope,
            source: self.source,
        }))
    }
    /// Drive at most one real native progress item. Call after the enclosing
    /// caller guards. The attachment check receives this source's original
    /// identity, clock and current UTC. Return the exact enclosing scope only
    /// once its identity and native input are ready; otherwise retain this source.
    pub fn poll<S>(
        &mut self,
        cx: &mut Context<'_>,
        mut attach: impl FnMut(
            Identity<'pils>,
            &Arc<dyn RuntimeClock>,
            u64,
        ) -> Result<Option<S>, Failure>,
    ) -> Poll<Result<Ready<'pils, S>, Failure>> {
        let result = (|| {
            if self.client.is_none() {
                return Err(Error::Closed.into());
            }
            self.native_guard(cx)?;
            let now = self.clock.sample()?.now.as_micros();
            if !live(self.initial, now) || !live(self.source, now) {
                return Err(Error::Deadline.into());
            }
            if let Some(ready) = self.ready(Some(now), &mut attach)? {
                return Ok(Some(ready));
            }
            let progress = {
                let client = self.client.as_mut().ok_or(Error::Closed)?;
                let wait = client.drive(None);
                let mut wait = std::pin::pin!(wait);
                wait.as_mut().poll(cx)
            };
            match progress {
                Poll::Pending => return Ok(None),
                Poll::Ready(Err(error)) => return Err(Box::new(error) as Failure),
                Poll::Ready(Ok(Progress::Lost { cause, .. })) => {
                    return Err(Box::new(SourceLoss(cause)));
                }
                // The native client retains this failed attempt's backoff.
                // Continue the same source under its original bootstrap budget.
                Poll::Ready(Ok(Progress::ConnectRetry { .. })) => {}
                Poll::Ready(Ok(Progress::Unavailable(error))) => return Err(Box::new(error)),
                Poll::Ready(Ok(Progress::Closed)) => return Err(Error::Closed.into()),
                Poll::Ready(Ok(Progress::Activity { read_bytes, .. })) => {
                    if read_bytes != 0 && self.partial.is_none() {
                        self.partial = Some(
                            Instant::now()
                                .checked_add(self.input)
                                .ok_or(Error::Overflow)?
                                .min(self.initial.hard),
                        );
                    }
                }
                Poll::Ready(Ok(Progress::Inbound(_))) => self.partial = None,
                Poll::Ready(Ok(_)) => {}
            }
            self.native_guard(cx)?;
            if let Some(ready) = self.ready(None, &mut attach)? {
                return Ok(Some(ready));
            }
            // Actual consumed progress may leave another buffered native item;
            // register a continuation without spinning on an idle port.
            cx.waker().wake_by_ref();
            Ok(None)
        })();
        match result {
            Ok(Some(ready)) => Poll::Ready(Ok(ready)),
            Ok(None) => Poll::Pending,
            Err(error) => {
                self.close();
                Poll::Ready(Err(error))
            }
        }
    }
    /// Physically close this original client without sampling a clock. No
    /// admitted crypto mutation or worker debt is hidden in bootstrap.
    pub fn close(&mut self) {
        if let Some(mut client) = self.client.take() {
            let _original = client.close();
        }
        self.alarm = None;
        self.partial = None;
    }
}
