//! Actual shared Resolver broker ports. One subscription belongs to one driver;
//! no DNS request, socket or detached task is created by clock adaptation.
use crate::{
    program::{Failure, ResolverConnect},
    reporting::Reporter,
};
use gnunet_resolver_broker::{BrokerError, Context as Broker, Driver, Progress};
use std::{
    error::Error,
    fmt,
    task::{Context, Poll},
};
use tokio::time::Instant;
mod command;
pub use command::{
    Command, CommandResolver, Resolved, Session, TaskOutcome, TaskResolver, run_resolved, run_task,
};

impl<const R: usize, const N: usize> ResolverConnect for Broker<R, N> {
    fn connect(&mut self, configuration: gnunet_config::Configuration) -> Result<(), Failure> {
        Broker::connect(self, configuration).map_err(Failure::Broker)
    }
}

type Cause = Box<dyn Error>;

/// Keeps the first disconnect failure across early returns from a service loop.
#[derive(Default)]
pub struct ResolverCleanup(Option<Box<BrokerError>>);

impl ResolverCleanup {
    /// Adopt the original driver without starting a task or opening another MQ.
    pub fn attach<const REQUESTS: usize, const ANSWERS: usize>(
        &mut self,
        driver: Driver<REQUESTS, ANSWERS>,
        activity_site: &'static str,
    ) -> Resolver<'_, REQUESTS, ANSWERS> {
        Resolver {
            driver: Some(driver),
            cleanup: self,
            activity_site,
        }
    }

    /// Combine an early exit with any disconnect failure not already collected
    /// by [`Resolver::retire`]. The application error remains the primary cause.
    pub fn finish<T>(self, service: &'static str, result: Result<T, Cause>) -> Result<T, Cause> {
        match self.0 {
            Some(resolver) => Err(Box::new(Failed {
                service,
                original: result.err(),
                resolver,
            })),
            None => result,
        }
    }
}

#[derive(Debug)]
struct Failed {
    service: &'static str,
    original: Option<Cause>,
    resolver: Box<BrokerError>,
}

impl fmt::Display for Failed {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "{} original={:?}; independent Resolver close={}",
            self.service, self.original, self.resolver
        )
    }
}

impl Error for Failed {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.original.as_deref().or(Some(self.resolver.as_ref()))
    }
}

/// A caller-polled Resolver whose physical owner retires even on early return.
pub struct Resolver<'a, const REQUESTS: usize, const ANSWERS: usize> {
    driver: Option<Driver<REQUESTS, ANSWERS>>,
    cleanup: &'a mut ResolverCleanup,
    activity_site: &'static str,
}

impl<const REQUESTS: usize, const ANSWERS: usize> Resolver<'_, REQUESTS, ANSWERS> {
    /// Access the original shared context without starting another connection.
    pub fn context(&self) -> Result<Broker<REQUESTS, ANSWERS>, BrokerError> {
        Ok(self
            .driver
            .as_ref()
            .ok_or(BrokerError::OwnerLost)?
            .context())
    }

    /// Poll once against the caller's original deadline. A closed driver stays pending.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        reports: &Reporter,
        deadline: Option<Instant>,
    ) -> Poll<Result<Progress, BrokerError>> {
        let Some(driver) = &mut self.driver else {
            return Poll::Pending;
        };
        let driving = driver.drive_waiting(deadline, |event| {
            reports.debug(self.activity_site, format_args!("Resolver: {event:?}"))
        });
        std::pin::pin!(driving).poll(cx)
    }

    /// Disconnect at most once and release the driver even if disconnect fails.
    pub fn close(&mut self) {
        if let Some(mut driver) = self.driver.take()
            && let Err(error) = driver.disconnect()
        {
            self.cleanup.0.get_or_insert_with(|| Box::new(error));
        }
    }

    /// Collect the disconnect error for the application's own shutdown report.
    #[must_use]
    pub fn retire(mut self) -> Option<Cause> {
        self.collect_failure()
    }

    fn collect_failure(&mut self) -> Option<Cause> {
        self.close();
        self.cleanup.0.take().map(|error| error as Cause)
    }
}

impl<const REQUESTS: usize, const ANSWERS: usize> Drop for Resolver<'_, REQUESTS, ANSWERS> {
    fn drop(&mut self) {
        self.close();
    }
}
