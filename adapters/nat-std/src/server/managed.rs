//! Network work and clock ownership for NAT registration and challenges.
use super::{
    Bounds, Configuration, Failure, Profile, ProviderPorts, Session, Settings, Source, state,
};
use crate::manager::Manager;
use gnunet_service_runtime::clock::{ClockSubscription, RuntimeClock};
use std::{
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

#[derive(Clone, Copy)]
pub(super) enum Protocol {
    Nat(Profile),
    Test,
}

pub(super) struct Managed {
    pub(super) protocol: Protocol,
    pub(super) manager: Manager,
    pub(super) blocked: Option<state::Event>,
    pub(super) first: bool,
    pub(super) stopped: bool,
    clock: Arc<dyn RuntimeClock>,
    subscription: Box<dyn ClockSubscription>,
    revision: u64,
}

impl Managed {
    pub(super) fn new(
        protocol: Protocol,
        config: Configuration,
        settings: Settings,
        core: state::Limits,
        providers: ProviderPorts,
    ) -> Result<Self, Failure> {
        let clock = providers.resolver.clock();
        let subscription = clock.subscribe()?;
        let revision = clock.sample()?.revision;
        let manager = Manager::new_with_socket_policy(
            config,
            settings,
            core,
            providers.resolver,
            clock.clone(),
            providers.changes,
            providers.socket_policy,
        )?;
        Ok(Self {
            protocol,
            manager,
            blocked: None,
            first: false,
            stopped: false,
            clock,
            subscription,
            revision,
        })
    }

    pub(super) fn admit(
        &mut self,
        transient_lifetime: Duration,
    ) -> Result<(Source, Session), Failure> {
        let session = match self.protocol {
            Protocol::Nat(profile) => Session::Nat(profile),
            Protocol::Test => {
                Session::WaitingForTest(Bounds::after(&*self.clock, transient_lifetime)?)
            }
        };
        Ok((self.manager.source_attached()?, session))
    }

    pub(super) fn clock(&mut self, cx: &mut Context<'_>) -> Poll<Result<u64, Failure>> {
        match self.subscription.poll_changed(cx, self.revision) {
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
            Poll::Ready(Ok(sample)) => self.revision = sample.revision,
            Poll::Pending => {}
        }
        let sample = self.clock.sample()?;
        match self.subscription.poll_changed(cx, sample.revision) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error.into())),
            Poll::Ready(Ok(_)) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Pending => {
                self.revision = sample.revision;
                Poll::Ready(Ok(sample.now.as_micros()))
            }
        }
    }
}
