use super::{Application, CloseCause, Event, Failure, Progress, Server, Session, clock::Clock};
use crate::{challenge, deadline::Bounds};
use gnunet_nat::state::{Source, SourceIds};
use gnunet_service_runtime::{clock::RuntimeClock, network::SocketPolicy};
use std::{
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

pub(super) struct TestService {
    pub(super) owner: challenge::Owner,
    clock: Clock,
    sources: SourceIds,
}

impl TestService {
    pub(super) fn new(
        settings: challenge::Settings,
        clock: Arc<dyn RuntimeClock>,
        socket_policy: SocketPolicy,
    ) -> Result<Self, Failure> {
        Ok(Self {
            clock: Clock::new(clock.clone())?,
            owner: challenge::Owner::new(settings, clock, socket_policy)?,
            sources: SourceIds::new()?,
        })
    }

    pub(super) fn admit(&mut self, lifetime: Duration) -> Result<(Source, Session), Failure> {
        let bounds = Bounds::after(self.owner.clock().as_ref(), lifetime)?;
        Ok((self.sources.issue()?, Session::WaitingForTest(bounds)))
    }

    pub(super) fn check_admission(&self, bounds: Bounds) -> Result<(), Failure> {
        bounds.check(self.owner.clock().as_ref())?;
        Ok(())
    }
}

impl Server {
    pub(super) fn poll_test(
        &mut self,
        cx: &mut Context<'_>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Failure>> {
        let Application::Test(test) = &mut self.application else {
            return Poll::Pending;
        };
        if self.shutdown.is_some() && self.peers.is_empty() {
            test.owner.shutdown();
            if test.owner.pending() == 0 {
                return Poll::Ready(Ok(Progress::Stopped));
            }
        }
        let now = ready!(test.clock.poll(cx))?;
        let expired = self.peers.ordered_from(0).find_map(|(slot, peer)| {
            peer.session
                .test_bounds()
                .is_some_and(|bounds| now >= bounds.expires())
                .then_some(slot)
        });
        if let Some(slot) = expired {
            self.close_slot(slot, CloseCause::Deadline, observe);
            return Poll::Ready(Ok(Progress::Activity));
        }
        test.owner
            .poll(cx, now, &mut |event| self.report.challenge(event, observe))
            .map(|()| Ok(Progress::Activity))
    }
}
