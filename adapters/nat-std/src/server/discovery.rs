//! Source-owned NAT delivery and provider freshness at the socket boundary.
use super::{
    Application, Class, CloseCause, Configuration, Event, EventKind, Failure, Fault, Peer, Profile,
    Progress, ProviderPorts, Server, Session, Settings, Source,
    clock::Clock,
    delivery::{Delivery, Step},
    nat, state,
};
use crate::manager::Manager;
use std::{
    task::{Context, Poll, ready},
    time::Duration,
};

pub(super) struct Subscription {
    pub(super) delivery: Delivery,
    // A buried address can require several official changes on this stream.
    resume: Option<EventKind>,
}

pub(super) struct Discovery {
    pub(super) profile: Profile,
    pub(super) manager: Manager,
    pub(super) stopped: bool,
    leases_per_source: usize,
    clock: Clock,
}

impl Discovery {
    pub(super) fn new(
        profile: Profile,
        config: Configuration,
        settings: Settings,
        core: state::Limits,
        providers: ProviderPorts,
    ) -> Result<Self, Failure> {
        let source_clock = providers.resolver.clock();
        let clock = Clock::new(source_clock.clone())?;
        let manager = Manager::new_with_socket_policy(
            config,
            settings,
            core,
            providers.resolver,
            source_clock,
            providers.changes,
            providers.socket_policy,
        )?;
        Ok(Self {
            profile,
            manager,
            stopped: false,
            leases_per_source: core.advertised_per_source,
            clock,
        })
    }

    pub(super) fn admit(&mut self) -> Result<(Source, Session), Failure> {
        let source = self.manager.source_attached()?;
        let subscription = Subscription {
            delivery: Delivery::new(self.leases_per_source),
            resume: None,
        };
        Ok((source, Session::Nat(subscription)))
    }

    /// Prepare at most one frame. A physical write or its cancellation must
    /// settle before this source can decide which address change comes next.
    pub(super) fn prepare_output(
        &mut self,
        peer: &mut Peer,
        admit: bool,
        lifetime: Duration,
        observe: &mut impl FnMut(Event),
    ) -> Result<bool, CloseCause> {
        if let Some(front) = peer.io.front_origin() {
            if let Some(EventKind::AddressChange { added: true, value }) = front.notification
                && !self.manager.advertised(peer.source, value)
            {
                if peer.io.written_prefix_bytes() != 0 {
                    return Err(CloseCause::AddressWithdrawn);
                }
                peer.io
                    .send_queue()
                    .remove_unwritten_by_origin(|origin| origin.write == front.write, |_, _| {});
                return Ok(true);
            }
            return Ok(false);
        }
        if !admit {
            return Ok(false);
        }
        self.next_output(peer, lifetime, observe)
            .map_err(|error| CloseCause::Protocol(error.into()))
    }

    fn next_output(
        &mut self,
        peer: &mut Peer,
        lifetime: Duration,
        observe: &mut impl FnMut(Event),
    ) -> Result<bool, Fault> {
        let Session::Nat(subscription) = &mut peer.session else {
            return Err(Fault::StaleGeneration);
        };
        let Some(trigger) = subscription
            .resume
            .take()
            .or_else(|| self.manager.take_notification_for(peer.source))
        else {
            return Ok(false);
        };
        let desired = self
            .manager
            .core()
            .registration(peer.source)?
            .ok_or(Fault::StaleGeneration)?
            .advertised;
        if let Step::Send { kind, revisit } = subscription.delivery.plan(trigger, desired)? {
            subscription.resume = revisit.then_some(trigger);
            observe(enqueue(peer, self.profile, kind, lifetime)?);
        }
        Ok(true)
    }
}

fn enqueue(
    peer: &mut Peer,
    profile: Profile,
    kind: EventKind,
    lifetime: Duration,
) -> Result<Event, Fault> {
    let mut address = [0u8; 28];
    let (endpoint, change) = match kind {
        EventKind::AddressChange { added, value } => {
            (value.address.wire(), Some((added, value.class)))
        }
        EventKind::GlobalHint { ip } => (
            nat::Address::V4 { ip, port: 0 },
            Some((
                true,
                nat::AddressClass(nat::AddressClass::EXTERN.0 | nat::AddressClass::GLOBAL.0),
            )),
        ),
        EventKind::Reverse { remote } => (remote.wire(), None),
    };
    let n = endpoint.encode(profile, &mut address)?;
    let raw = nat::RawAddress::decode(&address[..n], profile)?;
    let response = match change {
        Some((added, class)) => nat::Response::AddressChange {
            add_remove: i32::from(added),
            class,
            address: raw,
        },
        None => nat::Response::Reverse { remote: raw },
    };
    let len = response.encoded_len(profile)?;
    peer.enqueue(lifetime, Some(kind), |mut queue, origin| {
        queue.enqueue_encoded(len, origin, Class::Ordinary, |out| {
            response.encode(profile, out)
        })
    })
}

impl Server {
    pub(super) fn poll_providers(
        &mut self,
        cx: &mut Context<'_>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Option<Progress>, Failure>> {
        let Application::Discovery(discovery) = &mut self.application else {
            return Poll::Ready(Ok(None));
        };
        let now = ready!(discovery.clock.poll(cx))?;
        discovery.manager.maintain(now)?;
        if self.shutdown.is_some() && self.peers.is_empty() && !discovery.stopped {
            discovery
                .manager
                .shutdown(&mut |event| self.report.discovery(event, observe))?;
            discovery.stopped = true;
        }
        Poll::Ready(Ok(
            (discovery.stopped && discovery.manager.pending() == 0).then_some(Progress::Stopped)
        ))
    }
}
