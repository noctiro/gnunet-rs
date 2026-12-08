//! Resolve official queue labels using native sockets and live endpoint state.
use crate::{address::QueueDestination, discovery::validation::Scoped, socket::PeerTarget};
use gnunet_service_runtime::network::{LinkLocalEndpoint, link_local_zone};
use std::{io, net::SocketAddr};

use super::{
    Activity, AddressUse, Communicator, DatagramSocket, Endpoint, EndpointAdmission,
    EndpointPlanError, Error, Failure, IpFamily, Origin, OwnedFrame, PeerId, frozen, transport,
};

pub(super) enum Route {
    Existing {
        live: bool,
    },
    New {
        target: PeerTarget,
        socket: usize,
        discovery: Option<Scoped>,
    },
}

impl Communicator<'_> {
    pub(super) fn create_queue(
        &mut self,
        request: [u8; 4],
        peer: PeerId,
        destination: Result<QueueDestination, Error>,
        now: u64,
        classify: &mut impl FnMut(SocketAddr) -> io::Result<u32>,
    ) -> Result<Activity, Failure> {
        let route = destination.and_then(|target| self.queue_route(peer, target, now));
        let (accepted, activity) = match route {
            Ok(Route::Existing { live }) => (live, Activity::Command),
            Ok(Route::New {
                target,
                socket,
                discovery,
            }) => match self.prepare_endpoint_on(peer, target, socket, now, classify) {
                Ok(EndpointAdmission::New(plan)) => {
                    let reply = created(request, true)?;
                    if let Some(scope) = discovery {
                        self.discovery
                            .as_mut()
                            .ok_or(Error::Stale)?
                            .validations
                            .install_lease(scope, plan.lease())?;
                    }
                    self.commit_endpoint(plan)?;
                    self.push(reply, Origin::Effect)?;
                    return Ok(Activity::Command);
                }
                Ok(EndpointAdmission::Live) => (true, Activity::Command),
                Ok(EndpointAdmission::Retiring) => (false, Activity::Command),
                Err(EndpointPlanError::Protocol(
                    Error::InvalidInput
                    | Error::NotReady
                    | Error::Capacity
                    | Error::TooLarge
                    | Error::Authentication,
                )) => (false, Activity::Command),
                Err(EndpointPlanError::Classification(error)) => (
                    false,
                    Activity::ClassificationFailed {
                        peer,
                        target: target.address(),
                        operation: AddressUse::Create { request },
                        error,
                    },
                ),
                Err(EndpointPlanError::Protocol(error)) => return Err(error.into()),
            },
            Err(_) => (false, Activity::Command),
        };
        self.push(created(request, accepted)?, Origin::Effect)?;
        Ok(activity)
    }

    pub(super) fn queue_route(
        &self,
        peer: PeerId,
        destination: QueueDestination,
        now: u64,
    ) -> Result<Route, Error> {
        match destination {
            QueueDestination::Portable(endpoint) => {
                let mut existing = self.endpoints.contacts(peer, endpoint.address());
                if let Some((_, first)) = existing.next() {
                    return Ok(Route::Existing {
                        live: self.reusable(first, now)
                            || existing.any(|(_, endpoint)| self.reusable(endpoint, now)),
                    });
                }
                let (socket, local) = self
                    .default_for(IpFamily::from(endpoint.address()))
                    .ok_or(Error::NotReady)?;
                Ok(Route::New {
                    target: local.portable_target(endpoint)?,
                    socket,
                    discovery: None,
                })
            }
            QueueDestination::LinkLocal(target) => self.scoped_route(peer, target, now),
        }
    }

    fn default_for(&self, family: IpFamily) -> Option<(usize, &DatagramSocket)> {
        // Communicator construction admits at most one default per family.
        self.sockets
            .defaults()
            .iter()
            .enumerate()
            .find(|(_, socket)| socket.family() == family && !socket.is_closed())
    }

    fn reusable(&self, endpoint: &Endpoint, now: u64) -> bool {
        self.endpoints.live_at(endpoint, now)
            && self
                .sockets
                .get(endpoint.socket())
                .is_some_and(|socket| socket.owns_target(endpoint.native_target()))
    }

    fn scoped_route(
        &self,
        peer: PeerId,
        target: LinkLocalEndpoint,
        now: u64,
    ) -> Result<Route, Error> {
        let bound = self.default_for(IpFamily::V6).and_then(|(socket, local)| {
            local.bound_link_target(target).map(|route| (socket, route))
        });
        let bound_zone = bound.and_then(|(_, route)| link_local_zone(route.address()));
        let mut live_zone = None;
        let mut retiring = false;
        for (_, endpoint) in self.endpoints.for_peer_from(peer, 0) {
            let address = endpoint.target();
            if !target.matches(address) {
                continue;
            }
            let Some(zone) = link_local_zone(address) else {
                continue;
            };
            if bound_zone.is_some_and(|explicit| explicit != zone) {
                continue;
            }
            if self.reusable(endpoint, now) {
                // A label never chooses between two local links. An explicit
                // bind may narrow the search; endpoint order may not.
                if live_zone.is_some_and(|live| live != zone) {
                    return Err(Error::NotReady);
                }
                live_zone = Some(zone);
            } else {
                retiring = true;
            }
        }
        if live_zone.is_some() || retiring {
            return Ok(Route::Existing {
                live: live_zone.is_some(),
            });
        }
        if let Some((socket, target)) = bound {
            return Ok(Route::New {
                target,
                socket,
                discovery: None,
            });
        }
        let state = self.discovery.as_ref().ok_or(Error::NotReady)?;
        let scope = state
            .validations
            .resolve(peer, target, now)?
            .ok_or(Error::NotReady)?;
        let socket = scope.socket();
        if self
            .sockets
            .defaults()
            .get(socket)
            .is_none_or(|native| !native.owns_target(scope.target()))
        {
            return Err(Error::NotReady);
        }
        Ok(Route::New {
            target: scope.target(),
            socket,
            discovery: Some(scope),
        })
    }
}

fn created(request: [u8; 4], accepted: bool) -> Result<OwnedFrame, Error> {
    frozen(8, |out| transport::created(request, accepted, out))
}
