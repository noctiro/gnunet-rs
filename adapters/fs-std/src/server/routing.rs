//! Native FS routing transitions over original owners.
use super::{
    Arc, CLIENT_PUT_PREFIX, ClientPut, Context, Error, Event, FailureScope, Instant,
    LocationSigner, OwnedFrame, PeerProgress, PeerReply, PeerResult, PeerRouter, PeerShutdown,
    Poll, ProtocolError, ProviderFailure, Response, RetainedPeerReply, Route, RouteAdmission,
    Server, Service, StorePort, fs_cadet, peers,
};
impl PeerReply {
    /// Decode the retained original shape without replacing its raw bytes.
    fn local_input(&self) -> Result<ClientPut<'_>, ProtocolError> {
        match self {
            Self::Local(frame) => {
                let Response::Put(put) = Response::decode(frame.bytes())? else {
                    return Err(ProtocolError::Malformed);
                };
                Ok(put)
            }
            Self::Cadet { frame, metadata } => {
                let reply = fs_cadet::Reply::decode(frame.bytes())?;
                Ok(ClientPut {
                    block_type: reply.block_type,
                    expiration: reply.expiration,
                    // The original peer frame has none of these fields.
                    // Copy only the provider's explicit local observations.
                    last_transmission: metadata.last_transmission,
                    num_transmissions: metadata.num_transmissions,
                    respect_offered: metadata.respect_offered,
                    block: reply.block,
                })
            }
            Self::Gap { frame, metadata } => {
                let reply = gnunet_wire::official::fs_gap::Put::decode(frame.bytes())?;
                Ok(ClientPut {
                    block_type: reply.block_type,
                    expiration: reply.expiration,
                    // The original peer frame has none of these fields.
                    // Copy only the provider's explicit local observations.
                    last_transmission: metadata.last_transmission,
                    num_transmissions: metadata.num_transmissions,
                    respect_offered: metadata.respect_offered,
                    block: reply.block,
                })
            }
        }
    }

    fn into_payload_source(self) -> (OwnedFrame, usize) {
        match self {
            Self::Local(frame) => (frame, CLIENT_PUT_PREFIX),
            Self::Cadet { frame, .. } => (frame, fs_cadet::REPLY_PREFIX),
            Self::Gap { frame, .. } => (frame, gnunet_wire::official::fs_gap::PUT_PREFIX),
        }
    }
}
impl<'id, 'slots, 'seen, S: StorePort, L: LocationSigner, R: PeerRouter>
    Server<'id, 'slots, 'seen, S, L, R>
{
    pub(super) fn cancel_routes<T>(
        &mut self,
        observe: &mut impl FnMut(Event),
        retire: impl FnOnce(&mut Service<'id, 'slots, 'seen>, &mut dyn FnMut(Route<'id>)) -> T,
    ) -> T {
        let mut stop = false;
        let result = retire(&mut self.protocol, &mut |route| {
            if let Err(cause) = self.router.cancel(route.value()) {
                let cause = Arc::new(Error::Route(cause));
                stop |= self.report.remember_fatal(&cause);
                observe(Event::Fault {
                    client: Some(route.client().value()),
                    cause,
                });
            }
        });
        if stop {
            self.request_shutdown();
        }
        result
    }

    fn park_route(&mut self, route: Route<'id>, observe: &mut impl FnMut(Event)) {
        if let Err(error) = self.protocol.route_idle(route) {
            self.fault(
                Some(route.client().value()),
                Arc::new(Error::Protocol(error)),
                observe,
            );
        }
    }

    fn retain_peer_reply(&mut self, serial: u64, frame: PeerReply) {
        if let Some(route) = self.protocol.current_route(serial) {
            self.peer_reply = Some(RetainedPeerReply {
                route,
                frame,
                ended: false,
            });
        }
    }

    fn peer_failure(&mut self, error: Arc<Error>, observe: &mut impl FnMut(Event)) {
        // A failed provider cannot remain as an unpolled source owner. Preserve
        // its primary cause independently of any actual physical close refusal.
        let error = match self.router.close() {
            Ok(()) => error,
            Err(cleanup) => {
                let scope = if error.is_fatal() {
                    FailureScope::Service
                } else {
                    FailureScope::Operation
                };
                Arc::new(Error::Route(
                    peers::PeerFailure::new(
                        peers::Backend::Provider,
                        ProviderFailure::new(Box::new(error), scope),
                        Some(cleanup),
                    )
                    .into_failure(),
                ))
            }
        };
        self.report.peer_shutdown = Some(PeerShutdown::Retired);
        self.report.peer_failure = Some(error.clone());
        self.fault(None, error, observe);
        self.peer_failed = true;
        let retained = self.peer_reply.as_mut().map(|reply| {
            reply.ended = true;
            reply.route
        });
        self.cancel_routes(observe, |protocol, cancel| {
            protocol.park_peer_routes(retained, cancel);
        });
    }
    /// Recover the explicit failed provider only after its retained original
    /// result has settled. Recovery never replays an old route or changes IDs.
    pub fn recover_peer_router(
        &mut self,
        recover: impl FnOnce(&mut R) -> Result<(), ProviderFailure>,
    ) -> Result<(), Arc<Error>> {
        if self.closing
            || !self.peer_failed
            || self.protocol.owned_routes() != 0
            || self.peer_reply.is_some()
        {
            return Err(Arc::new(Error::Protocol(ProtocolError::WouldBlock)));
        }
        recover(&mut self.router).map_err(|error| Arc::new(Error::Route(error)))?;
        self.peer_failed = false;
        self.peer_shutdown_requested = false;
        self.report.peer_shutdown = None;
        self.tick.as_mut().reset(Instant::now());
        Ok(())
    }
    pub(super) fn poll_routes(
        &mut self,
        cx: &mut Context<'_>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<()> {
        if self.ports_closed {
            return Poll::Pending;
        }
        let mut io_progress = false;
        let deliver = self.peer_reply.is_none();
        if !self.peer_failed {
            match self.router.poll(cx, deliver) {
                Poll::Pending => {}
                Poll::Ready(Ok(PeerProgress::Activity)) => io_progress = true,
                Poll::Ready(Ok(PeerProgress::Reply { route, frame })) if deliver => {
                    self.retain_peer_reply(route, PeerReply::Local(frame));
                    io_progress = true;
                }
                Poll::Ready(Ok(PeerProgress::CadetReply {
                    route,
                    frame,
                    metadata,
                })) if deliver => {
                    self.retain_peer_reply(route, PeerReply::Cadet { frame, metadata });
                    io_progress = true;
                }
                Poll::Ready(Ok(PeerProgress::GapReply {
                    route,
                    frame,
                    metadata,
                })) if deliver => {
                    self.retain_peer_reply(route, PeerReply::Gap { frame, metadata });
                    io_progress = true;
                }
                Poll::Ready(Ok(
                    PeerProgress::Reply { .. }
                    | PeerProgress::CadetReply { .. }
                    | PeerProgress::GapReply { .. },
                )) => {
                    self.peer_failure(Arc::new(Error::Protocol(ProtocolError::Capacity)), observe);
                    io_progress = true;
                }
                Poll::Ready(Ok(PeerProgress::Ended(serial))) => {
                    if let Some(reply) = self
                        .peer_reply
                        .as_mut()
                        .filter(|reply| reply.route.value() == serial)
                    {
                        reply.ended = true;
                    } else if let Some(route) = self.protocol.current_route(serial) {
                        self.park_route(route, observe);
                    }
                    io_progress = true;
                }
                Poll::Ready(Err(error)) => {
                    self.peer_failure(Arc::new(Error::Route(error)), observe);
                    io_progress = true;
                }
            }
        }
        if !self.closing
            && !self.peer_failed
            && let Some(serial) = self.router.input_needed()
        {
            let result = if let Some(route) = self.protocol.current_route(serial) {
                self.protocol
                    .route_snapshot(route)
                    .map_err(|e| Arc::new(Error::Protocol(e)))
                    .and_then(|(search, seen)| {
                        self.router
                            .refresh(serial, search, seen)
                            .map_err(|e| Arc::new(Error::Route(e)))
                    })
            } else {
                Err(Arc::new(Error::Protocol(ProtocolError::StaleGeneration)))
            };
            if let Err(error) = result {
                // No current original input means no first admission. Physical
                // retirement preserves the exact provider cause/cleanup and
                // cannot turn a stale request into a different client route.
                self.peer_failure(error, observe);
            }
            io_progress = true;
        }
        if let Some(held) = self.peer_reply.take() {
            if !self.ready(held.route.client()) {
                self.peer_reply = Some(held);
                return if io_progress {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                };
            }
            let RetainedPeerReply {
                route,
                frame,
                ended,
            } = held;
            let result = (|| {
                let put = frame
                    .local_input()
                    .map_err(|e| Arc::new(Error::Protocol(e)))?;
                let now = self.now()?;
                match self
                    .protocol
                    .prepare_peer(route, put, now)
                    .map_err(|e| Arc::new(Error::Protocol(e)))?
                {
                    PeerResult::Ignored(reason) => observe(Event::Skipped {
                        query: route.query_id().value(),
                        reason,
                    }),
                    PeerResult::Reply(reply) => {
                        let (frame, prefix) = frame.into_payload_source();
                        self.queue_reply(reply, frame, prefix)?;
                        self.report.peer_results = self.report.peer_results.saturating_add(1);
                        self.release_done(route.query_id(), observe)?;
                    }
                }
                Ok(())
            })();
            if let Err(error) = result {
                self.fault(Some(route.client().value()), error, observe);
                self.close_client(route.client(), observe);
            }
            if ended && self.protocol.current_route(route.value()) == Some(route) {
                self.park_route(route, observe);
            }
            return Poll::Ready(());
        }
        if self.closing
            || self.peer_failed
            || self.protocol.owned_routes() >= self.limits.route_slots
        {
            return if io_progress {
                Poll::Ready(())
            } else {
                Poll::Pending
            };
        }
        let route = match self.protocol.next_route() {
            Ok(Some(r)) => r,
            Ok(None) => {
                return if io_progress {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                };
            }
            Err(e) => {
                self.fault(None, Arc::new(Error::Protocol(e)), observe);
                self.closing = true;
                return Poll::Ready(());
            }
        };
        let result = self
            .protocol
            .route_snapshot(route)
            .map_err(|e| Arc::new(Error::Protocol(e)))
            .and_then(|(search, seen)| {
                self.router
                    .start(route.value(), search, seen)
                    .map_err(|e| Arc::new(Error::Route(e)))
            });
        match result {
            Ok(RouteAdmission::Queued) => {}
            Ok(RouteAdmission::Idle | RouteAdmission::Refused) => {
                self.park_route(route, observe);
            }
            Err(e) => {
                self.fault(Some(route.client().value()), e, observe);
                self.park_route(route, observe);
            }
        }
        Poll::Ready(())
    }
}
