//! Admission of peer input, relay forwarding and endpoint reset observations.

use super::{
    Book, Endpoint, Event, Frame, FrameType, IncomingCreate, IncomingReset, Kind, Material,
    Neighbor, NeighborRef, Observation, Reset, ResetObservation, ResetProof, Retirement, Role,
    Route, RoutePath, RouteRecord, RouteState, StagedFrame, connection_id,
};
use crate::statistics::Metric;
use core::{mem, num::NonZeroU64, ops::ControlFlow};
use gnunet_crypto::{EddsaPublicKey, EddsaSignature};
use gnunet_types::{Error, MonoInstant};
#[cfg(feature = "shared-frame")]
use gnunet_wire::official::FrameView;
use gnunet_wire::official::cadet_peer::{
    CONNECTION_CONTROL_LEN, CONNECTION_INITIATOR_PURPOSE, ConnectionInitiatorPurpose, PathPeers,
    PeerMessage,
};

struct Create<'message> {
    message: PeerMessage<'message>,
    path: PathPeers<'message>,
    connection: [u8; 32],
    material: Material,
}

impl<'message> Create<'message> {
    fn from_message(message: PeerMessage<'message>) -> Option<Self> {
        let PeerMessage::ConnectionCreate {
            options_bytes,
            has_monotime_bytes,
            monotime,
            monotime_signature,
            connection,
            path,
        } = message
        else {
            return None;
        };
        Some(Self {
            message,
            path,
            connection,
            material: Material {
                options: options_bytes,
                has_monotime: has_monotime_bytes,
                monotime,
                signature: monotime_signature,
            },
        })
    }
}

// Route and direction checks succeeded; the caller still needs to stage the bytes.
struct Relay<'id> {
    route: Route<'id>,
    target: NeighborRef,
    kind: FrameType,
}

impl<'id, const P: usize> Book<'id, '_, '_, P> {
    fn incoming_path(
        &self,
        source: NeighborRef,
        path: PathPeers<'_>,
    ) -> Result<RoutePath<P>, Error> {
        let path = RoutePath::new(path, self.local)?;
        if path.previous() != Some(&source.peer) {
            return Err(Error::Authentication);
        }
        Ok(path)
    }

    fn reset(
        &self,
        origin: [u8; 32],
        material: Material,
    ) -> Result<(Reset<'id>, Option<usize>), Error> {
        if !matches!(material.has_monotime, [1, 0, 0, 0] | [0, 0, 0, 1]) {
            return Ok((Reset::Absent, None));
        }
        let mut purpose = [0; 16];
        if self.reset_fenced {
            return Err(Error::OutcomeUnknown);
        }
        ConnectionInitiatorPurpose {
            monotime: material.monotime,
        }
        .encode(&mut purpose)?;
        EddsaPublicKey::from_bytes(origin).verify(
            CONNECTION_INITIATOR_PURPOSE,
            &purpose,
            &EddsaSignature::from_bytes(material.signature),
        )?;
        let Some(monotime) = NonZeroU64::new(material.monotime) else {
            return Ok((Reset::Replayed, None));
        };
        let existing = self
            .origins
            .iter()
            .position(|slot| slot.record.is_some_and(|record| record.origin == origin));
        if existing.is_some_and(|slot| {
            self.origins[slot]
                .record
                .is_some_and(|record| record.monotime >= material.monotime)
        }) {
            return Ok((Reset::Replayed, None));
        }
        let slot = existing
            .or_else(|| self.origins.iter().position(|slot| slot.record.is_none()))
            .ok_or(Error::Capacity)?;
        Ok((
            Reset::Fresh(ResetProof {
                authority: self.reset_authority(),
                origin,
                monotime,
            }),
            Some(slot),
        ))
    }
    fn stage_create_ack(
        &mut self,
        target: NeighborRef,
        connection: [u8; 32],
        reset: Reset<'id>,
        slot: Option<usize>,
        commit: &mut dyn FnMut(ResetObservation) -> Result<(), Error>,
    ) -> Result<StagedFrame, Error> {
        let ack = self.encode_frame(
            target,
            FrameType::Ack,
            PeerMessage::ConnectionCreateAck {
                reserved: 0,
                connection,
            },
        )?;
        if let (Reset::Fresh(proof), Some(slot)) = (reset, slot) {
            if let Err(error) = commit(ResetObservation {
                local: self.local,
                origin: proof.origin,
                monotime: proof.monotime,
            }) {
                self.reset_fenced = error == Error::OutcomeUnknown;
                self.frames.discard(ack.slot);
                return Err(error);
            }
            self.origins[slot].record = Some(Observation {
                origin: proof.origin,
                monotime: proof.monotime.get(),
            });
        }
        Ok(ack)
    }
    fn broken(
        &mut self,
        target: NeighborRef,
        connection: [u8; 32],
        failure: [u8; 32],
    ) -> Result<Frame<'id>, Error> {
        self.enqueue(
            target,
            None,
            FrameType::Notice,
            PeerMessage::ConnectionBroken {
                reserved: 0,
                connection,
                peer1: self.local,
                peer2: failure,
            },
        )
    }

    /// Inspect a first CREATE addressed to this book through the current
    /// confirmed previous hop. Both unsigned and signed CREATE are legal.
    /// A signed replay only loses reset authority. No route, frame or reset
    /// observation is created. Apply the same input through
    /// [`Self::receive_with_resets`] for authoritative admission.
    ///
    /// # Errors
    /// Refuses non-CREATE input, any existing CID, invalid path or signature,
    /// unavailable capacity, a stale neighbor or uncertain reset storage.
    pub fn validate_incoming_create(
        &self,
        source: Neighbor<'id>,
        message: PeerMessage<'_>,
    ) -> Result<IncomingCreate, Error> {
        let create = Create::from_message(message).ok_or(Error::InvalidInput)?;
        self.neighbor_slot(source)?;
        let path = self.incoming_path(source.reference, create.path)?;
        if !path.at_destination() {
            return Err(Error::Authentication);
        }
        if self.find_route(create.connection).is_some() {
            return Err(Error::Conflict);
        }
        if CONNECTION_CONTROL_LEN > self.frame_capacity() {
            return Err(Error::TooLarge);
        }
        if self.routes.available() == 0 || !self.frames.can_stage(CONNECTION_CONTROL_LEN) {
            return Err(Error::Capacity);
        }
        self.next_route.checked_add(1).ok_or(Error::Overflow)?;
        let origin = *path.origin();
        let reset = match self.reset(origin, create.material)?.0 {
            Reset::Absent => IncomingReset::Absent,
            Reset::Fresh(proof) => IncomingReset::Fresh(proof.monotime),
            Reset::Replayed => IncomingReset::Replayed,
        };
        Ok(IncomingCreate {
            origin,
            connection: create.connection,
            reset,
        })
    }

    /// Feed an actual structurally decoded outer frame from exactly this current
    /// CORE neighbor. Endpoint events still need their original tunnel crypto.
    pub fn receive<'message>(
        &mut self,
        source: Neighbor<'id>,
        message: PeerMessage<'message>,
        now: MonoInstant,
    ) -> Result<Event<'id, 'message>, Error> {
        self.receive_with_resets(source, message, now, |_| Ok(()))
    }

    /// Feed one original frame and publish any fresh verified signed reset.
    /// The store runs only after the book has retained room for its exact ACK.
    /// Failure withdraws that reservation and publishes no reset proof or new
    /// route. Attach recovered origin slots before using this entry point.
    pub fn receive_with_resets<'message>(
        &mut self,
        source: Neighbor<'id>,
        message: PeerMessage<'message>,
        now: MonoInstant,
        mut commit_reset: impl FnMut(ResetObservation) -> Result<(), Error>,
    ) -> Result<Event<'id, 'message>, Error> {
        self.begin_receive();
        let result = match self.prepare_receive(source, message, now, &mut commit_reset) {
            Ok(ControlFlow::Break(event)) => Ok(event),
            Ok(ControlFlow::Continue(relay)) => {
                let frame = self.encode_frame(relay.target, relay.kind, message);
                frame.and_then(|frame| self.forward(relay, frame, now))
            }
            Err(error) => Err(error),
        };
        self.finish_receive(source, connection_id(message), frame_type(message), result)
    }

    /// Validate one original wire frame and report the input effect with its bytes.
    ///
    /// An existing relay route can retain the same allocation when it fits its
    /// slot; fixed storage copies the exact validated bytes. The callback borrows
    /// the original frame for the lifetime of the effect. As with [`Self::receive`],
    /// this entry point does not publish resets to an external store.
    ///
    /// # Errors
    ///
    /// Malformed input, stale or unauthorized neighbors, and frame admission
    /// failures return an error without invoking the callback or changing the
    /// original bytes.
    #[cfg(feature = "shared-frame")]
    pub fn receive_frame<R>(
        &mut self,
        source: Neighbor<'id>,
        mut input: FrameView<'_>,
        now: MonoInstant,
        observe: impl for<'message> FnOnce(&mut Self, Event<'id, 'message>, &'message [u8]) -> R,
    ) -> Result<R, Error> {
        self.begin_receive();
        let message = PeerMessage::decode(input.bytes())?;
        let connection = connection_id(message);
        let kind = frame_type(message);
        let result = match self.prepare_receive(source, message, now, &mut |_| Ok(())) {
            Ok(ControlFlow::Break(event)) => Ok(event),
            Ok(ControlFlow::Continue(relay)) => {
                let length = input.bytes().len();
                let frame = self.reserve_frame(relay.target, relay.kind, length, |frames| {
                    frames.stage_input(&mut input)
                });
                frame.and_then(|frame| self.forward(relay, frame, now))
            }
            Err(error) => Err(error),
        };
        let event = self.finish_receive(source, connection, kind, result)?;
        Ok(observe(self, event, input.bytes()))
    }

    fn begin_receive(&mut self) {
        self.frame_capacity_refused = false;
        self.refused_input = None;
    }

    fn finish_receive<R>(
        &mut self,
        source: Neighbor<'id>,
        connection: [u8; 32],
        kind: FrameType,
        result: Result<R, Error>,
    ) -> Result<R, Error> {
        if mem::take(&mut self.frame_capacity_refused) && matches!(&result, Err(Error::Capacity)) {
            self.refused_input = Some((source.reference, connection, kind));
        }
        result
    }

    fn prepare_receive<'message>(
        &mut self,
        source: Neighbor<'id>,
        message: PeerMessage<'message>,
        now: MonoInstant,
        commit_reset: &mut dyn FnMut(ResetObservation) -> Result<(), Error>,
    ) -> Result<ControlFlow<Event<'id, 'message>, Relay<'id>>, Error> {
        self.neighbor_slot(source)?;
        self.time(now)?;
        if let Some(create) = Create::from_message(message) {
            return self
                .create(source, create, now, commit_reset)
                .map(ControlFlow::Break);
        }
        let connection = connection_id(message);
        let Some(route) = self.find_route(connection) else {
            let event = match message {
                PeerMessage::ConnectionDestroy { .. } | PeerMessage::ConnectionBroken { .. } => {
                    Event::Ignored
                }
                _ => Event::Rejected {
                    reply: self.broken(source.reference, connection, [0; 32])?,
                },
            };
            return Ok(ControlFlow::Break(event));
        };
        let record = self.route_record(route)?;
        let from_prev = record.prev == Some(source.reference.allocation);
        let from_next = record.next == Some(source.reference.allocation);
        if !from_prev && !from_next {
            return Err(Error::Authentication);
        }
        if record.state.is_retired() {
            return Ok(ControlFlow::Break(Event::Ignored));
        }
        if Self::opening_expired(record, now) {
            self.close_route(route)?;
            return Ok(ControlFlow::Break(Event::Retired(route)));
        }
        if matches!(message, PeerMessage::ConnectionCreateAck { .. })
            && ((record.role == Role::Relay && !from_next) || record.role == Role::Destination)
        {
            return Err(Error::Authentication);
        }
        if record.state.awaits_create_exposure()
            && matches!(
                message,
                PeerMessage::ConnectionCreateAck { .. }
                    | PeerMessage::KeyExchange { .. }
                    | PeerMessage::KeyExchangeAuth { .. }
                    | PeerMessage::Encrypted { .. }
            )
        {
            return Ok(ControlFlow::Break(Event::Ignored));
        }
        if let PeerMessage::ConnectionBroken { peer1, peer2, .. } = message
            && !valid_broken(
                record.path.as_slice(),
                record.path.position(),
                from_prev,
                peer1,
                peer2,
            )
        {
            return Err(Error::Authentication);
        }
        if record.role == Role::Relay {
            let target = if from_prev {
                record.next_neighbor()
            } else {
                record.previous_neighbor()
            }
            .ok_or(Error::NotReady)?;
            return Ok(ControlFlow::Continue(Relay {
                route,
                target,
                kind: frame_type(message),
            }));
        }
        let event = match message {
            PeerMessage::ConnectionCreateAck { .. } => {
                if matches!(record.state, RouteState::Ready) {
                    return Ok(ControlFlow::Break(Event::Ignored));
                }
                self.confirm_route(route.reference, now)?;
                Event::Ready(route)
            }
            PeerMessage::ConnectionBroken { .. } | PeerMessage::ConnectionDestroy { .. } => {
                self.retire_route(route.reference, Retirement::Remote)?;
                Event::Retired(route)
            }
            PeerMessage::KeyExchange { .. }
            | PeerMessage::KeyExchangeAuth { .. }
            | PeerMessage::Encrypted { .. } => {
                let implicit_ready = !matches!(record.state, RouteState::Ready);
                let expected_peer = *record.endpoint_peer().ok_or(Error::Authentication)?;
                self.confirm_route(route.reference, now)?;
                Event::Endpoint(Endpoint {
                    authority: self.reset_authority(),
                    route,
                    source,
                    expected_peer,
                    message,
                    implicit_ready,
                })
            }
            PeerMessage::ConnectionCreate { .. } => return Err(Error::Malformed),
        };
        Ok(ControlFlow::Break(event))
    }

    fn forward(
        &mut self,
        relay: Relay<'id>,
        staged: StagedFrame,
        now: MonoInstant,
    ) -> Result<Event<'id, 'static>, Error> {
        let route = relay.route;
        let frame = self.commit_frame(staged, Some(route.reference));
        if relay.kind == FrameType::Notice {
            self.live_route_record_mut(route.reference)?.last_use = now;
            self.retire_route(route.reference, Retirement::Remote)?;
        } else {
            self.confirm_route(route.reference, now)?;
        }
        Ok(Event::Forwarded { route, frame })
    }
    fn create<'message>(
        &mut self,
        source: Neighbor<'id>,
        create: Create<'message>,
        now: MonoInstant,
        commit_reset: &mut dyn FnMut(ResetObservation) -> Result<(), Error>,
    ) -> Result<Event<'id, 'message>, Error> {
        let Create {
            message,
            path,
            connection,
            material,
        } = create;
        let path = self.incoming_path(source.reference, path)?;
        let destination = path.at_destination();
        let (reset, observation) = if destination {
            match self.reset(*path.origin(), material) {
                Ok(observation) => observation,
                Err(Error::Capacity) => {
                    return Ok(Event::Rejected {
                        reply: self.broken(source.reference, connection, [0; 32])?,
                    });
                }
                Err(error) => return Err(error),
            }
        } else {
            (Reset::Absent, None)
        };
        let at = match self.routes.search(&connection) {
            Err(at) => at,
            Ok(slot) => {
                let record = self.routes[slot]
                    .record
                    .as_ref()
                    .ok_or(Error::StaleGeneration)?;
                let route = self.route(Self::route_ref(slot, record));
                if record.state.is_retired() {
                    return Ok(Event::Ignored);
                }
                if record.path.as_slice() != path.as_slice()
                    || record.prev != Some(source.reference.allocation)
                {
                    return Err(Error::Conflict);
                }
                if destination {
                    let ack = self.stage_create_ack(
                        source.reference,
                        connection,
                        reset,
                        observation,
                        commit_reset,
                    )?;
                    self.commit_frame(ack, Some(route.reference));
                } else {
                    self.enqueue(
                        record.next_neighbor().ok_or(Error::NotReady)?,
                        Some(route.reference),
                        FrameType::Create,
                        message,
                    )?;
                }
                self.routes[slot]
                    .record
                    .as_mut()
                    .ok_or(Error::StaleGeneration)?
                    .last_use = now;
                if !destination {
                    self.routes.refresh_work(slot);
                }
                return Ok(Event::Duplicate { route, reset });
            }
        };
        let next = if destination {
            None
        } else {
            let next_peer = *path.next().ok_or(Error::Malformed)?;
            match self.neighbors.find(next_peer) {
                Some(next) => Some(next),
                None => {
                    return Ok(Event::Rejected {
                        reply: self.broken(source.reference, connection, next_peer)?,
                    });
                }
            }
        };
        let Some(vacancy) = self.routes.vacancy(at) else {
            return Ok(Event::Rejected {
                reply: self.broken(source.reference, connection, source.reference.peer)?,
            });
        };
        let serial = self.next_route.checked_add(1).ok_or(Error::Overflow)?;
        let role = if destination {
            Role::Destination
        } else {
            Role::Relay
        };
        let record = RouteRecord {
            serial,
            connection,
            path,
            role,
            state: if destination {
                RouteState::AckPending
            } else {
                RouteState::RelayOpening
            },
            prev: Some(source.reference.allocation),
            next: next.map(|neighbor| neighbor.allocation),
            material,
            last_use: now,
            opening_deadline: None,
            latency: None,
            samples: 0,
        };
        let initial = if destination {
            self.stage_create_ack(
                source.reference,
                connection,
                reset,
                observation,
                commit_reset,
            )?
        } else {
            self.encode_frame(next.ok_or(Error::NotReady)?, FrameType::Create, message)?
        };
        let route = self.publish_route(vacancy, record, Some(initial));
        Ok(Event::Created { route, reset })
    }

    /// Record only the same original native input actually discarded after
    /// enqueue refused a full retained frame pool. The private refusal label is
    /// consumed once; coincidentally full pools, other Capacity errors and local
    /// output retries never become dropped-input observations. No ACK is implied.
    pub fn discarded_full_buffer(&mut self, source: Neighbor<'id>, message: PeerMessage<'_>) {
        // Refusal metadata is diagnostic, but foreign domains still cannot
        // consume this original source's observation.
        if self.neighbor_slot(source).is_err() {
            return;
        }
        if self.refused_input.take()
            == Some((
                source.reference,
                connection_id(message),
                frame_type(message),
            ))
        {
            self.statistics.add(Metric::FullBuffer, 1);
        }
    }
}

fn frame_type(message: PeerMessage<'_>) -> FrameType {
    match message {
        PeerMessage::ConnectionCreate { .. } => FrameType::Create,
        PeerMessage::ConnectionCreateAck { .. } => FrameType::Ack,
        PeerMessage::ConnectionBroken { .. } | PeerMessage::ConnectionDestroy { .. } => {
            FrameType::Notice
        }
        PeerMessage::KeyExchange { .. } | PeerMessage::KeyExchangeAuth { .. } => {
            FrameType::Payload(Kind::KeyExchange)
        }
        PeerMessage::Encrypted { .. } => FrameType::Payload(Kind::Encrypted),
    }
}
fn valid_broken(
    path: &[[u8; 32]],
    position: usize,
    from_prev: bool,
    peer1: [u8; 32],
    peer2: [u8; 32],
) -> bool {
    if peer2 == [0; 32] {
        return peer1 == [0; 32]
            || path.iter().enumerate().any(|(index, peer)| {
                *peer == peer1
                    && if from_prev {
                        index < position
                    } else {
                        index > position
                    }
            });
    }
    path.windows(2).enumerate().any(|(index, peers)| {
        ((peers[0] == peer1 && peers[1] == peer2) || (peers[0] == peer2 && peers[1] == peer1))
            && if from_prev {
                index < position
            } else {
                index >= position
            }
    })
}
