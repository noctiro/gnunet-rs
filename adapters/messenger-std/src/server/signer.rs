//! One original shared PILS MQ. Only its exact consumed Signature receipt can
//! finish the retained purpose12 draft; no seed or C private key is obtained.
use super::*;
use std::mem;
#[cfg(test)]
mod profile_tests;
#[cfg(test)]
mod recovery_tests;
mod retirement;
#[cfg(test)]
mod rotation_tests;
impl<'c, 'slots, 'p, E: Entropy, const O: usize> Server<'c, 'slots, 'p, E, O> {
    pub(super) fn signing_work(&mut self) -> Result<bool, Error> {
        let Some(index) = self.signs.iter().position(Option::is_none) else {
            return Ok(false);
        };
        if !self.identity_ready() {
            return Ok(false);
        }
        for n in 0..self.rooms.len() {
            let i = (self.room_cursor + n) % self.rooms.len();
            let Some(r) = self.rooms[i].as_ref() else {
                continue;
            };
            let room = r.room;
            let Some(work) = self.core.take_service_signing_work(room)? else {
                continue;
            };
            let core::ServiceSignWork {
                binding,
                kind,
                body,
                public,
                sender,
                previous,
                timestamp,
            } = work;
            let peer = self.current_peer().ok_or(Fault::NotReady)?;
            if public[..4] != wire::KeyType::Eddsa.value().to_be_bytes()
                || public[4..] != peer
                || sender != peer
            {
                return Err(Fault::PermissionDenied.into());
            }
            let mut signature = [0; wire::envelope::SIGNATURE_LEN];
            signature[..4].copy_from_slice(&wire::KeyType::Eddsa.value().to_be_bytes());
            let mut bytes = Zeroizing::new(vector(
                wire::envelope::HEADER_LEN
                    .checked_add(body.expose().len())
                    .ok_or(Fault::Overflow)?,
            )?);
            wire::envelope::encode(
                wire::envelope::Header {
                    signature: wire::envelope::Signature::new(&signature)?,
                    timestamp: gnunet_wire::official::AbsoluteTime::from_micros(timestamp),
                    sender_id: &sender,
                    previous: &previous,
                    kind,
                },
                wire::SensitiveBytes::new(body.expose()),
                &mut bytes,
            )?;
            let parsed = wire::message::Message::decode(
                &bytes,
                self.limits.profile,
                padding::Decode::Absent,
            )?;
            if core::crypto::signature::message_hash(parsed) != *binding.message() {
                return Err(Fault::Authentication.into());
            }
            let budget = self
                .control_budgets
                .iter()
                .position(|b| {
                    b.as_ref()
                        .is_some_and(|b| b.operation == binding.operation())
                })
                .ok_or(Fault::StaleGeneration)?;
            let until = self.control_budgets[budget]
                .take()
                .ok_or(Fault::Stale)?
                .until;
            let hard = until
                .checked_add(self.limits.retirement_grace)
                .ok_or(Fault::Overflow)?;
            self.signs[index] = Some(Sign {
                room,
                kind,
                binding,
                state: SignState::Draft { peer, frame: bytes },
                until,
                hard,
            });
            self.room_cursor = (i + 1) % self.rooms.len();
            return Ok(true);
        }
        Ok(false)
    }
    pub(super) fn apply_signature(
        &mut self,
        observe: &mut impl FnMut(Event),
    ) -> Result<bool, Error> {
        let active_identity = self.active_identity();
        for i in 0..self.signs.len() {
            let Some(sign) = self.signs[i].as_mut() else {
                continue;
            };
            let (binding, room) = (sign.binding, sign.room);
            match &mut sign.state {
                SignState::Retiring { .. } => {
                    if self.apply_retired_signature(i, observe)? {
                        return Ok(true);
                    }
                    continue;
                }
                SignState::Pending { .. } | SignState::Cancelling(_) => continue,
                SignState::Draft { peer, frame } => {
                    let Some(identity) = active_identity else {
                        continue;
                    };
                    if identity.peer().as_bytes() != peer
                        || self.pils.identity().is_none_or(|actual| {
                            actual.epoch() != identity.epoch() || actual.peer() != identity.peer()
                        })
                    {
                        return Err(Fault::StaleGeneration.into());
                    }
                    let payload = core::crypto::signature::signing_payload(binding.message())
                        .map_err(core::Error::from)?;
                    let operation = self.pils.sign(&payload, pc::KeyTarget::Exact(identity))?;
                    sign.state = SignState::Pending {
                        original: OriginalSign {
                            operation,
                            identity,
                        },
                        frame: mem::take(frame),
                    };
                    observe(Event::SignAdmitted {
                        operation: operation.value(),
                    });
                }
                SignState::Verified { original, frame } => {
                    let input = mem::replace(frame, OwnedBytes::new(Zeroizing::default()));
                    if let Err(rejected) = self.core.complete_signature(
                        binding,
                        input,
                        padding::Decode::Absent,
                        self.last_now,
                    ) {
                        *frame = rejected.input;
                        let error = Error::Core(rejected.error);
                        if busy(&error) {
                            return Ok(false);
                        }
                        return Err(error);
                    }
                    sign.state = SignState::PreparedCore(*original);
                }
                SignState::PreparedCore(original) => {
                    let pending = match self.live_messages.reserve(
                        self.core.retained_id(room, binding.message())?,
                        LiveRoute {
                            exclude: None,
                            recent: true,
                        },
                    ) {
                        Ok(pending) => pending,
                        Err(Fault::Capacity) => return Ok(false),
                        Err(error) => return Err(error.into()),
                    };
                    match self.core.service_commit_signature(binding, self.last_now) {
                        Ok(_) => {}
                        Err(error) => {
                            let error = Error::Core(error);
                            if busy(&error) {
                                return Ok(false);
                            }
                            return Err(error);
                        }
                    }
                    // Publish the reserved work before a history cursor can
                    // observe this original.
                    if let Some(pending) = pending {
                        let id = self
                            .core
                            .retained_id(room, binding.message())?
                            .ok_or(Fault::Conflict)?;
                        pending.commit(id);
                    }
                    sign.state = SignState::Committed(*original);
                    self.room_control_finished(binding.operation(), true)?;
                }
                SignState::Committed(original) => {
                    let original = *original;
                    let turn = persistence::advance_room(
                        &mut self.core,
                        &mut self.history,
                        room,
                        self.last_now,
                    )?;
                    if let Some(message) = self.core.retained_id(room, binding.message())?
                        && self.core.retained_needs_turn(message)?
                    {
                        return Ok(matches!(turn, crate::history::RoomTurn::Progress));
                    }
                    self.core.retire_operation(binding.operation())?;
                    observe(Event::SignApplied {
                        operation: original.operation.value(),
                    });
                    self.signs[i] = None;
                }
            }
            return Ok(true);
        }
        Ok(false)
    }
    pub(super) fn signing_expiry(&mut self) -> Result<bool, Error> {
        let now = Instant::now();
        for i in 0..self.signs.len() {
            let Some(s) = self.signs[i].as_ref() else {
                continue;
            };
            if now >= s.hard {
                return Err(self.identity_timeout());
            }
            let locally_finished = if now >= s.until {
                match s.state {
                    SignState::PreparedCore(_) | SignState::Committed(_) => {
                        return Err(Fault::Deadline.into());
                    }
                    SignState::Pending { original, .. } => {
                        self.pils.cancel(original.operation)?;
                        self.signs[i].as_mut().ok_or(Fault::Stale)?.state =
                            SignState::Cancelling(original);
                        return Ok(true);
                    }
                    SignState::Draft { .. } | SignState::Verified { .. } => true,
                    SignState::Cancelling(original) => {
                        self.pils.operation_quiescent(original.operation)?
                    }
                    SignState::Retiring { .. } => false,
                }
            } else {
                false
            };
            if locally_finished {
                let sign = self.signs[i].as_mut().ok_or(Fault::Stale)?;
                sign.state = SignState::Retiring {
                    original: sign.original(),
                    reason: Fault::Deadline,
                    stage: SignRetirement::Core,
                };
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub(super) fn signer_poll(
        &mut self,
        cx: &mut Context<'_>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        if self.signing_expiry()?
            || self.identity_step()?
            || (!self.history_frozen() && self.apply_signature(observe)?)
            || self.signing_work()?
        {
            return Poll::Ready(Ok(Progress::Activity));
        }
        // PILS's caller-driven drive preserves all original cursors when this single
        // wait future is dropped. No background or per-room PILS client is spawned.
        let p = {
            let mut f = std::pin::pin!(self.pils.drive(None));
            f.as_mut().poll(cx)
        };
        let p = match p {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(p)) => p,
            Poll::Ready(Err(error)) => {
                self.retire_pils();
                return Poll::Ready(Err(error.into()));
            }
        };
        self.signer_progress(p, observe)?;
        Poll::Ready(Ok(Progress::Activity))
    }
    /// Consume one actual native-client observation. This does not poll or
    /// replace the source and never manufactures a provider completion.
    pub(super) fn signer_progress(
        &mut self,
        progress: pils::Progress<'p, O>,
        observe: &mut impl FnMut(Event),
    ) -> Result<(), Error> {
        match progress {
            pils::Progress::Inbound(pc::Inbound::Identity { identity, .. }) => {
                self.observe_identity(identity)?;
                observe(Event::Identity);
            }
            pils::Progress::Inbound(pc::Inbound::Complete(completion)) => {
                let operation = completion.operation();
                let Some(i) = self.signs.iter().position(|s| {
                    s.as_ref().is_some_and(|s| {
                        s.original()
                            .is_some_and(|original| original.operation == operation)
                    })
                }) else {
                    return Ok(());
                };
                let sign = self.signs[i].as_mut().ok_or(Fault::Stale)?;
                let (original, frame) = match &mut sign.state {
                    SignState::Cancelling(_) => return Ok(()),
                    SignState::Retiring { .. } => return Err(Fault::Conflict.into()),
                    SignState::Pending { original, frame } => (*original, frame),
                    _ => return Err(Fault::Replay.into()),
                };
                match completion {
                    pc::Completion::Signature {
                        peer,
                        signature,
                        announced,
                        ..
                    } => {
                        // The SDK verified this exact original operation's
                        // region and expected key. After a healthy update it
                        // may no longer expose that old announcement as current.
                        if Some(original.identity.epoch()) != self.pils.epoch()
                            || peer != original.identity.peer()
                            || announced.is_some_and(|id| {
                                id.epoch() != original.identity.epoch()
                                    || id.peer() != original.identity.peer()
                            })
                        {
                            return Err(Fault::Authentication.into());
                        }
                        frame[4..wire::envelope::SIGNATURE_LEN]
                            .copy_from_slice(signature.as_bytes());
                        sign.state = SignState::Verified {
                            original,
                            frame: OwnedBytes::new(mem::take(frame)),
                        };
                    }
                    pc::Completion::Failed { reason, .. } => {
                        observe(Event::SignRejected {
                            operation: operation.value(),
                            reason,
                        });
                        sign.state = SignState::Retiring {
                            original: Some(original),
                            reason: Fault::Authentication,
                            stage: SignRetirement::Core,
                        };
                    }
                    _ => return Err(Fault::Conflict.into()),
                }
            }
            pils::Progress::Written(w) => observe(Event::SignWritten {
                operation: w.operation.value(),
            }),
            pils::Progress::Lost {
                epoch,
                cause,
                report,
            } => {
                observe(Event::DependencyLost { pils: true });
                if report.feeds().next().is_some() {
                    self.retire_pils();
                    return Err(Fault::StaleGeneration.into());
                }
                match cause.into_connection_loss() {
                    Ok(first) => self.recover_pils(epoch, first)?,
                    Err(cause) => {
                        self.retire_pils();
                        return Err(Error::PilsLost(cause));
                    }
                }
            }
            pils::Progress::Unavailable(e) => {
                self.retire_pils();
                return Err(e.into());
            }
            pils::Progress::Closed => {
                self.retire_pils();
                return Err(Fault::Closed.into());
            }
            pils::Progress::Connected(epoch) => {
                if let Err(error) = self.check_pils_epoch(epoch) {
                    self.retire_pils();
                    return Err(error);
                }
            }
            _ => {}
        }
        Ok(())
    }
}
