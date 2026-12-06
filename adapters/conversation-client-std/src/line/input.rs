use super::*;
use crate::Audio;
use gnunet_service_runtime::clock::Alarm;
use gnunet_service_runtime::framing::ReadStep;
use std::task::ready;

enum Input {
    Notification(Notification),
    Audio { slot: usize, frame_bytes: usize },
}

enum Notification {
    Ring {
        cid: [u8; 4],
        key: [u8; 36],
    },
    Control {
        cid: [u8; 4],
        action: ipc::ClientControl,
    },
    Ignore([u8; 4]),
}
impl Line {
    fn cid_row(&self, cid: [u8; 4]) -> Option<usize> {
        self.rows
            .iter()
            .position(|r| r.as_ref().is_some_and(|r| r.info.cid == Some(cid)))
    }
    fn remember_room(&mut self) -> Result<(), Error> {
        if self.seen.len() >= self.limits.call_ids {
            return Err(Fault::Capacity.into());
        }
        if self.seen.len() == self.seen.capacity() {
            let old = self.seen.capacity();
            let proposed = old.saturating_mul(2).max(4).min(self.limits.call_ids);
            let available = self
                .limits
                .retained_bytes
                .checked_sub(self.storage_commitment_bytes()?)
                .ok_or(Fault::Capacity)?;
            let n = if proposed
                .saturating_sub(old)
                .checked_mul(4)
                .ok_or(Fault::Overflow)?
                <= available
            {
                proposed
            } else {
                self.seen.len() + 1
            };
            if n.saturating_sub(old)
                .checked_mul(4)
                .ok_or(Fault::Overflow)?
                > available
            {
                return Err(Fault::Capacity.into());
            }
            self.seen
                .try_reserve_exact(n - self.seen.len())
                .map_err(|_| Fault::Capacity)?;
            if self.storage_commitment_bytes()? > self.limits.retained_bytes {
                return Err(Fault::Capacity.into());
            }
        }
        Ok(())
    }
    fn parsed(&self, frame: &[u8]) -> Result<Input, Error> {
        let notification = match ipc::Message::decode(frame)? {
            ipc::Message::Ring { cid, public_key } => {
                if self.mode != Mode::Register {
                    return Err(Fault::Malformed.into());
                }
                let key: [u8; 36] = public_key.try_into().map_err(|_| Fault::Malformed)?;
                gnunet_wire::official::identity::KeyType::from_value(u32::from_be_bytes(
                    key[..4].try_into().map_err(|_| Fault::Malformed)?,
                ))?;
                Notification::Ring {
                    cid: cid.to_be_bytes(),
                    key,
                }
            }
            ipc::Message::Control { cid, action } => {
                if action == ipc::ClientControl::PickUp {
                    return Err(Fault::Malformed.into());
                }
                if action == ipc::ClientControl::PickedUp && self.mode != Mode::Call {
                    return Err(Fault::Malformed.into());
                }
                Notification::Control {
                    cid: cid.to_be_bytes(),
                    action,
                }
            }
            ipc::Message::Audio { cid, data } => {
                let cid = cid.to_be_bytes();
                if data.len() > self.limits.audio_bytes {
                    return Err(Fault::TooLarge.into());
                }
                let Some(slot) = self.cid_row(cid) else {
                    return Ok(Input::Notification(Notification::Ignore(cid)));
                };
                let row = self.rows[slot].as_ref().ok_or(Fault::StaleGeneration)?;
                if matches!(row.info.phase, Phase::Ended | Phase::Ending)
                    || row.info.suspended_local
                    || row.info.suspended_remote
                {
                    return Ok(Input::Notification(Notification::Ignore(cid)));
                }
                if row.info.phase != Phase::Connected {
                    return Err(Fault::Malformed.into());
                }
                return Ok(Input::Audio {
                    slot,
                    frame_bytes: frame.len(),
                });
            }
            _ => return Err(Fault::Malformed.into()),
        };
        Ok(Input::Notification(notification))
    }
    fn notification(&mut self, parsed: Notification) -> Result<Progress, Error> {
        let epoch = self.epoch.clone().ok_or(Fault::StaleGeneration)?;
        let mut ring_slot = None;
        let mut seen_at = None;
        let mut control_slot = None;
        let mut bind = false;
        match &parsed {
            Notification::Ring { cid, .. } => {
                seen_at = Some(self.seen.binary_search(cid).err().ok_or(Fault::Replay)?);
                ring_slot = Some(
                    self.rows
                        .iter()
                        .position(Option::is_none)
                        .ok_or(Fault::Capacity)?,
                );
                self.next_call.checked_add(1).ok_or(Fault::Overflow)?;
                self.remember_room()?;
            }
            Notification::Control { cid, action } => {
                control_slot = self.cid_row(*cid);
                if control_slot.is_none() && self.mode == Mode::Call {
                    let slot = self.rows.iter().position(|r| {
                        r.as_ref()
                            .is_some_and(|r| r.info.role == Role::Outgoing && r.info.cid.is_none())
                    });
                    if let Some(at) = slot {
                        if !matches!(
                            action,
                            ipc::ClientControl::PickedUp | ipc::ClientControl::HangUp
                        ) {
                            return Err(Fault::Malformed.into());
                        }
                        self.remember_room()?;
                        control_slot = Some(at);
                        bind = true;
                    }
                }
                if let Some(at) = control_slot {
                    let row = self.rows[at].as_ref().ok_or(Fault::StaleGeneration)?;
                    if row.info.phase != Phase::Ended {
                        match action {
                            ipc::ClientControl::PickedUp
                                if row.info.role == Role::Outgoing
                                    && matches!(row.info.phase, Phase::Calling | Phase::Ending) => {
                            }
                            ipc::ClientControl::HangUp => {}
                            ipc::ClientControl::Suspend
                                if matches!(row.info.phase, Phase::Connected | Phase::Ending)
                                    && !row.info.suspended_remote => {}
                            ipc::ClientControl::Resume
                                if matches!(row.info.phase, Phase::Connected | Phase::Ending)
                                    && row.info.suspended_remote => {}
                            _ => return Err(Fault::Malformed.into()),
                        }
                    }
                }
            }
            Notification::Ignore(_) => {}
        }
        self.check()?;
        if !self
            .channel
            .framing_mut()
            .ok_or(Fault::NotReady)?
            .release_frame()
        {
            return Err(Fault::Conflict.into());
        }
        self.finish_input();
        match parsed {
            Notification::Ring { cid, key } => {
                let at = ring_slot.ok_or(Fault::Conflict)?;
                let call = Call {
                    domain: self.domain.clone(),
                    serial: self.next_call,
                };
                let info = CallInfo {
                    call,
                    epoch: Some(epoch),
                    role: Role::Incoming,
                    phase: Phase::Ringing,
                    cid: Some(cid),
                    caller: Some(key),
                    target: None,
                    suspended_local: false,
                    suspended_remote: false,
                    pickup_written: false,
                    remote_pickup: false,
                    hangup_written: false,
                    hangup_notified: false,
                };
                self.seen.insert(seen_at.ok_or(Fault::Conflict)?, cid);
                self.next_call += 1;
                self.rows[at] = Some(Row {
                    info: info.clone(),
                    control: None,
                });
                Ok(Progress::Ring { info })
            }
            Notification::Control { cid, action } => {
                let Some(at) = control_slot else {
                    return Ok(Progress::Ignored { epoch, cid });
                };
                if bind {
                    self.seen.push(cid);
                }
                let row = self.rows[at].as_mut().ok_or(Fault::StaleGeneration)?;
                if bind {
                    row.info.cid = Some(cid);
                }
                if row.info.phase == Phase::Ended {
                    if action == ipc::ClientControl::HangUp {
                        row.info.hangup_notified = true;
                        return Ok(Progress::HangUp {
                            info: row.info.clone(),
                        });
                    }
                    return Ok(Progress::Ignored { epoch, cid });
                }
                match action {
                    ipc::ClientControl::PickedUp => {
                        row.info.remote_pickup = true;
                        if row.info.phase != Phase::Ending {
                            row.info.phase = Phase::Connected;
                        }
                        Ok(Progress::PickedUp {
                            info: row.info.clone(),
                        })
                    }
                    ipc::ClientControl::HangUp => {
                        row.info.hangup_notified = true;
                        row.info.phase = Phase::Ended;
                        let info = row.info.clone();
                        let partial = self.pending.iter().any(|p| {
                            p.receipt.call.as_ref() == Some(&info.call)
                                && p.receipt.written_bytes != 0
                        });
                        if partial {
                            self.pending_loss =
                                Some(self.lost(Cause::CallEnded(info.call.clone())));
                        }
                        Ok(Progress::HangUp { info })
                    }
                    ipc::ClientControl::Suspend => {
                        row.info.suspended_remote = true;
                        Ok(Progress::Suspended {
                            info: row.info.clone(),
                        })
                    }
                    ipc::ClientControl::Resume => {
                        row.info.suspended_remote = false;
                        Ok(Progress::Resumed {
                            info: row.info.clone(),
                        })
                    }
                    _ => Err(Fault::Malformed.into()),
                }
            }
            Notification::Ignore(cid) => Ok(Progress::Ignored { epoch, cid }),
        }
    }
    fn finish_input(&mut self) {
        self.input = None;
        self.input_bytes = 0;
    }
    fn receive_audio(
        &mut self,
        cx: &mut Context<'_>,
        slot: usize,
        frame_bytes: usize,
    ) -> Poll<Result<Progress, Error>> {
        let line_room = self
            .limits
            .retained_bytes
            .saturating_sub(self.non_audio_commitment_bytes()?);
        let lease = ready!(self.audio.poll_reserve(cx, frame_bytes, line_room))?;
        self.check()?;
        let info = &self.rows[slot].as_ref().ok_or(Fault::StaleGeneration)?.info;
        let frame = self
            .channel
            .framing_mut()
            .ok_or(Fault::NotReady)?
            .try_take_frame(frame_bytes)?
            .ok_or(Fault::Conflict)?;
        let info = info.clone();
        self.finish_input();
        Poll::Ready(Ok(Progress::Audio {
            info,
            audio: Audio {
                frame,
                _lease: lease,
            },
        }))
    }
    pub(super) fn read(&mut self, cx: &mut Context<'_>) -> Poll<Result<Progress, Error>> {
        if let Some(frame) = self.channel.framing().and_then(|f| f.frame()) {
            return match self.parsed(frame)? {
                Input::Notification(notification) => Poll::Ready(self.notification(notification)),
                Input::Audio { slot, frame_bytes } => self.receive_audio(cx, slot, frame_bytes),
            };
        }
        match self
            .channel
            .framing_mut()
            .ok_or(Fault::NotReady)?
            .poll_read(cx)
        {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error.into())),
            Poll::Ready(Ok(ReadStep::Eof)) => {
                Poll::Ready(Ok(Progress::Lost(self.lost(Cause::Eof))))
            }
            Poll::Ready(Ok(ReadStep::Progress { bytes, complete })) => {
                self.input_bytes = self.input_bytes.checked_add(bytes).ok_or(Fault::Overflow)?;
                if complete {
                    self.input = None;
                } else if bytes != 0 && self.input.is_none() {
                    self.input = Some(Alarm::phase(
                        self.source.clock().as_ref(),
                        self.limits.input_timeout,
                        self.overall.bounds(),
                    )?);
                }
                if self.storage_commitment_bytes()? > self.limits.retained_bytes {
                    return Poll::Ready(Err(Fault::Capacity.into()));
                }
                Poll::Ready(Ok(Progress::Activity {
                    epoch: self.epoch.clone().ok_or(Fault::StaleGeneration)?,
                    bytes,
                }))
            }
        }
    }
}
