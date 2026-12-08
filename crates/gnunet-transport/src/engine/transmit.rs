//! Stage and commit one frame of an outbound job on the selected carrier.

use super::{Attempt, AttemptKey, Engine, Job, Output, dv_bridge, outbound, p2p};
use crate::outbound::{Coverage, FragmentSend, Packet, SendPrefix};
use gnunet_client::transport::Response as CoreResponse;
use gnunet_types::{Entropy, Error};

mod selection;
use selection::{Carrier, Envelope, SelectedSend, SendFrame, Staging};

impl Engine {
    // All fallible storage/entropy/wire preflight precedes the original commit.
    pub(super) fn transmit_job(
        &mut self,
        job: &mut Job,
        now: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Option<bool>, Error> {
        if job.complete() {
            return Ok(Some(true));
        }
        let bypass = job.traffic.bypasses_flow();
        let p = job.peer_slot;
        let peer = self.peers[p].id();
        let Some(SelectedSend {
            carrier,
            frame,
            slot_limit,
        }) = self.select_send(job, now)?
        else {
            return Ok(None);
        };
        let q = carrier.queue();
        let reliable_direct = matches!(carrier, Carrier::Direct { reliable: true, .. });
        let SendFrame {
            envelope,
            needs_ack,
            retry,
            span,
            network_len,
            debit,
        } = frame;
        let fragmented = matches!(envelope, Envelope::Fragment);
        let boxed = matches!(envelope, Envelope::Reliable);
        let fresh_offset = job.fresh_offset();
        let staging = match &carrier {
            Carrier::Direct { .. } => None,
            Carrier::Virtual { staging, .. } => Some(staging),
        };
        // Prepare any needed bitmap before publishing the send. This metadata
        // does not compete with the original's already promised payload bytes.
        let coverage = match (&job.coverage, needs_ack) {
            (Some(coverage), _) => coverage.prepare_span(span)?,
            (None, true) => {
                let coverage = Coverage::new(job.message.len(), fresh_offset)?;
                Some(coverage.prepare_span(span)?.unwrap_or(coverage))
            }
            (None, false) => None,
        };
        if !bypass
            && fragmented
            && job.fragment.is_none()
            && !needs_ack
            && job.coverage.is_none()
            && span.end < job.message.len()
        {
            self.jobs.reserve_fragment()?;
        }
        let next_mid = self.message_serial.checked_add(1).ok_or(Error::Overflow)?;
        let message_id = next_mid.to_be_bytes();
        let prefix = q
            .map(|q| SendPrefix::new(self.routes[q].description.id, message_id, peer, network_len))
            .transpose()?;
        let mut seed_to_commit = None;
        let mut serial_to_commit = None;
        let mut state = job.fragment.unwrap_or(FragmentSend {
            id: [0; 8],
            offset: fresh_offset,
        });
        if fragmented && job.fragment.is_none() {
            let seed = if let Some(seed) = self.fragment_seed {
                seed
            } else {
                let mut bytes = [0; 8];
                entropy.fill(&mut bytes)?;
                u64::from_be_bytes(bytes)
            };
            let serial = self.fragment_serial.checked_add(1).ok_or(Error::Overflow)?;
            state.id = seed.wrapping_add(serial).to_be_bytes();
            seed_to_commit = Some(seed);
            serial_to_commit = Some(serial);
        }
        let mut ack_to_commit = None;
        let ack = if boxed && retry.and_then(|r| r.uuid).is_some() {
            retry.and_then(|r| r.uuid).ok_or(Error::Stale)?
        } else if fragmented || boxed {
            let serial = self.ack_serial.checked_add(1).ok_or(Error::Overflow)?;
            let mut random = [0; 16];
            let mut selected = None;
            for _ in 0..8 {
                entropy.fill(&mut random)?;
                let hash = gnunet_hash::hash256_parts(&[&random, &serial.to_be_bytes()]);
                let mut uuid = [0; 16];
                uuid.copy_from_slice(&hash[..16]);
                if self.remote_acks.unique(uuid) {
                    selected = Some(uuid);
                    break;
                }
            }
            let uuid = selected.ok_or(Error::Entropy)?;
            ack_to_commit = Some(serial);
            uuid
        } else {
            [0; 16]
        };
        let remote = if needs_ack {
            match self.remote_acks.prepare(retry, job.id, p, ack, span) {
                Ok(prepared) => Some(prepared),
                Err(Error::WouldBlock) => return Ok(None),
                Err(e) => return Err(e),
            }
        } else {
            None
        };
        let remote_id = remote.as_ref().map(outbound::PreparedRecord::id);
        let packet = match (prefix, staging) {
            (Some(prefix), _) if !fragmented && !boxed => Packet::DirectOriginal(prefix),
            (_, Some(Staging::Original)) => Packet::VirtualOriginal,
            (prefix, staging) => {
                let headroom = match staging {
                    Some(Staging::Encode { headroom, .. }) => *headroom,
                    _ => 0,
                };
                Packet::encode(prefix, network_len, headroom, |out| {
                    if fragmented {
                        p2p::Fragment {
                            offset: u16::try_from(span.start).map_err(|_| Error::Overflow)?,
                            total: u16::try_from(job.message.len()).map_err(|_| Error::TooLarge)?,
                            ack,
                            message_id: state.id,
                            body: &job.message[span.start..span.end],
                        }
                        .encode(out)?;
                    } else if boxed {
                        p2p::Reliable {
                            countdown: 0,
                            uuid: ack,
                            message: &job.message,
                        }
                        .encode(out)?;
                    } else {
                        out.copy_from_slice(&job.message);
                    }
                    Ok(())
                })?
            }
        };
        if let (Some(Staging::Encode { room, .. }), Packet::Encoded(bytes)) = (staging, &packet)
            && bytes.retained_bytes() > *room
        {
            return Ok(None);
        }
        let credit = job
            .core
            .as_ref()
            .map(|_| Self::encode_core(CoreResponse::SendCredit(peer)))
            .transpose()?;
        let expires = if job.expires == u64::MAX {
            now.checked_add(outbound::RETENTION)
                .ok_or(Error::Overflow)?
        } else {
            job.expires
        };
        let virtual_prepared = if let Carrier::Virtual { path, .. } = carrier {
            Some(self.prepare_virtual(
                dv_bridge::VirtualPlan {
                    path,
                    job: job.id,
                    mid: message_id,
                    remote: remote_id,
                    expires,
                    control: bypass,
                    origin: job.origin.clone(),
                },
                slot_limit,
            )?)
        } else {
            None
        };
        let direct_chunk = if let Some(q) = q
            && job.traffic.is_transfer()
        {
            Some(self.dv_prepare_chunk(job.id, q, message_id, span)?)
        } else {
            None
        };
        let attempt_slot = q.map(|_| self.callbacks.reserve(slot_limit)).transpose()?;
        // This commit can reject only a stale prepared record, before mutation;
        // every later operation is over already reserved original storage.
        if let Some(prepared) = remote {
            self.remote_acks
                .commit(prepared, message_id, now, self.peers[p].rtt, boxed)?;
        }
        if let Some(coverage) = coverage {
            job.coverage = Some(coverage);
        }
        if retry.is_none() {
            if fragmented {
                state.offset = span.end;
            } else {
                job.whole_sent = true;
            }
        }
        if fragmented {
            job.fragment = Some(state);
        }
        if !needs_ack && let Some(c) = job.coverage.as_mut() {
            c.mark(span);
            self.remote_acks.settled(job.id, c, span, now);
        }
        let complete = job.complete();
        debug_assert!(complete || matches!(&packet, Packet::Encoded(_)));
        let charge = job.charge();
        let bytes = packet.finish(&mut job.message);
        self.buffered_other -= charge - job.charge();
        if let Some(q) = q {
            self.output.push_back(Output::Frame {
                client: self.routes[q].owner.clone(),
                bytes: bytes.freeze().into(),
            });
        } else if let Some(prepared) = virtual_prepared {
            self.buffered_other += bytes.retained_bytes();
            let _key = self.dv_bridge.commit_virtual(prepared, bytes);
            job.expires = expires;
        }
        if let Some(bytes) = credit
            && let Some(client) = job.core.take()
        {
            self.output.push_back(Output::Frame { client, bytes });
        }
        if let Some((q, slot)) = q.zip(attempt_slot) {
            self.routes[q].inflight += 1;
            if !self.routes[q].unlimited {
                self.routes[q].available -= 1;
            }
            slot.commit(Attempt {
                key: AttemptKey {
                    owner: self.routes[q].owner.clone(),
                    peer_slot: p,
                    queue: self.routes[q].description.id,
                    route: self.routes[q].serial,
                    message_id,
                },
                retired: false,
                remote_record: remote_id,
                bytes: network_len,
                expires: if reliable_direct {
                    u64::MAX
                } else {
                    now.saturating_add(outbound::LOCAL_HANDOFF_TIMEOUT)
                },
            });
        }
        if let Some(chunk) = direct_chunk {
            self.dv_bridge.commit_chunk(chunk);
        }
        self.peers[p].outbound_used = debit;
        self.message_serial = next_mid;
        if let Some(seed) = seed_to_commit {
            self.fragment_seed = Some(seed);
        }
        if let Some(serial) = serial_to_commit {
            self.fragment_serial = serial;
        }
        if let Some(serial) = ack_to_commit {
            self.ack_serial = serial;
        }
        if needs_ack && job.expires == u64::MAX {
            job.expires = now.saturating_add(outbound::RETENTION);
        }
        if retry.is_some() {
            self.retransmissions = self.retransmissions.saturating_add(1);
        }
        Ok(Some(complete))
    }
}
