//! Admission and application polling on the original connection slot.
use super::{ConnectionPhase, Row, publication::Offer};
use crate::runtime::{
    AddressProfile, AdmissionCredit, Context, Event, Fault, Future, Instant, MonoInstant,
    PackedSlot, Pin, Poll, Protocol, Role, Runtime, application, endpoint, micros, raw,
};

impl<'id, 'pils, 'pool, 'slots, 'buf> Runtime<'id, 'pils, 'pool, 'slots, 'buf> {
    pub(in crate::runtime) fn insert_connection(
        &mut self,
        connecting: endpoint::Connecting,
        role: Role,
        original: Option<Instant>,
    ) -> Result<(), Fault> {
        let hard = self
            .deadline(self.limits.operation)?
            .min(original.unwrap_or(self.hard));
        let idle = self.deadline(self.limits.idle)?;
        let local = self.identity.selected().ok_or(Protocol::NotReady)?;
        self.rows.insert_reserved(|id, wake| Row {
            id,
            mtu: match self.links.profile() {
                AddressProfile::Raw => gnunet_transport_quic::raw::ADVERTISED_MTU as u32,
                AddressProfile::Http3 => gnunet_transport_quic::h3::ADVERTISED_MTU as u32,
            },
            network: self.scanner.classify(connecting.remote),
            driver: connecting.driver,
            connection: ConnectionPhase::Handshaking {
                connecting: connecting.connecting,
                local,
            },
            remote: connecting.remote,
            peer: role.into(),
            advertised: false,
            queue_written: false,
            admission: AdmissionCredit::Available,
            down: false,
            down_written: true,
            hard,
            idle,
            input: None,
            send: None,
            incoming: None,
            wake,
            publication: None,
        })?;
        Ok(())
    }
    pub(in crate::runtime) fn poll_connections(
        &mut self,
        cx: &mut Context<'_>,
        now: MonoInstant,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Fault> {
        if self.rows.is_empty() {
            return Ok(false);
        }
        let mut progress = false;
        self.rows.ready.begin(cx.waker());
        while let Some(offset) = self.rows.ready.pop() {
            let slot = PackedSlot::from_offset(offset).ok_or(Protocol::Overflow)?;
            progress |= self.poll_connection(slot, now, observe)?;
            progress |= self.publish_connection(slot, Offer::New, now, observe)?;
        }
        progress |= self.poll_publications(now, observe)?;
        Ok(progress)
    }

    fn poll_connection(
        &mut self,
        slot: PackedSlot,
        now: MonoInstant,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Fault> {
        let change = self
            .rows
            .schedule
            .edit(&mut self.rows.packed, slot)
            .ok_or(Protocol::Stale)?;
        let row = &mut *change.row;
        let mut cx = Context::from_waker(&row.wake);
        let mut row_progress = false;
        let link = match &mut row.connection {
            ConnectionPhase::Handshaking { connecting, local } => {
                match Pin::new(connecting).poll(&mut cx) {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(Err(e)) => {
                        observe(Event::Rejected(Fault::Connection(e)));
                        drop(change);
                        self.retire_row(slot, observe)?;
                        return Ok(true);
                    }
                    Poll::Ready(Ok(connection)) => {
                        let options = application::Options {
                            local: *local,
                            role: row.peer.role(),
                            until: MonoInstant(micros(
                                self.hard.saturating_duration_since(self.native_epoch),
                            )?),
                            #[cfg(feature = "h3-profile")]
                            hard: self.hard,
                            limits: self.limits,
                        };
                        match self.links.adopt(
                            slot,
                            &connection,
                            &self.epoch.owner.profile,
                            now,
                            options,
                        ) {
                            Ok(link) => {
                                row.connection = ConnectionPhase::Established(link);
                                row_progress = true;
                                link
                            }
                            Err(error) => {
                                connection.close(quinn::VarInt::from_u32(0), b"profile rejected");
                                observe(Event::Rejected(error));
                                drop(change);
                                self.retire_row(slot, observe)?;
                                return Ok(true);
                            }
                        }
                    }
                }
            }
            ConnectionPhase::Established(link) => *link,
            ConnectionPhase::Closing { .. } => return Ok(false),
        };
        let step = match self
            .links
            .get_mut(link)
            .ok_or(Protocol::Stale)?
            .poll(&mut cx, now)
        {
            Ok(s) => s,
            Err(e) => {
                #[cfg(feature = "h3-profile")]
                if let Fault::Http3(error) = &e
                    && let Some((id, known, total)) = error.send_unknown()
                {
                    let send = row.send.as_mut().ok_or(Protocol::Stale)?;
                    if send.id != id
                        || send.total != total
                        || known < send.accepted
                        || known > total
                    {
                        return Err(Protocol::Conflict.into());
                    }
                    send.accepted = known;
                    send.unknown = true;
                }
                observe(Event::Rejected(e));
                drop(change);
                self.retire_row(slot, observe)?;
                return Ok(true);
            }
        };
        match step {
            raw::Step::Pending => {}
            raw::Step::Frame => {
                // First observation only: repeated held availability must not
                // extend the original input/callback or inactivity budget.
                if row.input.is_none() && row.incoming.is_none() {
                    row.input = Some(
                        Instant::now()
                            .checked_add(self.limits.operation)
                            .ok_or(Protocol::Overflow)?
                            .min(self.hard),
                    );
                    row_progress = true;
                }
            }
            raw::Step::Fin => {
                drop(change);
                self.retire_row(slot, observe)?;
                return Ok(true);
            }
            raw::Step::Claim(peer) => {
                row.record_claim(peer)?;
                row.input = None;
                row_progress = true
            }
            raw::Step::ProviderAccepted {
                id,
                bytes,
                complete,
            } => {
                let send = row.send.as_mut().ok_or(Protocol::Stale)?;
                if send.id != id {
                    return Err(Protocol::Stale.into());
                }
                send.accepted = send.accepted.checked_add(bytes).ok_or(Protocol::Overflow)?;
                if send.accepted > send.total || complete != (send.accepted == send.total) {
                    return Err(Protocol::Conflict.into());
                }
                observe(Event::ProviderAccepted {
                    epoch: self.epoch,
                    queue: send.queue,
                    message_id: send.mid,
                    bytes,
                    complete,
                });
                row_progress = true;
            }
            raw::Step::Activity { read } => {
                if read > 0 && row.input.is_none() {
                    row.input = Some(
                        Instant::now()
                            .checked_add(self.limits.operation)
                            .ok_or(Protocol::Overflow)?
                            .min(self.hard),
                    )
                }
                row_progress = true
            }
            raw::Step::StreamsReady => row_progress = true,
            raw::Step::IdentityAccepted(bytes) => row_progress = bytes > 0,
        }
        if row_progress {
            row.idle = Instant::now()
                .checked_add(self.limits.idle)
                .ok_or(Protocol::Overflow)?
                .min(self.hard);
            // Some profile steps have more local work without another
            // socket event (for example a Raw read with a retained suffix).
            self.rows.ready.schedule(slot.offset());
        }
        Ok(row_progress)
    }
}
