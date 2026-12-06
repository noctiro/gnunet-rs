//! Admission of service notifications on the original CADET client source.

use super::{Channel, Client, Delivery, Epoch, Error, Ignored, Inbound, Phase, Port};
use core::num::NonZeroU64;
use gnunet_wire::official::cadet::{CLIENT_CHANNEL_BOUNDARY, Response};

/// Whether a decoded DATA notification can select a live channel.
#[derive(Debug)]
pub enum DeliveryAdmission<'client, 'id> {
    /// The host can retain the original packet and then commit delivery.
    Prepared(PreparedDelivery<'client, 'id>),
    /// The host can release the original packet without retaining it.
    Ignored(Ignored),
}

/// Borrows the original receive slot and delivery counter until commit.
/// Dropping this preparation leaves both unchanged so the same input can retry.
#[derive(Debug)]
pub struct PreparedDelivery<'client, 'id> {
    delivery: Delivery<'id>,
    receive: &'client mut Option<NonZeroU64>,
    last_delivery: &'client mut Option<NonZeroU64>,
}

impl<'id> PreparedDelivery<'_, 'id> {
    /// Mark the original packet as pending after its bytes are ready to deliver.
    #[must_use]
    pub fn commit(self) -> Delivery<'id> {
        *self.receive = Some(self.delivery.serial);
        *self.last_delivery = Some(self.delivery.serial);
        self.delivery
    }
}

impl<'id> Client<'id, '_> {
    fn check_response_source(&self, source: Epoch<'id>) -> Result<(), Error> {
        if Some(source) != self.epoch {
            return Err(Error::StaleGeneration);
        }
        Ok(())
    }

    /// Prepare delivery of DATA decoded by the wire codec on the original MQ.
    /// A native host can retain the original bytes between preparation and commit.
    ///
    /// # Errors
    /// Refuses a foreign source, other response types, outstanding receive credit
    /// or DATA outside the channel and payload limits.
    pub fn prepare_delivery(
        &mut self,
        source: Epoch<'id>,
        response: Response<'_>,
    ) -> Result<DeliveryAdmission<'_, 'id>, Error> {
        self.check_response_source(source)?;
        let Response::Data {
            channel, messages, ..
        } = response
        else {
            return Err(Error::Unsupported);
        };
        self.prepare_current_delivery(source, channel, messages.len())
    }

    fn prepare_current_delivery(
        &mut self,
        epoch: Epoch<'id>,
        wire: u32,
        bytes: usize,
    ) -> Result<DeliveryAdmission<'_, 'id>, Error> {
        let Some((slot, record)) = self.channels.find_mut(wire)? else {
            return Ok(DeliveryAdmission::Ignored(Ignored::UnknownChannel));
        };
        match record.phase {
            Phase::Closing => return Ok(DeliveryAdmission::Ignored(Ignored::ClosingChannel)),
            Phase::Creating => return Err(Error::NotReady),
            Phase::Open => {}
        }
        if record.receive.is_some() {
            return Err(Error::WouldBlock);
        }
        if bytes > self.limits.max_payload_bytes {
            return Err(Error::Capacity);
        }
        let serial = self
            .next_delivery
            .map_or(Some(NonZeroU64::MIN), |previous| previous.checked_add(1))
            .ok_or(Error::Overflow)?;
        let channel = Channel {
            epoch,
            slot,
            serial: record.serial,
            wire,
        };
        Ok(DeliveryAdmission::Prepared(PreparedDelivery {
            delivery: Delivery { channel, serial },
            receive: &mut record.receive,
            last_delivery: &mut self.next_delivery,
        }))
    }

    /// Apply one actual decoded response from exactly the supplied original MQ.
    /// A stale or foreign physical source refuses before examining wire IDs. Unknown
    /// late channel packets are ignored; duplicate live creation or receive-flow
    /// violations refuse atomically. Host must retain unaccepted bytes on refusal.
    pub fn on_response<'bytes>(
        &mut self,
        source: Epoch<'id>,
        response: Response<'bytes>,
    ) -> Result<Inbound<'id, 'bytes>, Error> {
        self.check_response_source(source)?;
        let epoch = source;
        match response {
            Response::ChannelCreate {
                channel: wire,
                peer,
                port,
                options,
            } => {
                if wire >= CLIENT_CHANNEL_BOUNDARY {
                    return Ok(Inbound::Ignored(Ignored::InvalidIncomingNumber));
                }
                let vacant = self.channels.vacant(wire)?;
                let Some((port_slot, p)) = self.ports.iter().enumerate().find_map(|(slot, p)| {
                    p.record
                        .filter(|p| {
                            p.hash == port && !p.closing && p.announced == Some(epoch.serial)
                        })
                        .map(|p| (slot, p))
                }) else {
                    return Ok(Inbound::RejectedIncoming { channel: wire });
                };
                vacant.require_capacity()?;
                let serial = self.next_object.checked_add(1).ok_or(Error::Overflow)?;
                let slot = vacant.install(serial, peer, port, options, Phase::Open)?;
                let channel = Channel {
                    epoch,
                    slot,
                    serial,
                    wire,
                };
                self.next_object = serial;
                Ok(Inbound::Incoming {
                    channel,
                    port: Port {
                        brand: self.brand,
                        slot: port_slot,
                        serial: p.serial,
                    },
                })
            }
            Response::ChannelDestroy { channel: wire } => {
                let Some((slot, serial)) = self.channels.remove(wire)? else {
                    return Ok(Inbound::Ignored(Ignored::UnknownChannel));
                };
                Ok(Inbound::Destroyed(Channel {
                    epoch,
                    slot,
                    serial,
                    wire,
                }))
            }
            Response::Ack { channel: wire } => {
                let Some((slot, r)) = self.channels.find_mut(wire)? else {
                    return Ok(Inbound::Ignored(Ignored::UnknownChannel));
                };
                match r.phase {
                    Phase::Closing => return Ok(Inbound::Ignored(Ignored::ClosingChannel)),
                    Phase::Creating => return Err(Error::NotReady),
                    Phase::Open => {}
                }
                if r.credit >= self.limits.max_send_credit {
                    return Err(Error::Capacity);
                }
                r.credit = r.credit.checked_add(1).ok_or(Error::Overflow)?;
                Ok(Inbound::Credit {
                    channel: Channel {
                        epoch,
                        slot,
                        serial: r.serial,
                        wire,
                    },
                    available: r.credit,
                })
            }
            Response::Data {
                channel: wire,
                priority,
                messages,
            } => match self.prepare_current_delivery(epoch, wire, messages.len())? {
                DeliveryAdmission::Prepared(prepared) => Ok(Inbound::Data {
                    delivery: prepared.commit(),
                    priority,
                    messages,
                }),
                DeliveryAdmission::Ignored(reason) => Ok(Inbound::Ignored(reason)),
            },
            _ => Err(Error::Unsupported),
        }
    }
}
