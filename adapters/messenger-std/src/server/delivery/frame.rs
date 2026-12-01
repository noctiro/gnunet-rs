//! Borrow original message bytes only for the turn that frames them.

use super::super::{Error, local_get};
use crate::core::{
    self, Core, Hash, RetainedId, ServiceAttribution, ServiceLocalOriginal, Source,
    archive::CommittedRoomHistory,
    wire::{body::Body, envelope::Envelope, message::Message, padding},
};
use gnunet_types::Error as Fault;

pub(in crate::server) struct ApplicationFrame<'a, 'c> {
    pub hash: Hash,
    pub raw: &'a [u8],
    pub attribution: ServiceAttribution<'c>,
    pub sent: bool,
}

impl<'a, 'c> ApplicationFrame<'a, 'c> {
    pub(in crate::server) fn resident(
        core: &'a Core<'c>,
        id: RetainedId<'c>,
        recipient: Source<'c>,
        requester: Option<Source<'c>>,
        archive: Option<CommittedRoomHistory<'_, '_>>,
    ) -> Result<Option<Self>, Error> {
        let Some(message) = core.read_retained(id)? else {
            return Ok(None);
        };
        let Some(raw) = message.original() else {
            return Ok(None);
        };
        let hash = message.hash();
        if let Some(requester) = requester
            && (message.phase() == core::MessagePhase::Rejected
                || !local_get::can_read(core, requester, hash)?)
        {
            return Ok(None);
        }
        let decoded = Message::decode_with_profiles(
            raw,
            message.layout().body_profile(message.kind())?,
            message.layout().padding,
            message.padding(),
        )?;
        if let Body::Talk { discourse, .. } = decoded.body() {
            let Some(member) = core.service_member(recipient)? else {
                return Ok(None);
            };
            if !core.may_deliver_talk(member, discourse, decoded.header().timestamp.as_micros())? {
                return Ok(None);
            }
        }
        Ok(Some(Self {
            hash: *hash,
            raw: &raw[..raw.len() - decoded.padding().len()],
            attribution: core.service_attribution(id.room(), hash, archive)?,
            sent: core.service_is_sender(recipient, hash)?,
        }))
    }

    pub(in crate::server) fn archived(
        message: ServiceLocalOriginal<'a, 'c>,
    ) -> Result<Self, Error> {
        let bytes = message.bytes();
        let envelope = Envelope::decode(bytes)?;
        let padding = padding::split(
            envelope.raw_body(),
            message.layout().padding,
            message.padding(),
        )?;
        let end = bytes
            .len()
            .checked_sub(padding.padding.len())
            .ok_or(Fault::Conflict)?;
        Ok(Self {
            hash: *message.hash(),
            raw: &bytes[..end],
            attribution: message.attribution(),
            sent: message.is_sender(),
        })
    }
}
