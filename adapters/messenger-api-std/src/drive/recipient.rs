//! Complete local JOIN and KEY transitions after recipient storage is admitted.

use crate::{
    Api, Error, MemberSession, PublicKey, clock::Span, crypto, domain, native,
    records::RecipientRecord,
};
use gnunet_types::Error as Fault;

enum Transition {
    Join,
    Rotation,
}

impl<'a, E: crypto::Entropy, const N: usize> Api<'a, E, N> {
    pub(crate) fn observe_rooms(&mut self) -> Result<(), Error> {
        for index in 0..self.rooms.len() {
            let room = self.rooms[index].room;
            let member = self.core.local_member(room)?;
            self.rooms[index].member = member;
            let Some(member) = member else {
                continue;
            };
            if let Some(identity) = self.rooms[index].pending_identity {
                let signer = self.signer(identity)?;
                if self.core.member_public(member)? == &self.signers[signer].public {
                    if self.rooms[index].replacement_key.is_some() {
                        let original = self.rooms[index]
                            .identity_operation
                            .ok_or(Fault::Conflict)?;
                        let span = self
                            .leases
                            .iter()
                            .find(|lease| lease.operation == original)
                            .ok_or(Fault::StaleGeneration)?
                            .span;
                        if !self.install_room_recipient(
                            index,
                            member,
                            signer,
                            span,
                            Transition::Rotation,
                        )? {
                            continue;
                        }
                    }
                    let room = &mut self.rooms[index];
                    room.identity_operation = None;
                    room.signer = identity;
                    room.pending_identity = None;
                }
            }
            let (Some(join), Some(source)) =
                (self.rooms[index].join.as_ref(), self.rooms[index].source)
            else {
                continue;
            };
            if !self.core.source_joined(source)?
                || !self.core.members(room)?.any(|(session, _, id, phase)| {
                    session == member && id == join.id && phase == domain::SessionPhase::Active
                })
            {
                continue;
            }
            if join.recipient.is_some() {
                let signer = self.signer(self.rooms[index].signer)?;
                if !self.install_room_recipient(
                    index,
                    member,
                    signer,
                    join.span,
                    Transition::Join,
                )? {
                    continue;
                }
            }
            self.rooms[index].join = None;
        }
        if let Some(identity) = self.changing
            && self
                .rooms
                .iter()
                .all(|r| r.source.is_none() || r.pending_identity.is_none() && r.signer == identity)
        {
            self.selected = identity;
            self.changing = None;
        }
        Ok(())
    }

    fn install_room_recipient(
        &mut self,
        index: usize,
        member: MemberSession<'a>,
        signer: usize,
        span: Span,
        transition: Transition,
    ) -> Result<bool, Error> {
        let room = &mut self.rooms[index];
        let target = RecipientRecord {
            room: room.room,
            source: room.source.ok_or(Fault::StaleGeneration)?,
            room_key: room.key,
            profile: self.core.local_profile(),
            span,
        };
        let pending = match transition {
            Transition::Join => &mut room.join.as_mut().ok_or(Fault::Conflict)?.recipient,
            Transition::Rotation => &mut room.replacement_key,
        };
        install_recipient(
            &mut self.core,
            member,
            pending,
            &mut room.recipient_public,
            |key| {
                if let Some(records) = self.records.as_mut() {
                    records.store_recipient(
                        target,
                        &self.signers[signer],
                        key,
                        &mut self.entropy,
                        &mut self.profiles,
                    )?;
                }
                Ok(())
            },
        )
    }
}

fn install_recipient<'a>(
    core: &mut domain::Core<'a>,
    member: MemberSession<'a>,
    pending: &mut Option<crypto::EcdheSecret>,
    advertised: &mut Option<PublicKey>,
    store: impl FnOnce(&crypto::EcdheSecret) -> Result<(), Error>,
) -> Result<bool, Error> {
    let key = pending.take().ok_or(Fault::Conflict)?;
    let admission = match core.stage_recipient_key(member, key) {
        Ok(admission) => admission,
        Err(rejected) => return defer_recipient(pending, rejected.key, rejected.error.into()),
    };
    let mut hpke = [0; 36];
    let submitted = admission
        .public_key()
        .encode_hpke(&mut hpke)
        .map_err(Error::from)
        .and_then(|_| store(admission.key()));
    if let Err(error) = submitted {
        return defer_recipient(pending, admission.into_key(), error);
    }
    admission.commit();
    *advertised = Some(hpke);
    Ok(true)
}

fn defer_recipient(
    pending: &mut Option<crypto::EcdheSecret>,
    key: crypto::EcdheSecret,
    error: Error,
) -> Result<bool, Error> {
    *pending = Some(key);
    match error {
        Error::Local(Fault::WouldBlock | Fault::Capacity)
        | Error::Domain(domain::Error::Protocol(Fault::WouldBlock | Fault::Capacity))
        | Error::Native(native::Error::Protocol(Fault::WouldBlock | Fault::Capacity)) => Ok(false),
        _ => Err(error),
    }
}
