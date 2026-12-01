//! Caller-driven work on authenticated, retained ciphertext.

use crate::{
    Core, Error, Hash, MessagePhase, OwnedBytes, RecipientAttribution, Room, SensitiveBuffer, Slot,
    crypto,
    state::Plaintext,
    storage::RetainedBudget,
    wire::{body::Body, padding},
};
use gnunet_types::Error as Fault;

/// Result of advancing one scheduled decryption attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecryptionStep {
    /// There is no scheduled ciphertext in this room.
    Idle,
    /// No plaintext was authenticated. Retry requires a relevant key or epoch change.
    Deferred,
    /// Authenticated plaintext was queued for the next semantic turn.
    PlaintextReady,
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    /// Inspect retained ciphertext awaiting plaintext, including unscheduled
    /// messages. Presence does not prove key availability or successful AEAD.
    ///
    /// # Errors
    /// Returns an error for a stale or foreign room.
    pub fn pending_decryption(
        &self,
        room: Room<'id>,
    ) -> Result<impl Iterator<Item = &Hash> + '_, Error> {
        Ok(self
            .rooms
            .get(self.check_room(room)?)?
            .history
            .pending_decryption())
    }

    /// Whether this room has a scheduled decryption attempt.
    ///
    /// # Errors
    /// Returns an error for a stale or foreign room.
    pub fn has_ready_decryption(&self, room: Room<'id>) -> Result<bool, Error> {
        Ok(self
            .rooms
            .get(self.check_room(room)?)?
            .history
            .has_ready_decryption())
    }

    /// Try one authenticated ciphertext using caller-owned scratch. New
    /// ciphertext is scheduled once; a missing or nonmatching capability waits
    /// for a relevant key or epoch change before retrying.
    ///
    /// # Errors
    /// Rejects service mode and a stale or foreign room. Storage and decoding
    /// errors leave the attempt available to the caller for a later turn.
    pub fn advance_decryption<const N: usize>(
        &mut self,
        room: Room<'id>,
        scratch: &mut SensitiveBuffer<N>,
    ) -> Result<DecryptionStep, Error> {
        if !self.mode.is_client() {
            return Err(Error::Permission);
        }
        let r = self.check_room(room)?;
        let Some(slot) = self.rooms.get_mut(r)?.history.take_decryption()? else {
            return Ok(DecryptionStep::Idle);
        };
        match self.decrypt_at(r, slot, scratch) {
            Ok(()) => Ok(DecryptionStep::PlaintextReady),
            Err(
                Error::Protocol(Fault::NotReady | Fault::Authentication | Fault::InvalidInput)
                | Error::Crypto(crypto::Error::Protocol(Fault::Authentication))
                | Error::Permission,
            ) => Ok(DecryptionStep::Deferred),
            Err(error) => {
                self.rooms.get_mut(r)?.history.requeue_decryption(slot);
                Err(error)
            }
        }
    }

    /// Open one retained message with the room's authorized epoch or recipient
    /// keys. Plaintext is retained only after authenticating AEAD and the inner
    /// hash, and checking the original body kind and retained byte limit.
    ///
    /// # Errors
    /// Refuses service mode, an invalid room or message, unavailable keys,
    /// failed authentication, or insufficient scratch or retained capacity.
    pub fn decrypt_message<const N: usize>(
        &mut self,
        room: Room<'id>,
        hash: &Hash,
        scratch: &mut SensitiveBuffer<N>,
    ) -> Result<(), Error> {
        if !self.mode.is_client() {
            return Err(Error::Permission);
        }
        let r = self.check_room(room)?;
        let slot = self.rooms.get(r)?.find_node(hash).ok_or(Fault::NotFound)?;
        self.decrypt_at(r, slot, scratch)
    }

    fn decrypt_at<const N: usize>(
        &mut self,
        r: Slot,
        slot: Slot,
        scratch: &mut SensitiveBuffer<N>,
    ) -> Result<(), Error> {
        let row = self.rooms.get(r)?;
        let node = row.history.get(slot)?;
        let auth = node.auth.ok_or(Fault::NotReady)?;
        if node.phase == MessagePhase::Deleted || node.plaintext.is_some() {
            return Err(Fault::NotReady.into());
        }
        let message = node.message(&self.frames)?;
        let layout = node.cipher_layout.ok_or(Fault::NotReady)?;
        let (kind, recipient) = match message.body() {
            Body::Secret { identifier, .. } => {
                let epoch = row
                    .epochs
                    .get(row.find_epoch(&node.epoch).ok_or(Fault::NotReady)?)?;
                if !epoch.is_complete()
                    || !auth
                        .owner
                        .is_some_and(|owner| row.epoch_has_member(epoch, owner.contact))
                {
                    return Err(Error::Permission);
                }
                let (group, key) = epoch
                    .groups
                    .iter()
                    .filter(|(_, group)| group.identifier == *identifier)
                    .find_map(|(_, group)| Some((group, group.key.as_ref()?)))
                    .ok_or(Fault::NotReady)?;
                if crate::epoch::identifier_order(group.identifier_order, identifier).0 {
                    return Err(Error::Permission);
                }
                let opened = scratch.open_secret_with_profiles(
                    message,
                    identifier,
                    key,
                    layout.body,
                    layout.padding,
                )?;
                (opened.short().body().kind(), None)
            }
            Body::Private { .. } => {
                let mut keys = row.queues.hpke_keys.iter();
                loop {
                    let Some(key) = keys.next() else {
                        if !scratch.is_empty() {
                            scratch.clear();
                        }
                        return Err(Fault::Authentication.into());
                    };
                    match scratch.open_private_with_profiles(
                        message,
                        &key.secret,
                        layout.body,
                        layout.padding,
                    ) {
                        Ok(opened) => {
                            break (
                                opened.short().body().kind(),
                                Some(RecipientAttribution::from_key(key)),
                            );
                        }
                        Err(crypto::Error::Protocol(Fault::Authentication)) => {}
                        Err(error) => return Err(error.into()),
                    }
                }
            }
            _ => return Err(Fault::InvalidInput.into()),
        };
        let budget = RetainedBudget::new(&mut self.used, self.limits.total_bytes);
        let copied = if !crypto::message::permits_private(kind) {
            Err(Fault::Malformed.into())
        } else if scratch.len() > budget.remaining() {
            Err(Fault::Capacity.into())
        } else {
            OwnedBytes::copy_from(scratch.expose())
        };
        scratch.clear();
        let plain = Plaintext::new(copied?, layout, padding::Decode::Required);
        let charge = budget.stage(plain.capacity())?;
        let history = &mut self.rooms.get_mut(r)?.history;
        history.enqueue(slot)?;
        let node = history.get_mut(slot)?;
        node.plaintext = Some(plain);
        if node.recipient.is_none() {
            node.recipient = recipient;
        }
        history.refresh_decryption(slot)?;
        charge.commit();
        Ok(())
    }
}
